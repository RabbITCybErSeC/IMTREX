package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"regexp"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/db"
	acperm "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/permission"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

const maxScanIngestBytes = 32 << 20

var embeddedURLUserinfoPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s"'<>?#]*@`)

type ScanIngestSummary struct {
	Format      string `json:"format"`
	Parsed      int    `json:"parsed"`
	Assets      int    `json:"assets"`
	AssetErrors int    `json:"asset_errors"`
	Facts       int    `json:"facts"`
	Skipped     int    `json:"skipped"`
}

type nmapXMLRun struct {
	Hosts []nmapXMLHost `xml:"host"`
}

type nmapXMLHost struct {
	Status    nmapXMLStatus    `xml:"status"`
	Addresses []nmapXMLAddress `xml:"address"`
	Hostnames nmapXMLHostnames `xml:"hostnames"`
	Ports     nmapXMLPorts     `xml:"ports"`
}

type nmapXMLStatus struct {
	State string `xml:"state,attr"`
}

type nmapXMLAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapXMLHostnames struct {
	Names []nmapXMLHostname `xml:"hostname"`
}

type nmapXMLHostname struct {
	Name string `xml:"name,attr"`
}

type nmapXMLPorts struct {
	Ports []nmapXMLPort `xml:"port"`
}

type nmapXMLPort struct {
	Protocol string         `xml:"protocol,attr"`
	PortID   int            `xml:"portid,attr"`
	State    nmapXMLStatus  `xml:"state"`
	Service  nmapXMLService `xml:"service"`
}

type nmapXMLService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
}

type nucleiEvent struct {
	TemplateID       string     `json:"template-id"`
	Template         string     `json:"template"`
	Info             nucleiInfo `json:"info"`
	Type             string     `json:"type"`
	Host             string     `json:"host"`
	MatchedAt        string     `json:"matched-at"`
	IP               string     `json:"ip"`
	MatcherName      string     `json:"matcher-name"`
	ExtractedResults []string   `json:"extracted-results"`
}

type nucleiInfo struct {
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type httpxEvent struct {
	URL           string   `json:"url"`
	FinalURL      string   `json:"final_url"`
	Input         string   `json:"input"`
	Host          string   `json:"host"`
	Scheme        string   `json:"scheme"`
	Path          string   `json:"path"`
	Title         string   `json:"title"`
	PageTitle     string   `json:"page_title"`
	Webserver     string   `json:"webserver"`
	StatusCode    *int     `json:"status_code"`
	ContentLength *int64   `json:"content_length"`
	Tech          []string `json:"tech"`
	Technologies  []string `json:"technologies"`
	Failed        bool     `json:"failed"`
}

type ffufOutput struct {
	Results []ffufResult `json:"results"`
}

type ffufResult struct {
	URL              string         `json:"url"`
	Input            map[string]any `json:"input"`
	Position         int            `json:"position"`
	Status           int            `json:"status"`
	Length           int            `json:"length"`
	Words            int            `json:"words"`
	Lines            int            `json:"lines"`
	ContentType      string         `json:"content-type"`
	RedirectLocation string         `json:"redirectlocation"`
	Host             string         `json:"host"`
}

func (t *ToolSet) ingestScanOutput() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "ingest_scan_output",
		Description: "Deterministically parse a scanner output file already present in the current run directory and write discovered assets through insert_assets (plus concise observed facts where applicable). " +
			"Supported formats: nmap_xml (nmap -oX XML), nuclei_jsonl (nuclei -jsonl), httpx_jsonl (httpx -jsonl), ffuf_json (ffuf -of json). " +
			"Files are confined to the run directory, symlinks/hardlinks/non-regular files are refused, and files are capped at 32 MiB. Returns compact summary counts only, never the raw file contents.",
		Schema: obj(map[string]any{
			"format": map[string]any{
				"type":        "string",
				"enum":        []string{"nmap_xml", "nuclei_jsonl", "httpx_jsonl", "ffuf_json"},
				"description": "the scanner output format",
			},
			"file_path": str("relative path to the scanner output file inside the current run directory (max 32 MiB)"),
		}, "format", "file_path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var arguments struct {
				Format   string `json:"format"`
				FilePath string `json:"file_path"`
			}
			if err := json.Unmarshal(input, &arguments); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			format := strings.ToLower(strings.TrimSpace(arguments.Format))
			switch format {
			case "nmap_xml", "nuclei_jsonl", "httpx_jsonl", "ffuf_json":
			default:
				return actool.Errorf("format must be one of nmap_xml, nuclei_jsonl, httpx_jsonl, ffuf_json"), nil
			}
			file, err := openIngestFile(tc, arguments.FilePath)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil {
				return actool.Errorf("stat scan output: " + err.Error()), nil
			}
			if info.Size() > maxScanIngestBytes {
				return actool.Errorf("scan output exceeds the 32 MiB limit"), nil
			}
			if t.as == nil {
				return actool.Errorf("ingest_scan_output is not enabled: AssetStore is not initialized"), nil
			}
			data, err := io.ReadAll(io.LimitReader(file, maxScanIngestBytes+1))
			if err != nil {
				return actool.Errorf("read scan output: " + err.Error()), nil
			}
			if len(data) > maxScanIngestBytes {
				return actool.Errorf("scan output exceeds the 32 MiB limit"), nil
			}
			summary, err := t.ingestScanData(ctx, format, data)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(summary)
		},
	})
}

func (t *ToolSet) IngestScanOutputTool() actool.CoreTool { return t.ingestScanOutput() }

func (t *ToolSet) ingestScanData(ctx context.Context, format string, data []byte) (ScanIngestSummary, error) {
	summary := ScanIngestSummary{Format: format}
	var assets []assetInputItem
	switch format {
	case "nmap_xml":
		parsedAssets, parsed, skipped, err := parseNmapXML(data)
		if err != nil {
			return summary, err
		}
		assets = parsedAssets
		summary.Parsed = parsed
		summary.Skipped = skipped
	case "nuclei_jsonl":
		parsedAssets, parsed, skipped, facts, err := t.parseNucleiJSONL(ctx, data)
		if err != nil {
			return summary, err
		}
		assets = parsedAssets
		summary.Parsed = parsed
		summary.Skipped = skipped
		summary.Facts = facts
	case "httpx_jsonl":
		parsedAssets, parsed, skipped, err := parseHttpxJSONL(data)
		if err != nil {
			return summary, err
		}
		assets = parsedAssets
		summary.Parsed = parsed
		summary.Skipped = skipped
	case "ffuf_json":
		parsedAssets, parsed, skipped, err := parseFfufJSON(data)
		if err != nil {
			return summary, err
		}
		assets = parsedAssets
		summary.Parsed = parsed
		summary.Skipped = skipped
	default:
		return summary, fmt.Errorf("unsupported scan output format: %s", format)
	}
	inserted, failed, err := t.insertIngestAssets(ctx, assets)
	if err != nil {
		return summary, err
	}
	summary.Assets = inserted
	summary.AssetErrors = failed
	return summary, nil
}

func parseNmapXML(data []byte) ([]assetInputItem, int, int, error) {
	var run nmapXMLRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, 0, 0, fmt.Errorf("parse nmap_xml: %w", err)
	}
	var assets []assetInputItem
	parsed, skipped := 0, 0
	for _, host := range run.Hosts {
		state := strings.ToLower(strings.TrimSpace(host.Status.State))
		if state != "" && state != "up" {
			skipped++
			continue
		}
		ipAddress := ""
		for _, address := range host.Addresses {
			candidate := strings.TrimSpace(address.Addr)
			if net.ParseIP(candidate) != nil {
				ipAddress = candidate
				break
			}
		}
		if ipAddress == "" {
			skipped++
			continue
		}
		var boundDomains []string
		for _, hostname := range host.Hostnames.Names {
			name := db.DomainKey(sanitizeIngestText(hostname.Name, 253))
			if name != "" {
				boundDomains = append(boundDomains, name)
			}
		}
		var openPorts []db.PortService
		var services []assetInputItem
		for _, port := range host.Ports.Ports {
			if strings.ToLower(strings.TrimSpace(port.State.State)) != "open" {
				continue
			}
			if port.PortID <= 0 || port.PortID > 65535 {
				continue
			}
			serviceName := strings.ToLower(sanitizeIngestText(port.Service.Name, 64))
			openPorts = append(openPorts, db.PortService{Port: port.PortID, Service: serviceName})
			if serviceName != "" {
				services = append(services, assetInputItem{
					Type:        "service",
					IP:          ipAddress,
					Port:        port.PortID,
					Proto:       strings.ToLower(strings.TrimSpace(port.Protocol)),
					ServiceName: serviceName,
				})
			}
		}
		parsed++
		assets = append(assets, assetInputItem{
			Type:         "ip",
			IP:           ipAddress,
			BoundDomains: boundDomains,
			OpenPorts:    openPorts,
		})
		assets = append(assets, services...)
	}
	return assets, parsed, skipped, nil
}

func (t *ToolSet) parseNucleiJSONL(ctx context.Context, data []byte) ([]assetInputItem, int, int, int, error) {
	var assets []assetInputItem
	facts := 0
	parsed, skipped, err := forEachIngestJSONLine(data, func(line []byte) (bool, error) {
		var event nucleiEvent
		if err := json.Unmarshal(line, &event); err != nil {
			return false, nil
		}
		templateID := sanitizeIngestText(firstNonEmptyIngestValue(event.TemplateID, event.Template), 128)
		name := sanitizeIngestText(event.Info.Name, 200)
		severity := sanitizeIngestText(event.Info.Severity, 32)
		hostText := db.StripURLUserinfo(sanitizeIngestText(event.Host, 4096))
		matchedAt := db.StripURLUserinfo(sanitizeIngestText(event.MatchedAt, 4096))
		if templateID == "" && name == "" && hostText == "" && matchedAt == "" {
			return false, nil
		}
		assetURL := sanitizeIngestHTTPURL(event.Host)
		if assetURL == "" {
			assetURL = sanitizeIngestHTTPURL(event.MatchedAt)
		}
		if assetURL == "" {
			assetURL = sanitizeIngestHTTPURL(event.IP)
		}
		if assetURL != "" {
			assets = append(assets, assetInputItem{Type: "service", URL: assetURL})
		}
		if t.ts != nil {
			label := templateID
			if label == "" {
				label = name
			}
			if label == "" {
				label = "result"
			}
			target := matchedAt
			if target == "" {
				target = hostText
			}
			summary := sanitizeIngestText("nuclei "+label+" ("+severity+") at "+target, 300)
			if severity == "" {
				summary = sanitizeIngestText("nuclei "+label+" at "+target, 300)
			}
			var detail strings.Builder
			detail.WriteString("template=" + templateID)
			if name != "" {
				detail.WriteString("\nname=" + name)
			}
			if severity != "" {
				detail.WriteString("\nseverity=" + severity)
			}
			if hostText != "" {
				detail.WriteString("\nhost=" + hostText)
			}
			if matchedAt != "" {
				detail.WriteString("\nmatched_at=" + matchedAt)
			}
			if matcher := sanitizeIngestText(event.MatcherName, 128); matcher != "" {
				detail.WriteString("\nmatcher=" + matcher)
			}
			if len(event.ExtractedResults) > 0 {
				extracted := sanitizeIngestStringList(event.ExtractedResults, 10)
				if len(extracted) > 0 {
					detail.WriteString("\nextracted=" + strings.Join(extracted, ", "))
				}
			}
			if _, err := t.addIngestFact(summary, sanitizeIngestText(detail.String(), 4000), map[string]any{
				"template_id": templateID,
				"severity":    severity,
			}); err != nil {
				return true, err
			}
			facts++
		}
		return true, nil
	})
	if err != nil {
		return nil, parsed, skipped, facts, err
	}
	return assets, parsed, skipped, facts, nil
}

func parseHttpxJSONL(data []byte) ([]assetInputItem, int, int, error) {
	var assets []assetInputItem
	parsed, skipped, err := forEachIngestJSONLine(data, func(line []byte) (bool, error) {
		var event httpxEvent
		if err := json.Unmarshal(line, &event); err != nil {
			return false, nil
		}
		if event.Failed {
			return false, nil
		}
		rawURL := firstNonEmptyIngestValue(event.URL, event.FinalURL)
		if rawURL == "" && event.Scheme != "" {
			host := firstNonEmptyIngestValue(event.Input, event.Host)
			if host != "" {
				rawURL = event.Scheme + "://" + host
			}
		}
		assetURL := sanitizeIngestHTTPURL(rawURL)
		if assetURL == "" {
			return false, nil
		}
		technologies := append(append([]string{}, event.Tech...), event.Technologies...)
		item := assetInputItem{
			Type:          "service",
			URL:           assetURL,
			StatusCode:    event.StatusCode,
			ContentLength: event.ContentLength,
			PageTitle:     sanitizeIngestText(firstNonEmptyIngestValue(event.Title, event.PageTitle), 512),
			Technologies:  sanitizeIngestStringList(technologies, 50),
		}
		if host := strings.TrimSpace(event.Host); net.ParseIP(host) != nil {
			item.ServiceIP = host
		}
		assets = append(assets, item)
		return true, nil
	})
	if err != nil {
		return nil, parsed, skipped, err
	}
	return assets, parsed, skipped, nil
}

func parseFfufJSON(data []byte) ([]assetInputItem, int, int, error) {
	var output ffufOutput
	if err := json.Unmarshal(data, &output); err != nil {
		return nil, 0, 0, fmt.Errorf("parse ffuf_json: %w", err)
	}
	var assets []assetInputItem
	parsed, skipped := 0, 0
	for _, result := range output.Results {
		assetURL := sanitizeIngestHTTPURL(result.URL)
		if assetURL == "" {
			skipped++
			continue
		}
		parsed++
		assets = append(assets, assetInputItem{
			Type:   "endpoint",
			URL:    assetURL,
			Method: "GET",
		})
	}
	return assets, parsed, skipped, nil
}

func forEachIngestJSONLine(data []byte, handle func(line []byte) (bool, error)) (int, int, error) {
	parsed, skipped := 0, 0
	for _, rawLine := range bytes.Split(data, []byte{'\n'}) {
		line := bytes.TrimSuffix(rawLine, []byte{'\r'})
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		ok, err := handle(line)
		if err != nil {
			return parsed, skipped, err
		}
		if !ok {
			skipped++
			continue
		}
		parsed++
	}
	return parsed, skipped, nil
}

func openIngestFile(toolContext *actool.ToolContext, filePath string) (*os.File, error) {
	if toolContext == nil || strings.TrimSpace(toolContext.WorkingDir) == "" {
		return nil, fmt.Errorf("file_path requires a run directory")
	}
	relativePath, err := cleanConfinedPath(filePath)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(toolContext.WorkingDir)
	if err != nil {
		return nil, fmt.Errorf("open run directory: %w", err)
	}
	defer root.Close()
	if err := validateConfinedExistingPath(root, relativePath); err != nil {
		return nil, err
	}
	listed, err := root.Lstat(relativePath)
	if err != nil {
		return nil, err
	}
	if listed.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink is not allowed: %s", relativePath)
	}
	if !listed.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", relativePath)
	}
	if hardLinkCount(listed) > 1 {
		return nil, fmt.Errorf("hardlink is not allowed: %s", relativePath)
	}
	file, err := root.OpenFile(relativePath, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(listed, opened) {
		_ = file.Close()
		return nil, fmt.Errorf("file changed while opening: %s", relativePath)
	}
	if hardLinkCount(opened) > 1 {
		_ = file.Close()
		return nil, fmt.Errorf("hardlink is not allowed: %s", relativePath)
	}
	return file, nil
}

// hardLinkCount reads the platform link count through reflection so this file
// keeps compiling on platforms whose Stat_t has no Nlink field.
func hardLinkCount(info os.FileInfo) uint64 {
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Ptr {
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return 1
	}
	field := value.FieldByName("Nlink")
	switch field.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return field.Uint()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return uint64(field.Int())
	}
	return 1
}

func (t *ToolSet) insertIngestAssets(ctx context.Context, assets []assetInputItem) (int, int, error) {
	if len(assets) == 0 {
		return 0, 0, nil
	}
	payload, err := json.Marshal(map[string]any{"assets": assets})
	if err != nil {
		return 0, 0, err
	}
	result, err := t.insertAssets().Call(ctx, payload, nil)
	if err != nil {
		return 0, 0, err
	}
	if result.IsError {
		return 0, len(assets), fmt.Errorf("%s", result.Flatten())
	}
	var response struct {
		Results []struct {
			Index int    `json:"index"`
			ID    string `json:"id"`
			Type  string `json:"type"`
		} `json:"results"`
		Errors []map[string]any `json:"errors"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &response); err != nil {
		return 0, 0, fmt.Errorf("decode insert_assets result: %w", err)
	}
	for _, entry := range response.Results {
		if entry.Index >= 0 && entry.Index < len(assets) {
			t.triggerIngestEnrichment(entry.ID, assets[entry.Index])
		}
	}
	return len(response.Results), len(response.Errors), nil
}

func (t *ToolSet) triggerIngestEnrichment(assetID string, item assetInputItem) {
	if t.enrich == nil || assetID == "" {
		return
	}
	switch strings.TrimSpace(item.Type) {
	case "root_domain", "subdomain":
		if host := strings.TrimSpace(item.Domain); host != "" {
			t.enrich.ResolveDomain(assetID, host)
		}
	case "service":
		if rawURL := strings.TrimSpace(item.URL); rawURL != "" {
			t.enrich.ProbeSite(assetID, rawURL)
		}
	}
}

func (t *ToolSet) addIngestFact(summary, detail string, extra map[string]any) (string, error) {
	if t.ts == nil {
		return "", fmt.Errorf("ExplorationStore is not initialized")
	}
	payload := map[string]any{}
	for key, value := range extra {
		payload[key] = value
	}
	payload["summary"] = summary
	payload["detail"] = detail
	payload["confidence"] = "observed"
	payload["source"] = string(FactSourceToolOutput)
	provenance := db.FactProvenance{
		Source:           string(FactSourceToolOutput),
		Origin:           factOrigin(t.worker),
		Verified:         false,
		VerificationNote: "unverified: ingested deterministically from tool output file",
	}
	id, err := t.ts.AddFactNode(payload, 5, "confirmed", nil, provenance)
	if err != nil {
		return "", err
	}
	if t.ownerNode != "" {
		_ = t.ts.Link(t.ownerNode, db.RelYields, id)
	}
	t.writes.Facts++
	return id, nil
}

func sanitizeIngestText(value string, maxRunes int) string {
	if strings.IndexByte(value, 0) >= 0 {
		value = strings.ReplaceAll(value, "\x00", "")
	}
	value = strings.ToValidUTF8(value, "?")
	value = strings.TrimSpace(value)
	if maxRunes > 0 {
		value = truncateAgentText(value, maxRunes)
	}
	return value
}

func sanitizeIngestStringList(values []string, maxItems int) []string {
	out := make([]string, 0, min(len(values), maxItems))
	for _, value := range values {
		cleaned := sanitizeIngestText(value, 128)
		if cleaned == "" {
			continue
		}
		out = append(out, cleaned)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func sanitizeIngestHTTPURL(raw string) string {
	value := sanitizeIngestText(raw, 4096)
	if value == "" {
		return ""
	}
	value = db.StripURLUserinfo(value)
	lower := strings.ToLower(value)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return ""
	}
	if len(value) <= len("http://") {
		return ""
	}
	return value
}

func stripEmbeddedURLUserinfo(text string) string {
	if !strings.Contains(text, "://") {
		return text
	}
	return embeddedURLUserinfoPattern.ReplaceAllString(text, "$1")
}

func firstNonEmptyIngestValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
