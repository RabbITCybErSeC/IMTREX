package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/db"
	acperm "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/permission"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

const maxBbotLineBytes = 64 << 10

type BbotIngestSummary struct {
	Lines            int `json:"lines"`
	Parsed           int `json:"parsed"`
	InScopeEvents    int `json:"in_scope_events"`
	OutOfScopeEvents int `json:"out_of_scope_events"`
	Assets           int `json:"assets"`
	AssetErrors      int `json:"asset_errors"`
	Facts            int `json:"facts"`
	Skipped          int `json:"skipped"`
	OverlongLines    int `json:"overlong_lines"`
}

type bbotEvent struct {
	Type          string          `json:"type"`
	ID            string          `json:"id"`
	Data          json.RawMessage `json:"data"`
	ScopeDistance *int            `json:"scope_distance"`
	Module        string          `json:"module"`
	Timestamp     json.RawMessage `json:"timestamp"`
	Parent        string          `json:"parent"`
	Source        json.RawMessage `json:"source"`
}

func (t *ToolSet) ingestBbot() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "ingest_bbot",
		Description: "Deterministically parse a bbot JSONL output file already present in the current run directory and write discovered assets/facts in bulk. " +
			"Lines are streamed one at a time with a strict 64 KiB per-line cap (overlong lines are skipped and counted). " +
			"Only events with scope_distance == 0 are routed through insert_assets; events with scope_distance > 0 are recorded as non-probed intel facts and never auto-scoped. " +
			"All event fields are treated as untrusted data. Returns compact summary counts only, never raw file contents.",
		Schema: obj(map[string]any{
			"file_path": str("relative path to the bbot JSONL output file inside the current run directory"),
		}, "file_path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var arguments struct {
				FilePath string `json:"file_path"`
			}
			if err := json.Unmarshal(input, &arguments); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			file, err := openIngestFile(tc, arguments.FilePath)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer file.Close()
			if t.as == nil {
				return actool.Errorf("ingest_bbot is not enabled: AssetStore is not initialized"), nil
			}
			summary, err := t.ingestBbotStream(ctx, file)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(summary)
		},
	})
}

func (t *ToolSet) IngestBbotTool() actool.CoreTool { return t.ingestBbot() }

func (t *ToolSet) ingestBbotStream(ctx context.Context, reader io.Reader) (BbotIngestSummary, error) {
	var summary BbotIngestSummary
	buffered := bufio.NewReaderSize(reader, maxBbotLineBytes)
	line := make([]byte, 0, 4096)
	lineOverlong := false
	for {
		fragment, readErr := buffered.ReadSlice('\n')
		if !lineOverlong {
			line = append(line, fragment...)
			if len(line) > maxBbotLineBytes+2 {
				lineOverlong = true
				line = line[:0]
			}
		}
		if readErr == bufio.ErrBufferFull {
			continue
		}
		if readErr != nil && readErr != io.EOF {
			return summary, readErr
		}
		hasLine := len(fragment) > 0 || len(line) > 0 || lineOverlong
		if lineOverlong {
			summary.Lines++
			summary.OverlongLines++
			summary.Skipped++
		} else if hasLine {
			content := bytes.TrimSuffix(line, []byte{'\n'})
			content = bytes.TrimSuffix(content, []byte{'\r'})
			if len(content) > maxBbotLineBytes {
				summary.Lines++
				summary.OverlongLines++
				summary.Skipped++
			} else if len(bytes.TrimSpace(content)) > 0 {
				summary.Lines++
				var event bbotEvent
				if err := json.Unmarshal(content, &event); err != nil || strings.TrimSpace(event.Type) == "" || event.ScopeDistance == nil || *event.ScopeDistance < 0 {
					summary.Skipped++
				} else {
					summary.Parsed++
					if err := t.handleBbotEvent(ctx, event, &summary); err != nil {
						return summary, err
					}
				}
			}
		}
		line = line[:0]
		lineOverlong = false
		if readErr == io.EOF {
			break
		}
	}
	return summary, nil
}

func (t *ToolSet) handleBbotEvent(ctx context.Context, event bbotEvent, summary *BbotIngestSummary) error {
	eventType := strings.ToUpper(sanitizeIngestText(event.Type, 64))
	distance := *event.ScopeDistance
	if distance == 0 {
		summary.InScopeEvents++
		assets := bbotScopeZeroAssets(eventType, event.Data)
		if len(assets) > 0 {
			inserted, failed, err := t.insertIngestAssets(ctx, assets)
			if err != nil {
				return err
			}
			summary.Assets += inserted
			summary.AssetErrors += failed
		}
		return nil
	}
	summary.OutOfScopeEvents++
	dataText := sanitizeIngestText(bbotEventDataText(event.Data), 4000)
	preview := strings.Join(strings.Fields(dataText), " ")
	factSummary := sanitizeIngestText("bbot intel ("+eventType+"): "+preview, 300)
	var detail strings.Builder
	detail.WriteString("event_type=" + eventType)
	detail.WriteString("\nscope_distance=" + strconv.Itoa(distance))
	if module := sanitizeIngestText(event.Module, 128); module != "" {
		detail.WriteString("\nmodule=" + module)
	}
	if dataText != "" {
		detail.WriteString("\ndata=" + dataText)
	}
	if t.ts != nil {
		if _, err := t.addIngestFact(factSummary, sanitizeIngestText(detail.String(), 4000), map[string]any{
			"probed":         false,
			"scope_distance": distance,
			"event_type":     eventType,
		}); err != nil {
			return err
		}
		summary.Facts++
	}
	return nil
}

func bbotScopeZeroAssets(eventType string, data json.RawMessage) []assetInputItem {
	if text, ok := bbotStringData(data); ok {
		switch eventType {
		case "DNS_NAME":
			if item, ok := bbotDomainAsset(text); ok {
				return []assetInputItem{item}
			}
		case "IP_ADDRESS":
			ipText := sanitizeIngestText(text, 64)
			if ip := net.ParseIP(ipText); ip != nil {
				return []assetInputItem{{Type: "ip", IP: ip.String()}}
			}
		case "URL", "HTTP_RESPONSE":
			if rawURL := sanitizeIngestHTTPURL(text); rawURL != "" {
				return []assetInputItem{{Type: "service", URL: rawURL}}
			}
		case "OPEN_TCP_PORT":
			return bbotOpenPortAssets(text, 0)
		}
		return nil
	}
	fields, ok := bbotObjectFields(data)
	if !ok {
		return nil
	}
	if rawURL := bbotFieldString(fields, "url"); rawURL != "" {
		cleanURL := sanitizeIngestHTTPURL(rawURL)
		if cleanURL == "" {
			return nil
		}
		item := assetInputItem{Type: "service", URL: cleanURL}
		if status, ok := bbotFieldInt64(fields, "status_code"); ok {
			statusCode := int(status)
			item.StatusCode = &statusCode
		}
		if length, ok := bbotFieldInt64(fields, "content_length"); ok {
			item.ContentLength = &length
		}
		item.PageTitle = sanitizeIngestText(bbotFieldString(fields, "title", "page_title"), 512)
		technologies := append(bbotFieldStrings(fields, "tech"), bbotFieldStrings(fields, "technologies")...)
		item.Technologies = sanitizeIngestStringList(technologies, 50)
		if host := strings.TrimSpace(bbotFieldString(fields, "host")); net.ParseIP(host) != nil {
			item.ServiceIP = host
		}
		return []assetInputItem{item}
	}
	hostValue := bbotFieldString(fields, "host")
	domainValue := bbotFieldString(fields, "domain")
	ipValue := bbotFieldString(fields, "ip")
	switch eventType {
	case "DNS_NAME":
		domain := firstNonEmptyIngestValue(domainValue, hostValue)
		if domain != "" {
			if item, ok := bbotDomainAsset(domain); ok {
				return []assetInputItem{item}
			}
		}
	case "IP_ADDRESS":
		ipText := sanitizeIngestText(firstNonEmptyIngestValue(ipValue, hostValue), 64)
		if ip := net.ParseIP(ipText); ip != nil {
			return []assetInputItem{{Type: "ip", IP: ip.String()}}
		}
	case "OPEN_TCP_PORT":
		host := firstNonEmptyIngestValue(hostValue, domainValue, ipValue)
		portValue, _ := bbotFieldInt64(fields, "port")
		return bbotOpenPortAssets(host, int(portValue))
	}
	return nil
}

func bbotDomainAsset(rawDomain string) (assetInputItem, bool) {
	domain := db.DomainKey(sanitizeIngestText(rawDomain, 253))
	if domain == "" {
		return assetInputItem{}, false
	}
	if net.ParseIP(domain) != nil {
		return assetInputItem{Type: "ip", IP: domain}, true
	}
	if strings.ContainsAny(domain, " \t\r\n/\\@") {
		return assetInputItem{}, false
	}
	_, isApex := db.RootDomain(domain)
	assetType := "subdomain"
	if isApex {
		assetType = "root_domain"
	}
	return assetInputItem{Type: assetType, Domain: domain}, true
}

func bbotOpenPortAssets(hostText string, port int) []assetInputItem {
	host := sanitizeIngestText(hostText, 253)
	if port <= 0 {
		splitHost, splitPort, err := net.SplitHostPort(host)
		if err != nil {
			return nil
		}
		parsedPort, parseErr := strconv.Atoi(strings.TrimSpace(splitPort))
		if parseErr != nil {
			return nil
		}
		host = sanitizeIngestText(splitHost, 253)
		port = parsedPort
	}
	if host == "" || port <= 0 || port > 65535 {
		return nil
	}
	if strings.ContainsAny(host, " \t\r\n/@\\") {
		return nil
	}
	item := assetInputItem{Type: "service", Port: port, ServiceName: "tcp"}
	if net.ParseIP(host) != nil {
		item.IP = host
	} else {
		item.Domain = db.DomainKey(host)
	}
	return []assetInputItem{item}
}

func bbotStringData(data json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var text string
	if err := json.Unmarshal(trimmed, &text); err != nil {
		return "", false
	}
	return text, true
}

func bbotObjectFields(data json.RawMessage) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, false
	}
	return fields, true
}

func bbotFieldString(fields map[string]json.RawMessage, names ...string) string {
	for _, name := range names {
		raw, ok := fields[name]
		if !ok {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) == nil {
			return value
		}
	}
	return ""
}

func bbotFieldInt64(fields map[string]json.RawMessage, names ...string) (int64, bool) {
	for _, name := range names {
		raw, ok := fields[name]
		if !ok {
			continue
		}
		var number int64
		if json.Unmarshal(raw, &number) == nil {
			return number, true
		}
		var text string
		if json.Unmarshal(raw, &text) == nil {
			if parsed, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64); err == nil {
				return parsed, true
			}
		}
	}
	return 0, false
}

func bbotFieldStrings(fields map[string]json.RawMessage, names ...string) []string {
	for _, name := range names {
		raw, ok := fields[name]
		if !ok {
			continue
		}
		var values []string
		if json.Unmarshal(raw, &values) == nil {
			return values
		}
	}
	return nil
}

func bbotEventDataText(data json.RawMessage) string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return ""
	}
	var text string
	if json.Unmarshal(trimmed, &text) == nil {
		return stripEmbeddedURLUserinfo(db.StripURLUserinfo(text))
	}
	var compact bytes.Buffer
	if json.Compact(&compact, trimmed) == nil {
		return stripEmbeddedURLUserinfo(compact.String())
	}
	return stripEmbeddedURLUserinfo(string(trimmed))
}
