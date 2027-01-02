package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/RabbITCybErSeC/IMTREX/db"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

type testRowScanner struct{ query *dbx.Query }

func (scanner testRowScanner) Scan(dest ...any) error { return scanner.query.Row(dest...) }

func testQuery(d *db.DB, query string, args ...any) *dbx.Query {
	params := dbx.Params{}
	for index, arg := range args {
		name := "p" + fmt.Sprint(index+1)
		params[name] = arg
		query = strings.ReplaceAll(query, "$"+fmt.Sprint(index+1), "{:"+name+"}")
	}
	return d.NonconcurrentDB().NewQuery(query).Bind(params)
}

func testQueryRow(d *db.DB, query string, args ...any) testRowScanner {
	return testRowScanner{query: testQuery(d, query, args...)}
}

func testExec(d *db.DB, query string, args ...any) error {
	_, err := testQuery(d, query, args...).Execute()
	return err
}

func setupIngestTest(t *testing.T) (*db.DB, *ToolSet, string, string, string, func()) {
	t.Helper()
	d := testDB(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	task, err := d.CreateTask("ingest "+suffix, "deterministic scanner output ingestion", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	toolSet := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	toolSet.SetTaskID(task.ID)
	toolSet.SetAssetStore(d.Assets(), d.Companies())
	cleanup := func() {
		_, _ = d.DeleteTaskCascade(task.ID, true, true)
	}
	return d, toolSet, task.ID, task.ExplorationID, suffix, cleanup
}

func callIngestTool(t *testing.T, tool actool.CoreTool, payload any, runDir string) (actool.Result, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal %s input: %v", tool.Name(), err)
	}
	result, err := tool.Call(context.Background(), raw, &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatalf("%s returned transport error: %v", tool.Name(), err)
	}
	if result.IsError {
		t.Fatalf("%s failed: %s", tool.Name(), result.Flatten())
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(result.Flatten()), &summary); err != nil {
		t.Fatalf("decode %s summary: %v (%s)", tool.Name(), err, result.Flatten())
	}
	return result, summary
}

func summaryInt(summary map[string]any, key string) int {
	value, _ := summary[key].(float64)
	return int(value)
}

func TestIngestScanOutputFormats(t *testing.T) {
	d, toolSet, _, explorationID, suffix, cleanup := setupIngestTest(t)
	defer cleanup()
	runDir := t.TempDir()
	nmapHost := "nmap-" + suffix + ".example.com"
	nucleiHost := "nuclei-" + suffix + ".example.com"
	httpxHost := "httpx-" + suffix + ".example.com"
	ffufHost := "ffuf-" + suffix + ".example.com"

	nmapXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -oX scan.xml 198.51.100.41" start="1700000000" version="7.94">
<host starttime="1700000000" endtime="1700000001">
<status state="up" reason="syn-ack"/>
<address addr="198.51.100.41" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac"/>
<hostnames><hostname name="` + nmapHost + `" type="PTR"/></hostnames>
<ports>
<extraports state="closed" count="998"/>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.0"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.18"/></port>
<port protocol="tcp" portid="8080"><state state="closed"/></port>
</ports>
</host>
<runstats><finished time="1700000001" elapsed="1.2"/></runstats>
</nmaprun>`
	if err := os.WriteFile(filepath.Join(runDir, "nmap.xml"), []byte(nmapXML), 0o644); err != nil {
		t.Fatal(err)
	}

	nucleiJSONL := strings.Join([]string{
		`{"template-id":"tech-detect","info":{"name":"Technology Detection","author":["pdteam"],"tags":["tech"],"severity":"info","description":"fingerprint"},"type":"http","host":"https://user:pass@` + nucleiHost + `","matched-at":"https://user:pass@` + nucleiHost + `/login","ip":"198.51.100.42","matcher-name":"nginx"}`,
		`{"template-id":"exposed-panel","info":{"name":"Exposed Panel","severity":"high"},"host":"https://` + nucleiHost + `","matched-at":"https://` + nucleiHost + `/admin","extracted-results":["admin"]}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "nuclei.jsonl"), []byte(nucleiJSONL), 0o644); err != nil {
		t.Fatal(err)
	}

	httpxJSONL := `{"timestamp":"2026-01-01T00:00:00Z","port":"443","url":"https://user:pass@` + httpxHost + `/login","input":"` + httpxHost + `","title":"Login Page","scheme":"https","webserver":"nginx","status_code":200,"content_length":1234,"tech":["Nginx","React"],"technologies":["Nginx","React"],"host":"198.51.100.43","failed":false}` + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "httpx.jsonl"), []byte(httpxJSONL), 0o644); err != nil {
		t.Fatal(err)
	}

	ffufJSON := `{"commandline":"ffuf -w words.txt -u https://user:pass@` + ffufHost + `/FUZZ","results":[` +
		`{"input":{"FUZZ":"admin"},"position":1,"status":200,"length":512,"words":42,"lines":9,"content-type":"text/html","redirectlocation":"","url":"https://user:pass@` + ffufHost + `/admin","host":"` + ffufHost + `"},` +
		`{"input":{"FUZZ":"missing"},"position":2,"status":404,"length":0,"words":0,"lines":0,"content-type":"text/html","redirectlocation":"","url":"","host":"` + ffufHost + `"}` +
		`]}`
	if err := os.WriteFile(filepath.Join(runDir, "ffuf.json"), []byte(ffufJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	_, nmapSummary := callIngestTool(t, toolSet.IngestScanOutputTool(), map[string]any{
		"format": "nmap_xml", "file_path": "nmap.xml",
	}, runDir)
	if summaryInt(nmapSummary, "parsed") != 1 || summaryInt(nmapSummary, "assets") < 3 {
		t.Fatalf("nmap summary = %v", nmapSummary)
	}
	var nmapPorts int
	if err := testQueryRow(d, `SELECT json_array_length(open_ports) FROM assets WHERE type='ip' AND ip='198.51.100.41'`).Scan(&nmapPorts); err != nil {
		t.Fatalf("read nmap ip asset: %v", err)
	}
	if nmapPorts != 2 {
		t.Fatalf("nmap open_ports = %d, want 2", nmapPorts)
	}

	_, nucleiSummary := callIngestTool(t, toolSet.IngestScanOutputTool(), map[string]any{
		"format": "nuclei_jsonl", "file_path": "nuclei.jsonl",
	}, runDir)
	if summaryInt(nucleiSummary, "parsed") != 2 || summaryInt(nucleiSummary, "facts") != 2 || summaryInt(nucleiSummary, "assets") < 1 {
		t.Fatalf("nuclei summary = %v", nucleiSummary)
	}
	var storedNucleiURL string
	if err := testQueryRow(d, `SELECT COALESCE(url,'') FROM assets WHERE type='service' AND url LIKE $1 LIMIT 1`, "%"+nucleiHost+"%").Scan(&storedNucleiURL); err != nil {
		t.Fatalf("read nuclei asset: %v", err)
	}
	if strings.Contains(storedNucleiURL, "user:pass@") || storedNucleiURL != "https://"+nucleiHost {
		t.Fatalf("nuclei stored url = %q", storedNucleiURL)
	}
	var factCount int
	if err := testQueryRow(d, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND source='tool_output' AND payload LIKE $2`, explorationID, "%tech-detect%").Scan(&factCount); err != nil {
		t.Fatalf("count nuclei fact: %v", err)
	}
	if factCount != 1 {
		t.Fatalf("nuclei fact count = %d, want 1", factCount)
	}
	var leakedFacts int
	if err := testQueryRow(d, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND payload LIKE '%user:pass@%'`, explorationID).Scan(&leakedFacts); err != nil {
		t.Fatalf("check nuclei fact leak: %v", err)
	}
	if leakedFacts != 0 {
		t.Fatalf("nuclei fact leaked URL credentials: %d", leakedFacts)
	}

	_, httpxSummary := callIngestTool(t, toolSet.IngestScanOutputTool(), map[string]any{
		"format": "httpx_jsonl", "file_path": "httpx.jsonl",
	}, runDir)
	if summaryInt(httpxSummary, "parsed") != 1 || summaryInt(httpxSummary, "assets") != 1 {
		t.Fatalf("httpx summary = %v", httpxSummary)
	}
	var httpxURL, httpxTitle string
	var httpxStatus, httpxTech int
	if err := testQueryRow(d, `SELECT COALESCE(url,''), COALESCE(page_title,''), COALESCE(status_code,0), COALESCE(json_array_length(technologies),0)
		FROM assets WHERE type='service' AND url LIKE $1`, "%"+httpxHost+"%").Scan(&httpxURL, &httpxTitle, &httpxStatus, &httpxTech); err != nil {
		t.Fatalf("read httpx asset: %v", err)
	}
	if httpxURL != "https://"+httpxHost+"/login" || httpxTitle != "Login Page" || httpxStatus != 200 || httpxTech == 0 {
		t.Fatalf("httpx asset = url:%q title:%q status:%d tech:%d", httpxURL, httpxTitle, httpxStatus, httpxTech)
	}

	_, ffufSummary := callIngestTool(t, toolSet.IngestScanOutputTool(), map[string]any{
		"format": "ffuf_json", "file_path": "ffuf.json",
	}, runDir)
	if summaryInt(ffufSummary, "parsed") != 1 || summaryInt(ffufSummary, "skipped") != 1 || summaryInt(ffufSummary, "assets") != 1 {
		t.Fatalf("ffuf summary = %v", ffufSummary)
	}
	var ffufURL string
	if err := testQueryRow(d, `SELECT COALESCE(url,'') FROM assets WHERE type='endpoint' AND url LIKE $1`, "%"+ffufHost+"%").Scan(&ffufURL); err != nil {
		t.Fatalf("read ffuf endpoint: %v", err)
	}
	if ffufURL != "https://"+ffufHost+"/admin" {
		t.Fatalf("ffuf endpoint url = %q", ffufURL)
	}
	var leakedAssets int
	if err := testQueryRow(d, `SELECT count(*) FROM assets WHERE url LIKE '%user:pass@%' OR COALESCE(domain,'') LIKE '%user:pass@%'`).Scan(&leakedAssets); err != nil {
		t.Fatalf("check asset credential leak: %v", err)
	}
	if leakedAssets != 0 {
		t.Fatalf("assets leaked URL credentials: %d", leakedAssets)
	}
}

func TestIngestBbotScopesOverlongAndFacts(t *testing.T) {
	d, toolSet, taskID, explorationID, suffix, cleanup := setupIngestTest(t)
	defer cleanup()
	runDir := t.TempDir()
	inScopeHost := "in-scope-" + suffix + ".example.com"
	webHost := "web-" + suffix + ".example.com"
	outOfScopeHost := "out-of-scope-" + suffix + ".example.com"
	intelHost := "intel-" + suffix + ".example.com"

	overlong := `{"type":"DNS_NAME","data":"` + strings.Repeat("a", maxBbotLineBytes+1024) + `","scope_distance":0}`
	lines := []string{
		`{"type":"DNS_NAME","data":"` + inScopeHost + `","scope_distance":0,"module":"incoming_dns"}`,
		`{"type":"URL","data":"https://user:pass@` + inScopeHost + `/app","scope_distance":0,"module":"httpx"}`,
		`{"type":"IP_ADDRESS","data":"198.51.100.44","scope_distance":0,"module":"ip"}`,
		`{"type":"HTTP_RESPONSE","data":{"url":"https://user:pass@` + webHost + `/login","status_code":200,"content_length":99,"title":"BBoT page","host":"198.51.100.45"},"scope_distance":0,"module":"httpx"}`,
		`{"type":"OPEN_TCP_PORT","data":"198.51.100.44:22","scope_distance":0,"module":"portscan"}`,
		overlong,
		`{"type":"DNS_NAME","data":"` + outOfScopeHost + `","scope_distance":1,"module":"dns"}`,
		`{"type":"URL","data":"https://user:pass@` + intelHost + `/secret","scope_distance":2,"module":"httpx"}`,
	}
	if err := os.WriteFile(filepath.Join(runDir, "bbot.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, summary := callIngestTool(t, toolSet.IngestBbotTool(), map[string]any{
		"file_path": "bbot.jsonl",
	}, runDir)
	if summaryInt(summary, "overlong_lines") != 1 || summaryInt(summary, "parsed") != 7 || summaryInt(summary, "in_scope_events") != 5 || summaryInt(summary, "out_of_scope_events") != 2 || summaryInt(summary, "facts") != 2 {
		t.Fatalf("bbot summary = %v", summary)
	}
	if summaryInt(summary, "assets") < 5 {
		t.Fatalf("bbot assets = %d, want at least 5", summaryInt(summary, "assets"))
	}

	var inScopeAssets int
	if err := testQueryRow(d, `SELECT count(*) FROM assets WHERE domain LIKE $1 OR url LIKE $1`, "%"+inScopeHost+"%").Scan(&inScopeAssets); err != nil {
		t.Fatalf("count in-scope assets: %v", err)
	}
	if inScopeAssets == 0 {
		t.Fatalf("in-scope bbot event was not inserted as an asset")
	}
	var storedURL string
	if err := testQueryRow(d, `SELECT COALESCE(url,'') FROM assets WHERE type='service' AND url LIKE $1 LIMIT 1`, "%"+inScopeHost+"/app%").Scan(&storedURL); err != nil {
		t.Fatalf("read bbot URL asset: %v", err)
	}
	if storedURL != "https://"+inScopeHost+"/app" {
		t.Fatalf("bbot URL asset = %q, want stripped URL", storedURL)
	}
	var webStatus int
	if err := testQueryRow(d, `SELECT COALESCE(status_code,0) FROM assets WHERE type='service' AND url LIKE $1`, "%"+webHost+"/login").Scan(&webStatus); err != nil {
		t.Fatalf("read bbot HTTP_RESPONSE asset: %v", err)
	}
	if webStatus != 200 {
		t.Fatalf("bbot HTTP_RESPONSE status = %d, want 200", webStatus)
	}

	for _, host := range []string{outOfScopeHost, intelHost} {
		var assetCount int
		if err := testQueryRow(d, `SELECT count(*) FROM assets WHERE domain LIKE $1 OR url LIKE $1`, "%"+host+"%").Scan(&assetCount); err != nil {
			t.Fatalf("count out-of-scope assets: %v", err)
		}
		if assetCount != 0 {
			t.Fatalf("out-of-scope host %s reached asset storage (%d rows)", host, assetCount)
		}
		var scopeCount int
		if err := testQueryRow(d, `SELECT count(*) FROM task_scope WHERE task_id=$1 AND domain LIKE $2`, taskID, "%"+host+"%").Scan(&scopeCount); err != nil {
			t.Fatalf("count out-of-scope scope rows: %v", err)
		}
		if scopeCount != 0 {
			t.Fatalf("out-of-scope host %s was auto-scoped (%d rows)", host, scopeCount)
		}
	}
	var outFactSummaries []string
	rows, err := testQuery(d, `SELECT COALESCE(json_extract(payload, '$.summary'), '') FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND (payload LIKE $2 OR payload LIKE $3)`, explorationID, "%out-of-scope%", "%intel-%").Rows()
	if err != nil {
		t.Fatalf("query bbot facts: %v", err)
	}
	for rows.Next() {
		var summaryText string
		if err := rows.Scan(&summaryText); err != nil {
			rows.Close()
			t.Fatalf("scan bbot fact: %v", err)
		}
		outFactSummaries = append(outFactSummaries, summaryText)
	}
	rows.Close()
	if len(outFactSummaries) != 2 {
		t.Fatalf("out-of-scope intel facts = %d (%v), want 2", len(outFactSummaries), outFactSummaries)
	}
	var intelFactPayload string
	if err := testQueryRow(d, `SELECT payload FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload LIKE $2 LIMIT 1`, explorationID, "%"+intelHost+"%").Scan(&intelFactPayload); err != nil {
		t.Fatalf("read intel fact payload: %v", err)
	}
	if strings.Contains(intelFactPayload, "user:pass@") {
		t.Fatalf("intel fact leaked URL credentials: %s", intelFactPayload)
	}
	if !strings.Contains(intelFactPayload, `"probed":false`) && !strings.Contains(intelFactPayload, `"probed": false`) {
		t.Fatalf("intel fact missing probed:false marker: %s", intelFactPayload)
	}
}

func TestIngestRejectsSymlinkHardlinkNonRegularAndOversize(t *testing.T) {
	runDir := t.TempDir()
	source := filepath.Join(runDir, "source.jsonl")
	if err := os.WriteFile(source, []byte(`{"url":"https://ok.example.com","status_code":200}`), 0o644); err != nil {
		t.Fatal(err)
	}
	hardSource := filepath.Join(runDir, "hard-source.jsonl")
	if err := os.WriteFile(hardSource, []byte(`{"url":"https://hard.example.com","status_code":200}`), 0o644); err != nil {
		t.Fatal(err)
	}
	hardLink := filepath.Join(runDir, "hard.jsonl")
	symlinkCreated := os.Symlink(source, filepath.Join(runDir, "link.jsonl")) == nil
	hardlinkCreated := os.Link(hardSource, hardLink) == nil
	if err := os.Mkdir(filepath.Join(runDir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	largePath := filepath.Join(runDir, "large.json")
	largeFile, err := os.Create(largePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := largeFile.Truncate(maxScanIngestBytes + 1); err != nil {
		_ = largeFile.Close()
		t.Fatal(err)
	}
	if err := largeFile.Close(); err != nil {
		t.Fatal(err)
	}

	toolSet := NewToolSet(nil, "worker")
	type rejectionCase struct {
		tool    actool.CoreTool
		payload map[string]any
		want    string
	}
	cases := []rejectionCase{
		{toolSet.IngestScanOutputTool(), map[string]any{"format": "httpx_jsonl", "file_path": "subdir"}, "not a regular file"},
		{toolSet.IngestBbotTool(), map[string]any{"file_path": "../outside.jsonl"}, "illegal path component"},
		{toolSet.IngestScanOutputTool(), map[string]any{"format": "ffuf_json", "file_path": "large.json"}, "32 MiB"},
	}
	if symlinkCreated {
		cases = append(cases, rejectionCase{toolSet.IngestScanOutputTool(), map[string]any{"format": "httpx_jsonl", "file_path": "link.jsonl"}, "symlink"})
	}
	if hardlinkCreated {
		cases = append(cases, rejectionCase{toolSet.IngestBbotTool(), map[string]any{"file_path": "hard.jsonl"}, "hardlink"})
	}
	for _, tc := range cases {
		raw, _ := json.Marshal(tc.payload)
		result, err := tc.tool.Call(context.Background(), raw, &actool.ToolContext{WorkingDir: runDir})
		if err != nil {
			t.Fatalf("%s returned transport error for %v: %v", tc.tool.Name(), tc.payload, err)
		}
		if !result.IsError {
			t.Fatalf("%s accepted unsafe input %v: %q", tc.tool.Name(), tc.payload, result.Flatten())
		}
		if !strings.Contains(result.Flatten(), tc.want) {
			t.Fatalf("%s error %q lacks %q", tc.tool.Name(), result.Flatten(), tc.want)
		}
	}
}

func TestURLUserinfoStripped(t *testing.T) {
	urlCases := []struct {
		raw  string
		want string
	}{
		{"https://user:pass@example.com/app", "https://example.com/app"},
		{"http://token@example.com/path?q=1", "http://example.com/path?q=1"},
		{"https://user:pass@host:bad port/app", "https://host:bad port/app"},
		{"http://user:pass@[::1", "http://[::1"},
		{"https://example.com/path", "https://example.com/path"},
	}
	for _, tc := range urlCases {
		if got := db.StripURLUserinfo(tc.raw); got != tc.want {
			t.Fatalf("StripURLUserinfo(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	d, _, _, _, suffix, cleanup := setupIngestTest(t)
	defer cleanup()
	httpsID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://user:pass@url-" + suffix + ".example.com/app",
	})
	if err != nil {
		t.Fatalf("UpsertHTTPService: %v", err)
	}
	var storedHTTPS string
	if err := testQueryRow(d, `SELECT COALESCE(url,'') FROM assets WHERE id=$1`, httpsID).Scan(&storedHTTPS); err != nil {
		t.Fatalf("read https asset: %v", err)
	}
	if storedHTTPS != "https://url-"+suffix+".example.com/app" {
		t.Fatalf("stored https url = %q", storedHTTPS)
	}
	endpointID, err := d.Assets().UpsertEndpoint(db.UpsertEndpointReq{
		URL: "http://user:pass@endpoint-" + suffix + ".example.com/x", Method: "GET",
	})
	if err != nil {
		t.Fatalf("UpsertEndpoint: %v", err)
	}
	var storedEndpoint string
	if err := testQueryRow(d, `SELECT COALESCE(url,'') FROM assets WHERE id=$1`, endpointID).Scan(&storedEndpoint); err != nil {
		t.Fatalf("read endpoint asset: %v", err)
	}
	if storedEndpoint != "http://endpoint-"+suffix+".example.com/x" {
		t.Fatalf("stored endpoint url = %q", storedEndpoint)
	}
	malformedID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://user:pass@[::1",
	})
	if err != nil {
		t.Fatalf("UpsertHTTPService malformed: %v", err)
	}
	var storedMalformed string
	if err := testQueryRow(d, `SELECT COALESCE(url,'') FROM assets WHERE id=$1`, malformedID).Scan(&storedMalformed); err != nil {
		t.Fatalf("read malformed https asset: %v", err)
	}
	if strings.Contains(storedMalformed, "user:pass@") || storedMalformed != "https://[::1" {
		t.Fatalf("stored malformed url = %q", storedMalformed)
	}
}
