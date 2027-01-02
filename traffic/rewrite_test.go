package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestRewriteRuleValidationLimitsAndSensitivePreservation(t *testing.T) {
	rule := NormalizeRewriteRule(RewriteRule{
		Name:     "add auth",
		Phase:    RewritePhaseRequest,
		Matchers: []Matcher{{Type: "host", Value: "api.example.com"}},
		Actions:  []Action{{Type: "set_header", Header: "Authorization", Value: "Bearer secret", Sensitive: true}},
	})
	if err := ValidateRewriteRule(rule); err != nil {
		t.Fatalf("ValidateRewriteRule: %v", err)
	}

	tooMany := make([]RewriteRule, 0, MaxRewriteRules+1)
	for index := 0; index <= MaxRewriteRules; index++ {
		tooMany = append(tooMany, RewriteRule{
			ID: fmt.Sprintf("r%03d", index+1), Name: "rule", Priority: index, Phase: RewritePhaseRequest,
			Matchers: []Matcher{{Type: "host", Value: "example.com"}},
			Actions:  []Action{{Type: "set_header", Header: "X-Rule", Value: "1"}},
		})
	}
	if _, err := CompileRuleSet(tooMany); err == nil {
		t.Fatal("CompileRuleSet accepted more than 100 rules")
	}

	tooManyEnabled := append([]RewriteRule(nil), tooMany[:MaxEnabledRewriteRules+1]...)
	for index := range tooManyEnabled {
		tooManyEnabled[index].Enabled = true
	}
	if _, err := CompileRuleSet(tooManyEnabled); err == nil {
		t.Fatal("CompileRuleSet accepted more than 50 enabled rules")
	}

	invalidRegex := RewriteRule{
		Name: "bad regex", Phase: RewritePhaseRequest,
		Matchers: []Matcher{{Type: "path", Value: "(", Regex: true}},
		Actions:  []Action{{Type: "set_header", Header: "X-Test", Value: "1"}},
	}
	if err := ValidateRewriteRule(NormalizeRewriteRule(invalidRegex)); err == nil {
		t.Fatal("ValidateRewriteRule accepted an invalid matcher regex")
	}

	masked := MaskRewriteRule(rule)
	if masked.Actions[0].Value == "Bearer secret" || masked.Actions[0].Value != MaskedRewriteActionValue {
		t.Fatalf("MaskRewriteRule value = %q", masked.Actions[0].Value)
	}

	echoed := rule
	echoed.Actions = []Action{{Type: "set_header", Header: "Authorization", Value: MaskedRewriteActionValue, Sensitive: true}}
	resolved, err := ResolveSensitiveActions(echoed, rule)
	if err != nil || resolved.Actions[0].Value != "Bearer secret" {
		t.Fatalf("ResolveSensitiveActions preserve = %+v, %v", resolved, err)
	}
	if _, err := ResolveSensitiveActions(echoed, ruleWithHost(rule, "evil.example.com")); err == nil {
		t.Fatal("host matcher change accepted while keeping a stored sensitive value")
	}
	retargeted := echoed
	retargeted.Matchers = []Matcher{{Type: "host", Value: "evil.example.com"}}
	if _, err := ResolveSensitiveActions(retargeted, rule); err == nil {
		t.Fatal("host matcher change accepted while keeping a stored sensitive value")
	}
	resupplied := retargeted
	resupplied.Actions = []Action{{Type: "set_header", Header: "Authorization", Value: "Bearer new", Sensitive: true}}
	if _, err := ResolveSensitiveActions(resupplied, rule); err != nil {
		t.Fatalf("resupplied secret rejected: %v", err)
	}
}

func ruleWithHost(rule RewriteRule, host string) RewriteRule {
	updated := rule
	updated.Matchers = []Matcher{{Type: "host", Value: host}}
	return updated
}

func TestRewriteApplyRequestAndResponsePreservesEncodedPathAndForceQuery(t *testing.T) {
	rules := []RewriteRule{
		{
			ID: "r1", Name: "request rewrite", Enabled: true, Priority: 10, Phase: RewritePhaseRequest,
			Matchers: []Matcher{{Type: "host", Value: "example.com"}, {Type: "path", Value: "/api/a%2Fb"}},
			Actions: []Action{
				{Type: "set_header", Header: "X-Added", Value: "yes"},
				{Type: "set_query", Name: "q", Value: "two words"},
			},
		},
		{
			ID: "r2", Name: "force query rewrite", Enabled: true, Priority: 5, Phase: RewritePhaseRequest,
			Matchers: []Matcher{{Type: "host", Value: "example.com"}, {Type: "path", Value: "/forced"}},
			Actions:  []Action{{Type: "remove_query", Name: "only"}},
		},
		{
			ID: "r3", Name: "response rewrite", Enabled: true, Priority: 1, Phase: RewritePhaseResponse,
			Matchers: []Matcher{{Type: "status", Value: "200"}},
			Actions: []Action{
				{Type: "set_header", Header: "X-Resp", Value: "rewritten"},
				{Type: "replace_body", Regex: "old", Value: "new"},
			},
		},
	}
	set, err := CompileRuleSet(rules)
	if err != nil {
		t.Fatalf("CompileRuleSet: %v", err)
	}
	if set.RequestRuleCount() != 2 || set.ResponseRuleCount() != 1 {
		t.Fatalf("counts request=%d response=%d", set.RequestRuleCount(), set.ResponseRuleCount())
	}

	targetURL, err := url.Parse("https://example.com/api/a%2Fb?x=1")
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{}
	body := []byte("old-body")
	applied, sensitive, bodyChanged := set.ApplyRequest(http.MethodGet, targetURL, header, &body)
	if len(applied) != 1 || applied[0] != "r1" || len(sensitive) != 0 || bodyChanged {
		t.Fatalf("ApplyRequest applied=%v sensitive=%v bodyChanged=%v", applied, sensitive, bodyChanged)
	}
	if targetURL.EscapedPath() != "/api/a%2Fb" {
		t.Fatalf("escaped path = %q, want /api/a%%2Fb", targetURL.EscapedPath())
	}
	if header.Get("X-Added") != "yes" || targetURL.Query().Get("q") != "two words" || targetURL.Query().Get("x") != "1" {
		t.Fatalf("request not rewritten header=%v url=%s", header, targetURL.String())
	}

	forced, err := url.Parse("https://example.com/forced?only=1")
	if err != nil {
		t.Fatal(err)
	}
	forced.ForceQuery = true
	forcedHeader := http.Header{}
	forcedBody := []byte{}
	applied, _, _ = set.ApplyRequest(http.MethodGet, forced, forcedHeader, &forcedBody)
	if len(applied) != 1 || applied[0] != "r2" {
		t.Fatalf("forced query applied=%v", applied)
	}
	if !forced.ForceQuery || forced.RawQuery != "" || forced.EscapedPath() != "/forced" {
		t.Fatalf("forced query state ForceQuery=%v RawQuery=%q path=%q string=%q", forced.ForceQuery, forced.RawQuery, forced.EscapedPath(), forced.String())
	}
	if !strings.HasSuffix(forced.String(), "/forced?") {
		t.Fatalf("forced query URL string = %q", forced.String())
	}

	responseHeader := http.Header{}
	responseBody := []byte("old-body")
	applied, _, bodyChanged = set.ApplyResponse(http.MethodGet, targetURL, http.StatusOK, responseHeader, &responseBody)
	if len(applied) != 1 || applied[0] != "r3" || !bodyChanged {
		t.Fatalf("ApplyResponse applied=%v bodyChanged=%v", applied, bodyChanged)
	}
	if responseHeader.Get("X-Resp") != "rewritten" || string(responseBody) != "new-body" {
		t.Fatalf("response not rewritten header=%v body=%q", responseHeader, responseBody)
	}
	if responseHeader.Get("Content-Length") != "" {
		t.Fatal("unexpected Content-Length header")
	}
}

func TestRewriteLiveProxyAuditAndReplayNonceSkip(t *testing.T) {
	var mutex sync.Mutex
	var targetURI, targetAuth, targetAdded string
	var targetCalls int
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mutex.Lock()
		targetURI = request.RequestURI
		targetAuth = request.Header.Get("Authorization")
		targetAdded = request.Header.Get("X-Added")
		targetCalls++
		mutex.Unlock()
		writer.Header().Set("Content-Type", "text/plain")
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "original-body")
	}))
	t.Cleanup(target.Close)

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := probe.Addr().String()
	probe.Close()
	store, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if store.proxy != nil {
			_ = store.proxy.Close()
		}
		_ = store.Close()
	})
	if err := store.SetRewriteRules([]RewriteRule{
		{
			ID: "r11", Name: "request rewrite", Enabled: true, Priority: 20, Phase: RewritePhaseRequest,
			Matchers: []Matcher{{Type: "host", Value: "127.0.0.1"}},
			Actions: []Action{
				{Type: "set_header", Header: "X-Added", Value: "yes"},
				{Type: "set_header", Header: "Authorization", Value: "Bearer top-secret-rewrite-token", Sensitive: true},
				{Type: "set_query", Name: "added", Value: "1"},
			},
		},
		{
			ID: "r12", Name: "response rewrite", Enabled: true, Priority: 10, Phase: RewritePhaseResponse,
			Matchers: []Matcher{{Type: "status", Value: "200"}},
			Actions: []Action{
				{Type: "set_header", Header: "X-Resp-Rewritten", Value: "yes"},
				{Type: "replace_body", Regex: "original-body", Value: "rewritten-body"},
			},
		},
	}); err != nil {
		t.Fatalf("SetRewriteRules: %v", err)
	}
	go func() { _ = store.Start() }()
	waitForRewriteProxy(t, proxyAddr)

	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
	requestURL := target.URL + "/encoded/a%2Fb?keep=1"
	request, err := http.NewRequest(http.MethodGet, requestURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer original")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	responseBody, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || string(responseBody) != "rewritten-body" {
		t.Fatalf("client response status=%d body=%q err=%v", response.StatusCode, responseBody, readErr)
	}
	if response.Header.Get("X-Resp-Rewritten") != "yes" {
		t.Fatalf("response header = %v", response.Header)
	}
	mutex.Lock()
	seenURI, seenAuth, seenAdded := targetURI, targetAuth, targetAdded
	mutex.Unlock()
	if !strings.HasPrefix(seenURI, "/encoded/a%2Fb?") || !strings.Contains(seenURI, "added=1") || !strings.Contains(seenURI, "keep=1") {
		t.Fatalf("target saw RequestURI %q", seenURI)
	}
	if seenAuth != "Bearer top-secret-rewrite-token" || seenAdded != "yes" {
		t.Fatalf("target auth=%q added=%q", seenAuth, seenAdded)
	}

	rows, total, err := store.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("Page rows=%v total=%d err=%v", rows, total, err)
	}
	exchangeID := rows[0].ID
	ruleIDs, err := store.RewriteRuleIDsForExchange(exchangeID)
	if err != nil || len(ruleIDs) != 2 || ruleIDs[0] != "r11" || ruleIDs[1] != "r12" {
		t.Fatalf("exchange rewrite ids=%v err=%v", ruleIDs, err)
	}
	rewrittenRows, rewrittenTotal, err := store.PageWithRewrite(PageQuery{RespMin: -1, RespMax: -1}, "rewritten", 0, 10)
	if err != nil || rewrittenTotal != 1 || len(rewrittenRows) != 1 || !rewrittenRows[0].Rewritten {
		t.Fatalf("rewritten filter rows=%+v total=%d err=%v", rewrittenRows, rewrittenTotal, err)
	}
	originalRows, originalTotal, err := store.PageWithRewrite(PageQuery{RespMin: -1, RespMax: -1}, "original", 0, 10)
	if err != nil || originalTotal != 0 || len(originalRows) != 0 {
		t.Fatalf("original filter rows=%+v total=%d err=%v", originalRows, originalTotal, err)
	}
	if entries, snapshotBytes := store.RewriteSnapshotUsage(); entries != 0 || snapshotBytes != 0 {
		t.Fatalf("snapshot buffer leaked entries=%d bytes=%d", entries, snapshotBytes)
	}
	if counters := store.RewriteCounters(); counters.RequestApplied != 1 || counters.ResponseApplied != 1 {
		t.Fatalf("rewrite counters = %+v", counters)
	}

	var pendingIndex string
	if err := store.DB().QueryRow(`SELECT body_text FROM ex_fts_pending WHERE exchange_id=?`, exchangeID).Scan(&pendingIndex); err == nil {
		if strings.Contains(pendingIndex, "top-secret-rewrite-token") {
			t.Fatal("rewritten sensitive value entered the pending search index")
		}
	}
	if bodyRows, bodyTotal, err := store.Page(PageQuery{Host: "127.0.0.1", Body: "top-secret-rewrite-token", RespMin: -1, RespMax: -1}, 0, 10); err != nil || bodyTotal != 0 || len(bodyRows) != 0 {
		t.Fatalf("sensitive rewrite value is searchable rows=%v total=%d err=%v", bodyRows, bodyTotal, err)
	}

	var getResultText string
	for _, tool := range store.Tools() {
		if tool.Name() != "traffic_get" {
			continue
		}
		payload, _ := json.Marshal(map[string]string{"id": exchangeID})
		result, err := tool.Call(context.Background(), payload, nil)
		if err != nil {
			t.Fatalf("traffic_get: %v", err)
		}
		getResultText = result.Flatten()
	}
	if !strings.Contains(getResultText, "REWRITTEN: rule_ids=r11,r12") {
		t.Fatalf("traffic_get missing REWRITTEN line: %s", getResultText)
	}

	bypassURL := target.URL + "/bypass"
	bypass, err := http.NewRequest(http.MethodGet, bypassURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	bypass.Header.Set("Authorization", "Bearer original")
	bypass.Header.Set(ReplayNonceHeader, "skip-rules")
	bypassResponse, err := client.Do(bypass)
	if err != nil {
		t.Fatalf("bypass request: %v", err)
	}
	bypassBody, readErr := io.ReadAll(bypassResponse.Body)
	bypassResponse.Body.Close()
	if readErr != nil || string(bypassBody) != "original-body" || bypassResponse.Header.Get("X-Resp-Rewritten") != "" {
		t.Fatalf("bypass response status=%d body=%q headers=%v err=%v", bypassResponse.StatusCode, bypassBody, bypassResponse.Header, readErr)
	}
	mutex.Lock()
	seenURI, seenAuth, seenAdded = targetURI, targetAuth, targetAdded
	mutex.Unlock()
	if seenURI != "/bypass" || seenAuth != "Bearer original" || seenAdded != "" {
		t.Fatalf("bypass target saw uri=%q auth=%q added=%q", seenURI, seenAuth, seenAdded)
	}
	rows, total, err = store.Page(PageQuery{Host: "127.0.0.1", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 2 {
		t.Fatalf("after bypass rows=%v total=%d err=%v", rows, total, err)
	}
	originalRows, originalTotal, err = store.PageWithRewrite(PageQuery{RespMin: -1, RespMax: -1}, "original", 0, 10)
	if err != nil || originalTotal != 1 || len(originalRows) != 1 || originalRows[0].ID == exchangeID {
		t.Fatalf("original filter after bypass rows=%+v total=%d err=%v", originalRows, originalTotal, err)
	}
	if counters := store.RewriteCounters(); counters.Skipped == 0 {
		t.Fatalf("rewrite skipped counter did not increase: %+v", counters)
	}
}

func waitForRewriteProxy(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		connection, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			connection.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("recording proxy did not start listening")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRewriteSkipsLargeResponsesAndWebSocketsAndCapsSnapshots(t *testing.T) {
	store, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.SetRewriteRules([]RewriteRule{{
		ID: "r21", Name: "response", Enabled: true, Phase: RewritePhaseResponse,
		Matchers: []Matcher{{Type: "status", Value: "200"}},
		Actions:  []Action{{Type: "set_header", Header: "X-Rewritten", Value: "yes"}},
	}}); err != nil {
		t.Fatalf("SetRewriteRules: %v", err)
	}
	requestURL, err := url.Parse("https://example.com/large")
	if err != nil {
		t.Fatal(err)
	}
	largeFlow := &mproxy.Flow{
		Request:  &mproxy.Request{Method: http.MethodGet, URL: requestURL, Header: http.Header{}},
		Response: &mproxy.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: bytes.Repeat([]byte("a"), MaxRewriteResponseBytes)},
	}
	store.applyResponseRewrite(largeFlow)
	if largeFlow.Response.Header.Get("X-Rewritten") != "" {
		t.Fatal("response >= 5 MiB was rewritten")
	}
	store.dropRewriteState(largeFlow)

	websocketURL, err := url.Parse("https://example.com/socket")
	if err != nil {
		t.Fatal(err)
	}
	websocketFlow := &mproxy.Flow{
		Request: &mproxy.Request{
			Method: http.MethodGet, URL: websocketURL,
			Header: http.Header{"Upgrade": []string{"websocket"}, "Connection": []string{"Upgrade"}},
		},
		Response: &mproxy.Response{StatusCode: http.StatusSwitchingProtocols, Header: http.Header{}, Body: []byte("handshake")},
	}
	store.applyResponseRewrite(websocketFlow)
	if websocketFlow.Response.Header.Get("X-Rewritten") != "" {
		t.Fatal("WebSocket handshake was rewritten")
	}
	store.dropRewriteState(websocketFlow)
	if counters := store.RewriteCounters(); counters.Skipped == 0 {
		t.Fatalf("skipped counter = %+v", counters)
	}

	for index := 0; index < MaxOriginalRewriteSnapshots+50; index++ {
		flow := &mproxy.Flow{}
		snapshot := &originalRequestSnapshot{URL: "https://example.com/", Head: "GET /", Body: []byte("x"), bytes: 32}
		store.attachOriginalSnapshot(flow, snapshot)
	}
	entries, snapshotBytes := store.RewriteSnapshotUsage()
	if entries > MaxOriginalRewriteSnapshots || snapshotBytes > MaxOriginalRewriteSnapshotBytes {
		t.Fatalf("snapshot buffer exceeded caps entries=%d bytes=%d", entries, snapshotBytes)
	}
	oversized := &originalRequestSnapshot{URL: "u", Head: "h", Body: bytes.Repeat([]byte("x"), MaxOriginalRewriteSnapshotBytes+1)}
	oversized.bytes = int64(len(oversized.Body))
	beforeEntries, beforeBytes := store.RewriteSnapshotUsage()
	store.attachOriginalSnapshot(&mproxy.Flow{}, oversized)
	afterEntries, afterBytes := store.RewriteSnapshotUsage()
	if afterEntries != beforeEntries || afterBytes != beforeBytes {
		t.Fatalf("oversized snapshot was admitted entries=%d->%d bytes=%d->%d", beforeEntries, afterEntries, beforeBytes, afterBytes)
	}
}

func TestRewriteArchiveV2RoundTripAndV1Compatibility(t *testing.T) {
	store, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const exchangeID = "rewrite-archive-1"
	const host = "rewrite-archive.example"
	if _, err := store.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, exchangeID, 10, host, "GET", "/", "https://"+host+"/", 200, "text/plain", 1, 2, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		exchangeID, "GET / HTTP/1.1", []byte("r"), "HTTP 200", []byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,rule_id) VALUES(?,?),(?,?)`,
		exchangeID, "r07", exchangeID, "r03"); err != nil {
		t.Fatal(err)
	}
	archiveDir := filepath.Join(t.TempDir(), "traffic")
	count, err := store.ExportHosts([]string{host}, archiveDir)
	if err != nil || count != 1 {
		t.Fatalf("ExportHosts count=%d err=%v", count, err)
	}
	raw, err := os.ReadFile(filepath.Join(archiveDir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Version != 2 || len(snapshot.Exchanges) != 1 {
		t.Fatalf("archive snapshot=%+v", snapshot)
	}
	exported := snapshot.Exchanges[0]
	if !exported.Rewritten || len(exported.RewriteRuleIDs) != 2 || exported.RewriteRuleIDs[0] != "r03" || exported.RewriteRuleIDs[1] != "r07" {
		t.Fatalf("exported rewrite metadata=%+v", exported)
	}

	importedStore, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = importedStore.Close() })
	imported, err := importedStore.ImportArchive(archiveDir)
	if err != nil || imported != 1 {
		t.Fatalf("ImportArchive imported=%d err=%v", imported, err)
	}
	ruleIDs, err := importedStore.RewriteRuleIDsForExchange(exchangeID)
	if err != nil || len(ruleIDs) != 2 || ruleIDs[0] != "r03" || ruleIDs[1] != "r07" {
		t.Fatalf("imported rewrite ids=%v err=%v", ruleIDs, err)
	}
	rows, total, err := importedStore.PageWithRewrite(PageQuery{RespMin: -1, RespMax: -1}, "rewritten", 0, 10)
	if err != nil || total != 1 || len(rows) != 1 || !rows[0].Rewritten {
		t.Fatalf("imported rewritten filter rows=%+v total=%d err=%v", rows, total, err)
	}

	v1Dir := filepath.Join(t.TempDir(), "v1")
	if err := os.MkdirAll(v1Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	v1 := ArchiveSnapshot{Version: 1, Exchanges: []ArchiveExchange{{
		ID: "legacy-rewrite-1", TS: 5, Host: host, Method: "GET", URLTemplate: "/", URL: "https://" + host + "/",
		Status: 200, ContentType: "text/plain", ReqLen: 1, RespLen: 2,
		ReqHead: "GET / HTTP/1.1", RespHead: "HTTP 200", RespBody: []byte("ok"),
	}}}
	v1Raw, err := json.Marshal(v1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Dir, "traffic.json"), v1Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	imported, err = importedStore.ImportArchive(v1Dir)
	if err != nil || imported != 1 {
		t.Fatalf("v1 ImportArchive imported=%d err=%v", imported, err)
	}
	if _, _, err := importedStore.Get("legacy-rewrite-1"); err != nil {
		t.Fatalf("v1 imported exchange unreadable: %v", err)
	}
	legacyIDs, err := importedStore.RewriteRuleIDsForExchange("legacy-rewrite-1")
	if err != nil || len(legacyIDs) != 0 {
		t.Fatalf("v1 exchange rewrite ids=%v err=%v", legacyIDs, err)
	}
}
