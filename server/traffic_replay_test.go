package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/RabbITCybErSeC/IMTREX/traffic"
	"github.com/gin-gonic/gin"
)

type replayCapture struct {
	mutex   sync.Mutex
	method  string
	path    string
	headers http.Header
	body    string
	calls   int
}

func (capture *replayCapture) server(t *testing.T) *httptest.Server {
	t.Helper()
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		capture.mutex.Lock()
		capture.method = request.Method
		capture.path = request.URL.Path
		capture.headers = request.Header.Clone()
		capture.body = string(body)
		capture.calls++
		capture.mutex.Unlock()
		writer.Header().Set("Content-Type", "text/plain")
		writer.Header().Set("X-Replay-Target", "yes")
		writer.WriteHeader(http.StatusCreated)
		_, _ = writer.Write([]byte("replayed-ok"))
	}))
	t.Cleanup(target.Close)
	return target
}

func (capture *replayCapture) snapshot() (method, path string, headers http.Header, body string, calls int) {
	capture.mutex.Lock()
	defer capture.mutex.Unlock()
	return capture.method, capture.path, capture.headers.Clone(), capture.body, capture.calls
}

func newTrafficReplayTestEngine(t *testing.T) (*traffic.Traffic, *gin.Engine) {
	t.Helper()
	store, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	server := &Server{m: &Manager{traffic: store}}
	engine := api.NewEngine()
	api.NewExplorationHandler(newExplorationService(server)).RegisterRoutes(engine)
	return store, engine
}

func performReplayRequest(engine *gin.Engine, method, path string, body any) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		switch value := body.(type) {
		case string:
			reader = strings.NewReader(value)
		case []byte:
			reader = bytes.NewReader(value)
		default:
			raw, _ := json.Marshal(value)
			reader = bytes.NewReader(raw)
		}
	}
	request := httptest.NewRequest(method, path, reader)
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, request)
	return recorder
}

func TestReplayEndpointRejectsInvalidRequestsAndForwards(t *testing.T) {
	store, engine := newTrafficReplayTestEngine(t)
	capture := &replayCapture{}
	target := capture.server(t)

	invalidCases := []struct {
		name string
		body map[string]any
	}{
		{name: "invalid method", body: map[string]any{"method": "GET / HTTP/1.1", "url": target.URL}},
		{name: "crlf header", body: map[string]any{"method": "GET", "url": target.URL, "headers": map[string]string{"X-Bad": "a\r\nInjected: 1"}}},
		{name: "nul header", body: map[string]any{"method": "GET", "url": target.URL, "headers": map[string]string{"X-Bad": "a\x00b"}}},
		{name: "invalid header name", body: map[string]any{"method": "GET", "url": target.URL, "headers": map[string]string{"Bad Header": "value"}}},
		{name: "invalid url", body: map[string]any{"method": "GET", "url": "ftp://example.com/file"}},
	}
	for _, testCase := range invalidCases {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := performReplayRequest(engine, http.MethodPost, "/api/traffic/replay", testCase.body)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=400 body=%s", recorder.Code, recorder.Body.String())
			}
		})
	}
	if _, _, _, _, calls := capture.snapshot(); calls != 0 {
		t.Fatalf("invalid replay requests reached the target %d times", calls)
	}

	recorder := performReplayRequest(engine, http.MethodPost, "/api/traffic/replay", map[string]any{
		"method": "POST",
		"url":    target.URL + "/edited",
		"headers": map[string]string{
			"X-Edited":              "yes",
			"X-IMTREX-Replay-Nonce": "forged",
		},
		"body": "hello",
	})
	if recorder.Code != http.StatusOK {
		t.Fatalf("reply status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["status"] != float64(http.StatusCreated) || payload["body"] != "replayed-ok" {
		t.Fatalf("replay payload=%v", payload)
	}
	method, path, headers, body, calls := capture.snapshot()
	if calls != 1 || method != "POST" || path != "/edited" || body != "hello" || headers.Get("X-Edited") != "yes" {
		t.Fatalf("target saw method=%s path=%s headers=%v body=%q calls=%d", method, path, headers, body, calls)
	}
	if headers.Get(traffic.ReplayNonceHeader) != "" {
		t.Fatalf("target received the internal replay nonce header")
	}

	if err := store.RecordExternal(traffic.ExternalExchange{
		Method:     "GET",
		URL:        target.URL + "/stored",
		Status:     200,
		ReqHeaders: http.Header{"X-Stored": []string{"one"}, "Accept": []string{"*/*"}},
		ReqBody:    []byte("stored-body"),
		RespBody:   []byte("stored-reply"),
	}); err != nil {
		t.Fatalf("RecordExternal: %v", err)
	}
	rows, _, err := store.Page(traffic.PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("stored rows=%v err=%v", rows, err)
	}
	recorder = performReplayRequest(engine, http.MethodPost, "/api/traffic/replay", map[string]any{"id": rows[0].ID})
	if recorder.Code != http.StatusOK {
		t.Fatalf("stored replay status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	method, path, headers, body, calls = capture.snapshot()
	if calls != 2 || method != "GET" || path != "/stored" || headers.Get("X-Stored") != "one" || body != "stored-body" {
		t.Fatalf("stored replay method=%s path=%s headers=%v body=%q calls=%d", method, path, headers, body, calls)
	}

	recorder = performReplayRequest(engine, http.MethodPost, "/api/traffic/replay", map[string]any{
		"id":     rows[0].ID,
		"method": "PUT",
		"headers": map[string]string{
			"X-New": "value",
		},
		"body":        "override",
		"apply_rules": true,
	})
	if recorder.Code != http.StatusOK {
		t.Fatalf("edited replay status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	method, path, headers, body, calls = capture.snapshot()
	if calls != 3 || method != "PUT" || path != "/stored" || headers.Get("X-New") != "value" || headers.Get("X-Stored") != "" || body != "override" {
		t.Fatalf("edited replay method=%s path=%s headers=%v body=%q calls=%d", method, path, headers, body, calls)
	}
	if headers.Get(traffic.ReplayNonceHeader) != "" {
		t.Fatalf("apply_rules replay leaked the internal nonce header")
	}
}

func TestReplayThroughRecordingProxyStripsNonce(t *testing.T) {
	capture := &replayCapture{}
	target := capture.server(t)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := probe.Addr().String()
	probe.Close()
	store, err := traffic.Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	server := &Server{m: &Manager{traffic: store}}
	engine := api.NewEngine()
	api.NewExplorationHandler(newExplorationService(server)).RegisterRoutes(engine)
	go func() { _ = store.Start() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		connection, dialErr := net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond)
		if dialErr == nil {
			connection.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recording proxy did not start listening")
		}
		time.Sleep(20 * time.Millisecond)
	}

	recorder := performReplayRequest(engine, http.MethodPost, "/api/traffic/replay", map[string]any{
		"method": "POST",
		"url":    target.URL + "/via-proxy",
		"headers": map[string]string{
			"X-Through": "yes",
		},
		"body": "proxied-body",
	})
	if recorder.Code != http.StatusOK {
		t.Fatalf("proxied replay status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	method, path, headers, body, calls := capture.snapshot()
	if calls != 1 || method != "POST" || path != "/via-proxy" || headers.Get("X-Through") != "yes" || body != "proxied-body" {
		t.Fatalf("target saw method=%s path=%s headers=%v body=%q calls=%d", method, path, headers, body, calls)
	}
	if headers.Get(traffic.ReplayNonceHeader) != "" {
		t.Fatal("recording proxy forwarded the replay nonce header upstream")
	}
	recorded := 0
	for time.Now().Before(deadline) {
		recorded, _ = store.Count()
		if recorded >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if recorded != 1 {
		t.Fatalf("recording proxy recorded %d exchanges, want 1", recorded)
	}
}

func TestReplayTaskContextHonorsTargetGateAndSandbox(t *testing.T) {
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	store, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	manager.traffic = store
	task, err := manager.CreateTask("replay gate", "gate test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = manager.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = manager.pg.DeleteTask(taskID)
	})
	server := &Server{m: manager}
	engine := api.NewEngine()
	api.NewExplorationHandler(newExplorationService(server)).RegisterRoutes(engine)
	capture := &replayCapture{}
	target := capture.server(t)

	if err := manager.pg.SetTaskTargetGateMode(context.Background(), taskID, "on"); err != nil {
		t.Fatal(err)
	}
	recorder := performReplayRequest(engine, http.MethodPost, "/api/traffic/replay", map[string]any{
		"method":  "GET",
		"url":     target.URL + "/gated",
		"task_id": task.ID,
	})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("target-gated replay status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if _, _, _, _, calls := capture.snapshot(); calls != 0 {
		t.Fatalf("target-gated replay reached the target")
	}

	if err := manager.pg.SetTaskTargetGateMode(context.Background(), taskID, "off"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IMTREX_SANDBOX", "required")
	recorder = performReplayRequest(engine, http.MethodPost, "/api/traffic/replay", map[string]any{
		"method":  "GET",
		"url":     target.URL + "/sandboxed",
		"task_id": task.ID,
	})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("sandbox replay status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if _, _, _, _, calls := capture.snapshot(); calls != 0 {
		t.Fatalf("sandbox-denied replay reached the target")
	}
}

func TestHARHTTPEndpoints(t *testing.T) {
	store, engine := newTrafficReplayTestEngine(t)

	document := traffic.HAR{Log: traffic.HARLog{
		Version: "1.2",
		Creator: traffic.HARCreator{Name: "test", Version: "1"},
		Entries: []traffic.HAREntry{{
			StartedDateTime: "2026-12-20T10:00:00.000Z",
			Request: traffic.HARRequest{
				Method:  "POST",
				URL:     "http://user:secret@api.example.com:8080/items?q=1",
				Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "Cookie", Value: "sid=abc"}},
				PostData: &traffic.HARPostData{
					MimeType: "application/json",
					Text:     `{"name":"widget"}`,
				},
			},
			Response: traffic.HARResponse{
				Status:  200,
				Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/json"}},
				Content: traffic.HARContent{Size: 11, Text: "replayed-ok", MimeType: "application/json"},
			},
		}},
	}}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	recorder := performReplayRequest(engine, http.MethodPost, "/api/traffic/import/har", raw)
	if recorder.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var importResult traffic.HARImportResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &importResult); err != nil {
		t.Fatal(err)
	}
	if importResult.Imported != 1 || importResult.Skipped != 0 || importResult.Failed != 0 || len(importResult.Errors) != 0 {
		t.Fatalf("import result=%+v", importResult)
	}

	recorder = performReplayRequest(engine, http.MethodGet, "/api/traffic/export/har?host=api.example.com", raw)
	if recorder.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if contentType := recorder.Header().Get("Content-Type"); !strings.Contains(contentType, "application/json") {
		t.Fatalf("Content-Type=%q", contentType)
	}
	if disposition := recorder.Header().Get("Content-Disposition"); !strings.Contains(disposition, "imtrex-traffic.har") {
		t.Fatalf("Content-Disposition=%q", disposition)
	}
	if recorder.Header().Get("X-IMTREX-HAR-Truncated") != "false" ||
		recorder.Header().Get("X-IMTREX-HAR-Total-Matched") != "1" ||
		recorder.Header().Get("X-IMTREX-HAR-Entries") != "1" {
		t.Fatalf("export headers=%v", recorder.Header())
	}
	if strings.Contains(recorder.Body.String(), "secret") {
		t.Fatalf("export leaked credentials: %s", recorder.Body.String())
	}

	recorder = performReplayRequest(engine, http.MethodPost, "/api/traffic/import/har", `{"log":`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid HAR status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	tooMany := traffic.HAR{Log: traffic.HARLog{Version: "1.2", Entries: make([]traffic.HAREntry, traffic.MaxHARImportEntries+1)}}
	tooManyRaw, _ := json.Marshal(tooMany)
	recorder = performReplayRequest(engine, http.MethodPost, "/api/traffic/import/har", tooManyRaw)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized HAR status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	if _, err := store.DB().Exec(`DELETE FROM ex_fts`); err != nil && !strings.Contains(err.Error(), "no such table") {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`DELETE FROM ex_fts_pending`); err != nil && !strings.Contains(err.Error(), "no such table") {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`DELETE FROM blob_refs`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`DELETE FROM exchange_bodies`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`DELETE FROM exchanges`); err != nil {
		t.Fatal(err)
	}
	tx, err := store.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < traffic.MaxHARExportEntries+1; index++ {
		id := fmt.Sprintf("bulk-%04d", index)
		if _, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, 1000+index, "bulk.example.com", "GET", "/", "http://bulk.example.com/", 200, "text/plain", 0, 2, "", "bulk"); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
			id, "GET / HTTP/1.1\nHost: bulk.example.com\n", []byte{}, "HTTP 200\nContent-Type: text/plain\n", []byte("ok")); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	recorder = performReplayRequest(engine, http.MethodGet, "/api/traffic/export/har?task_id=bulk", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("truncated export status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("X-IMTREX-HAR-Truncated") != "true" ||
		recorder.Header().Get("X-IMTREX-HAR-Truncated-Reason") != "max_entries" ||
		recorder.Header().Get("X-IMTREX-HAR-Total-Matched") != strconv.Itoa(traffic.MaxHARExportEntries+1) ||
		recorder.Header().Get("X-IMTREX-HAR-Entries") != strconv.Itoa(traffic.MaxHARExportEntries) {
		t.Fatalf("truncated export headers=%v", recorder.Header())
	}
	var truncated traffic.HAR
	if err := json.Unmarshal(recorder.Body.Bytes(), &truncated); err != nil {
		t.Fatal(err)
	}
	if !truncated.Log.Truncated || truncated.Log.TruncatedReason != "max_entries" || truncated.Log.TotalMatched != traffic.MaxHARExportEntries+1 || len(truncated.Log.Entries) != traffic.MaxHARExportEntries {
		t.Fatalf("truncated log metadata=%+v entries=%d", truncated.Log.HARExportMeta, len(truncated.Log.Entries))
	}
}
