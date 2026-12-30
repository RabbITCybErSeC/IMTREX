package traffic

import (
	"bufio"
	"database/sql"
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
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestAsyncFTSRecordDoesNotWaitForTokenizationAndSearchBarrier(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("the driver has FTS5 disabled")
	}
	block := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(block) }) }
	t.Cleanup(release)

	entered := make(chan struct{})
	var enteredOnce sync.Once
	tr.setFTSHookForTest(func() {
		enteredOnce.Do(func() { close(entered) })
		<-block
	})

	marker := "ASYNC_FTS_BARRIER_MARKER_7f3c"
	payload := strings.Repeat("payload line for tokenization\n", 45_000) + marker
	if len(payload) < 1<<20 {
		t.Fatalf("test payload is %d bytes, want at least 1 MiB", len(payload))
	}
	start := time.Now()
	tr.record(newFlow("big.example.com", "GET", "/big.txt", nil, []byte(payload), withRespType("text/plain")))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("record waited %s for tokenization", elapsed)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("background indexer did not reach the drain hook")
	}

	var pending, indexed int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts_pending`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 1 {
		t.Fatalf("pending FTS rows=%d, want 1", pending)
	}
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote(marker)).Scan(&indexed); err != nil {
		t.Fatal(err)
	}
	if indexed != 0 {
		t.Fatalf("the body was indexed synchronously (%d matches) while the worker was blocked", indexed)
	}

	barrierReached := make(chan struct{})
	var barrierOnce sync.Once
	tr.setFTSBarrierHookForTest(func() { barrierOnce.Do(func() { close(barrierReached) }) })
	type queryResult struct {
		rows []ExchangeMeta
		err  error
	}
	done := make(chan queryResult, 1)
	go func() {
		rows, err := tr.query("big.example.com", "", marker, 0, 10)
		done <- queryResult{rows: rows, err: err}
	}()
	select {
	case <-barrierReached:
	case <-time.After(5 * time.Second):
		t.Fatal("body search did not enter the FTS barrier")
	}
	select {
	case result := <-done:
		t.Fatalf("body search returned before pending indexing was released: %+v", result)
	default:
	}

	release()
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("body search failed: %v", result.err)
		}
		if len(result.rows) != 1 {
			t.Fatalf("body search matched %d rows, want 1", len(result.rows))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("body search barrier timed out")
	}
	var remaining int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts_pending`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("pending FTS rows=%d after drain, want 0", remaining)
	}
}

func TestAsyncFTSReplaysPendingRowsOnStartup(t *testing.T) {
	dir := t.TempDir()
	indexPath := filepath.Join(dir, "_index", "index.sqlite")
	if err := os.MkdirAll(filepath.Dir(indexPath), 0o755); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", indexPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{indexSchema, asyncFTSSchema, ftsSchema} {
		if _, err := legacy.Exec(statement); err != nil {
			legacy.Close()
			t.Fatalf("init test index: %v", err)
		}
	}
	if _, err := legacy.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('1-0001',1,'replay.example.com','GET','/replay','http://replay.example.com/replay',200,'text/plain',0,11,'')`); err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO ex_fts_pending(exchange_id,body_text,queued_at) VALUES('1-0001','REPLAY_MARKER_STARTUP',1)`); err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	if !tr.fts {
		t.Skip("the driver has FTS5 disabled")
	}
	rows, err := tr.query("replay.example.com", "", "REPLAY_MARKER_STARTUP", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("startup replay search matched %d rows, want 1", len(rows))
	}
}

func TestAsyncFTSRetriesAfterTransientBusyAndResumesDraining(t *testing.T) {
	tr, dir := openTraffic(t)
	if !tr.fts {
		t.Skip("the driver has FTS5 disabled")
	}
	entered := make(chan struct{})
	proceed := make(chan struct{})
	var attempts atomic.Int32
	tr.setFTSHookForTest(func() {
		if attempts.Add(1) == 1 {
			close(entered)
			<-proceed
		}
	})

	const host = "busy.example.com"
	const marker = "BUSY_RETRY_MARKER_9c2e"
	tr.record(newFlow(host, "GET", "/busy", nil, []byte(marker)))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("background indexer did not start draining")
	}

	blocker, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.Exec(`BEGIN IMMEDIATE`); err != nil {
		blocker.Close()
		t.Fatal(err)
	}
	close(proceed)

	deadline := time.Now().Add(15 * time.Second)
	for attempts.Load() < 2 {
		if time.Now().After(deadline) {
			blocker.Close()
			t.Fatal("background indexer stopped after a transient busy error instead of retrying")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := blocker.Exec(`ROLLBACK`); err != nil {
		blocker.Close()
		t.Fatal(err)
	}
	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}

	tr.waitForPendingFTS()
	rows, err := tr.query(host, "", marker, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("body search matched %d rows after busy retry, want 1", len(rows))
	}
	var pending int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts_pending`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("pending FTS rows=%d after retry, want 0", pending)
	}
}

func TestRetentionDeleteOlderThanPrunesAndReclaims(t *testing.T) {
	tr, dir := openTraffic(t)
	if !tr.fts {
		t.Skip("the driver has FTS5 disabled")
	}
	const oldHost = "old-retention.example.com"
	bulkRecord(tr, oldHost, 30, 200*1024)
	tr.waitForPendingFTS()
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=? WHERE host=?`, time.Now().Add(-72*time.Hour).Unix(), oldHost); err != nil {
		t.Fatal(err)
	}
	legacyDir := filepath.Join(dir, oldHost, "GET", "legacy")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "request.http"), []byte("GET / HTTP/1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tr.record(newFlow("fresh-retention.example.com", "GET", "/fresh", nil, []byte("fresh body")))
	grown := tr.indexBytes()
	if grown < 2<<20 {
		t.Fatalf("the index is only %d bytes, too small a sample to verify reclamation", grown)
	}

	deleted, err := tr.DeleteOlderThan(time.Now().Add(-24 * time.Hour))
	if err != nil {
		t.Fatalf("DeleteOlderThan: %v", err)
	}
	if deleted != 30 {
		t.Fatalf("deleted=%d, want 30", deleted)
	}
	tr.reaping.Wait()
	var oldCount, freshCount int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, oldHost).Scan(&oldCount); err != nil {
		t.Fatal(err)
	}
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, "fresh-retention.example.com").Scan(&freshCount); err != nil {
		t.Fatal(err)
	}
	if oldCount != 0 || freshCount != 1 {
		t.Fatalf("remaining old=%d fresh=%d, want 0/1", oldCount, freshCount)
	}
	if _, err := os.Stat(filepath.Join(dir, oldHost)); !os.IsNotExist(err) {
		t.Fatalf("the legacy host tree survived retention pruning: %v", err)
	}
	if after := tr.indexBytes(); after > grown/2 {
		t.Fatalf("the index still occupies %d bytes after pruning (was %d)", after, grown)
	}
}

func TestRetentionProtectsInternalDirectoriesOnHostDelete(t *testing.T) {
	tr, dir := openTraffic(t)
	for _, host := range []string{"_index", "_blobs", "_ca", "_delete_staging"} {
		tr.record(newFlow(host, "GET", "/marker", nil, []byte("marker")))
	}
	indexFile := filepath.Join(dir, "_index", "index.sqlite")
	if _, err := os.Stat(indexFile); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DeleteHostsExact([]string{"_index", "_blobs", "_ca", "_delete_staging"}); err != nil {
		t.Fatal(err)
	}
	for _, dirName := range []string{"_index", "_blobs", "_ca"} {
		if _, err := os.Stat(filepath.Join(dir, dirName)); err != nil {
			t.Fatalf("internal directory %s was removed by host deletion: %v", dirName, err)
		}
	}
	if _, err := os.Stat(indexFile); err != nil {
		t.Fatalf("the SQLite index was moved by host deletion: %v", err)
	}
}

func TestTrafficStreamDirectionKeepsSequenceAndDroppedMetaRow(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("stream.example.com", "GET", "/one", nil, []byte("one")))
	tr.record(newFlow("stream.example.com", "GET", "/two", nil, []byte("two")))

	all, _ := tr.StreamMessages(StreamQuery{})
	if len(all) != 4 {
		t.Fatalf("stream messages=%d, want 4", len(all))
	}
	c2s, _ := tr.StreamMessages(StreamQuery{Direction: StreamDirectionClientToServer})
	if len(c2s) != 2 {
		t.Fatalf("c2s messages=%d, want 2", len(c2s))
	}
	if c2s[0].Seq != 1 || c2s[1].Seq != 3 {
		t.Fatalf("c2s seqs=%d,%d, want original 1,3", c2s[0].Seq, c2s[1].Seq)
	}
	s2c, _ := tr.StreamMessages(StreamQuery{Direction: StreamDirectionServerToClient})
	if len(s2c) != 2 || s2c[0].Seq != 2 || s2c[1].Seq != 4 {
		t.Fatalf("s2c messages=%+v, want original seq 2,4", s2c)
	}

	for index := 0; index < streamHistoryLimit+5; index++ {
		tr.publishStreamMessage(StreamMessage{Direction: StreamDirectionClientToServer, URL: fmt.Sprintf("http://overflow/%d", index)})
	}
	filtered, _ := tr.StreamMessages(StreamQuery{Direction: StreamDirectionClientToServer})
	if len(filtered) == 0 || filtered[0].Type != StreamTypeMeta || filtered[0].Dropped <= 0 {
		t.Fatalf("filtered stream is missing the dropped-count meta row: %+v", filtered[:min(len(filtered), 2)])
	}
	last := filtered[len(filtered)-1]
	if last.Seq <= filtered[0].Seq {
		t.Fatalf("filtered messages were renumbered around the meta row: meta=%d last=%d", filtered[0].Seq, last.Seq)
	}
	if _, err := NormalizeStreamDirection("bad"); err == nil {
		t.Fatal("NormalizeStreamDirection accepted an invalid direction")
	}
}

func TestTrafficRecordExternalValidationAndCaptureTaskAttribution(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.SetCaptureToken("capture-secret")

	exchange := ExternalExchange{
		TaskID: "42",
		Method: "GET",
		URL:    "http://api.example.com:8082/items",
		Status: 200,
		ReqHeaders: http.Header{
			"Accept": []string{"application/json"},
		},
		RespHeaders: http.Header{
			"Content-Type": []string{"application/json"},
		},
		RespBody: []byte(`{"ok":true}`),
	}
	if err := tr.RecordExternal(exchange); err != nil {
		t.Fatalf("RecordExternal: %v", err)
	}
	rows, total, err := tr.Page(PageQuery{TaskID: "42", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].TaskID != "42" {
		t.Fatalf("task attribution filter total=%d rows=%+v, want 1 row task 42", total, rows)
	}
	if _, response, err := tr.Get(rows[0].ID); err != nil || !strings.Contains(response, `{"ok":true}`) {
		t.Fatalf("external response body=%q err=%v", response, err)
	}

	for name, invalid := range map[string]ExternalExchange{
		"non-token method": {Method: "GET / HTTP", URL: "http://api.example.com/", Status: 200},
		"crlf header":      {Method: "GET", URL: "http://api.example.com/", Status: 200, ReqHeaders: http.Header{"X-Test": []string{"a\r\nInjected: 1"}}},
		"nul header":       {Method: "GET", URL: "http://api.example.com/", Status: 200, RespHeaders: http.Header{"X-Test": []string{"a\x00b"}}},
	} {
		if err := tr.RecordExternal(invalid); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}

	attributed := newFlow("capture.example.com", "GET", "/chain", nil, []byte("chained"))
	attributed.Request.Header.Set(captureTokenHeader, "capture-secret")
	attributed.Request.Header.Set(captureTaskHeader, "77")
	tr.record(attributed)
	var taskID string
	if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE host='capture.example.com'`).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if taskID != "77" {
		t.Fatalf("capture-chain task_id=%q, want 77", taskID)
	}
	var bodyHead string
	if err := tr.DB().QueryRow(`SELECT req_head FROM exchange_bodies WHERE id=(SELECT id FROM exchanges WHERE host='capture.example.com')`).Scan(&bodyHead); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bodyHead, captureTokenHeader) || strings.Contains(bodyHead, captureTaskHeader) || strings.Contains(bodyHead, "capture-secret") {
		t.Fatalf("capture marker leaked into the recorded request head: %q", bodyHead)
	}

	spoofed := newFlow("capture.example.com", "GET", "/spoof", nil, []byte("spoof"))
	spoofed.Request.Header.Set(captureTokenHeader, "wrong-token")
	spoofed.Request.Header.Set(captureTaskHeader, "99")
	tr.record(spoofed)
	if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url LIKE '%/spoof'`).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if taskID != "" {
		t.Fatalf("spoofed capture marker attributed task_id=%q, want empty", taskID)
	}
}

func TestTrafficPlainHTTPRequestsUsePerHostClient(t *testing.T) {
	tr, _ := openTraffic(t)
	parsed, err := url.Parse("http://host.example.com/path")
	if err != nil {
		t.Fatal(err)
	}
	flow := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: parsed, Header: http.Header{}}}
	sinkAddon := &sink{t: tr}
	sinkAddon.Requestheaders(flow)
	if !flow.UseSeparateClient {
		t.Fatal("plain HTTP proxy request did not enable the per-host client")
	}
}

func TestTrafficPlainHTTPHostIsolation(t *testing.T) {
	var hitsA, hitsB atomic.Int64
	serverA := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hitsA.Add(1)
		writer.Header().Set("Content-Length", "2")
		_, _ = writer.Write([]byte("A:"))
	}))
	defer serverA.Close()
	serverB := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hitsB.Add(1)
		writer.Header().Set("Content-Length", "2")
		_, _ = writer.Write([]byte("B:"))
	}))
	defer serverB.Close()

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := probe.Addr().String()
	probe.Close()
	tr, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if tr.proxy != nil {
			_ = tr.proxy.Close()
		}
		_ = tr.Close()
	})
	go func() { _ = tr.Start() }()

	var connection net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for {
		connection, err = net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy did not start listening: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer connection.Close()
	reader := bufio.NewReader(connection)
	for _, target := range []string{serverA.URL, serverB.URL} {
		parsed, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(connection, "GET %s/hop HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", target, parsed.Host); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatalf("read proxy response for %s: %v", target, err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || len(body) != 2 {
			t.Fatalf("response for %s body=%q err=%v", target, body, err)
		}
	}
	if hitsA.Load() != 1 || hitsB.Load() != 1 {
		t.Fatalf("host hits A=%d B=%d, want 1/1 (connections crossed hosts)", hitsA.Load(), hitsB.Load())
	}
}
