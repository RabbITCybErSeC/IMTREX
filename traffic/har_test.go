package traffic

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHARImportExportRoundTrip(t *testing.T) {
	tr, _ := openTraffic(t)
	respBody := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01, 0xff}
	exchange := ExternalExchange{
		TS:          1734000000,
		TaskID:      "42",
		Method:      "POST",
		URL:         "http://alice:s3cret@api.example.com:8080/items?x=1",
		Status:      201,
		ContentType: "image/png",
		ReqHeaders: http.Header{
			"Content-Type": []string{"application/json"},
			"X-Test":       []string{"one", "two"},
		},
		RespHeaders: http.Header{
			"Content-Type": []string{"image/png"},
			"Set-Cookie":   []string{"sid=abc; Path=/; HttpOnly"},
		},
		ReqBody:  []byte(`{"name":"widget"}`),
		RespBody: respBody,
	}
	if err := tr.RecordExternal(exchange); err != nil {
		t.Fatalf("RecordExternal: %v", err)
	}
	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("page rows=%v err=%v", rows, err)
	}
	exchangeID := rows[0].ID

	raw, meta, err := tr.ExportHAR(HARExportQuery{RespMin: -1, RespMax: -1, TaskID: "42"})
	if err != nil {
		t.Fatalf("ExportHAR: %v", err)
	}
	if meta.TotalMatched != 1 || meta.Entries != 1 || meta.Truncated {
		t.Fatalf("export meta=%+v", meta)
	}
	for _, secret := range []string{"alice", "s3cret"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("export leaked URL credential %q: %s", secret, raw)
		}
	}
	if !bytes.Contains(raw, []byte(`"_imtrexExchangeId":"`+exchangeID+`"`)) {
		t.Fatalf("export is missing _imtrexExchangeId: %s", raw)
	}
	var document HAR
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	entry := document.Log.Entries[0]
	if entry.Request.URL != "http://api.example.com:8080/items?x=1" {
		t.Fatalf("exported URL=%q", entry.Request.URL)
	}
	if entry.Response.Content.Encoding != "base64" {
		t.Fatalf("binary response encoding=%q", entry.Response.Content.Encoding)
	}
	decoded, err := base64.StdEncoding.DecodeString(entry.Response.Content.Text)
	if err != nil || !bytes.Equal(decoded, respBody) {
		t.Fatalf("decoded response=%v err=%v", decoded, err)
	}
	if document.Log.TotalMatched != 1 || document.Log.Truncated {
		t.Fatalf("log metadata=%+v", document.Log.HARExportMeta)
	}

	fresh, _ := openTraffic(t)
	result, err := fresh.ImportHAR(raw)
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if result.Imported != 1 || result.Skipped != 0 || result.Failed != 0 || len(result.Errors) != 0 {
		t.Fatalf("import result=%+v", result)
	}
	importedRows, _, err := fresh.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(importedRows) != 1 {
		t.Fatalf("imported rows=%v err=%v", importedRows, err)
	}
	if importedRows[0].ID != exchangeID || importedRows[0].TaskID != "42" || importedRows[0].URL != "http://api.example.com:8080/items?x=1" {
		t.Fatalf("imported row=%+v want id=%s", importedRows[0], exchangeID)
	}
	requestRaw, responseRaw, err := fresh.Get(exchangeID)
	if err != nil {
		t.Fatalf("Get imported: %v", err)
	}
	if !strings.Contains(requestRaw, `{"name":"widget"}`) {
		t.Fatalf("imported request body missing: %q", requestRaw)
	}
	if !bytes.Contains([]byte(responseRaw), respBody) {
		t.Fatalf("imported binary response changed: %q", responseRaw)
	}
	if fresh.fts {
		fresh.waitForPendingFTS()
		found, _, err := fresh.Page(PageQuery{Body: "widget", RespMin: -1, RespMax: -1}, 0, 10)
		if err != nil || len(found) != 1 {
			t.Fatalf("full-text search after import found=%v err=%v", found, err)
		}
	}

	second, err := fresh.ImportHAR(raw)
	if err != nil {
		t.Fatalf("re-import: %v", err)
	}
	if second.Imported != 0 || second.Skipped != 1 || second.Failed != 0 {
		t.Fatalf("re-import result=%+v", second)
	}
	var count int
	if err := fresh.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id=?`, exchangeID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("duplicate rows count=%d err=%v", count, err)
	}
}

func TestHARImportFallbacksAndLimits(t *testing.T) {
	tr, _ := openTraffic(t)
	binaryResponse := []byte(`{"ok":true}`)
	document := HAR{Log: HARLog{
		Version: "1.2",
		Creator: HARCreator{Name: "test", Version: "1"},
		Entries: []HAREntry{
			{
				StartedDateTime: "2026-12-20T10:00:00.000Z",
				Request: HARRequest{
					Method:  "post",
					URL:     "http://user:pass@form.example.com/submit",
					Cookies: []HARCookie{{Name: "sid", Value: "abc"}, {Name: "theme", Value: "dark"}},
					Headers: []HARHeader{{Name: "Accept", Value: "*/*"}},
					PostData: &HARPostData{Params: []HARPostDataParam{
						{Name: "a b", Value: "c&d"},
						{Name: "x", Value: "1"},
					}},
				},
				Response: HARResponse{
					Status:  200,
					Headers: []HARHeader{{Name: "Content-Type", Value: "application/json"}},
					Content: HARContent{Size: int64(len(binaryResponse)), Text: base64.StdEncoding.EncodeToString(binaryResponse), Encoding: "base64"},
				},
			},
			{
				Request:  HARRequest{Method: "GET", URL: "data:text/plain,hello"},
				Response: HARResponse{Status: 200},
			},
			{
				Request:  HARRequest{Method: "GET", URL: "http://bad-base64.example.com/"},
				Response: HARResponse{Status: 200, Content: HARContent{Text: "not base64!!!", Encoding: "base64"}},
			},
			{
				Request:  HARRequest{Method: "GET", URL: "http://crlf.example.com/", Headers: []HARHeader{{Name: "X-Bad", Value: "a\r\nInjected: 1"}}},
				Response: HARResponse{Status: 200},
			},
		},
	}}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	result, err := tr.ImportHAR(raw)
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if result.Imported != 1 || result.Skipped != 1 || result.Failed != 2 || len(result.Errors) != 2 {
		t.Fatalf("result=%+v", result)
	}
	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	if rows[0].Method != "POST" || rows[0].URL != "http://form.example.com/submit" || !strings.HasPrefix(rows[0].ID, "har-") {
		t.Fatalf("imported row=%+v", rows[0])
	}
	requestRaw, responseRaw, err := tr.Get(rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Cookie: sid=abc; theme=dark", "Content-Type: application/x-www-form-urlencoded", "a+b=c%26d&x=1"} {
		if !strings.Contains(requestRaw, want) {
			t.Fatalf("request missing %q: %q", want, requestRaw)
		}
	}
	if !strings.Contains(responseRaw, `{"ok":true}`) {
		t.Fatalf("response=%q", responseRaw)
	}

	fresh, _ := openTraffic(t)
	secondResult, err := fresh.ImportHAR(raw)
	if err != nil || secondResult.Imported != 1 {
		t.Fatalf("fresh import result=%+v err=%v", secondResult, err)
	}
	freshRows, _, err := fresh.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(freshRows) != 1 {
		t.Fatalf("fresh rows=%v err=%v", freshRows, err)
	}
	if freshRows[0].ID != rows[0].ID {
		t.Fatalf("deterministic id changed: %q vs %q", freshRows[0].ID, rows[0].ID)
	}

	tooMany := HAR{Log: HARLog{Version: "1.2", Entries: make([]HAREntry, MaxHARImportEntries+1)}}
	tooManyRaw, _ := json.Marshal(tooMany)
	if _, err := tr.ImportHAR(tooManyRaw); !errors.Is(err, ErrHARTooLarge) {
		t.Fatalf("entry cap error=%v", err)
	}
	if _, err := tr.ImportHAR(bytes.Repeat([]byte(" "), int(MaxHARImportBytes)+1)); !errors.Is(err, ErrHARTooLarge) {
		t.Fatalf("JSON size cap error=%v", err)
	}
}

func TestHARExportCapsAndCompanyFilter(t *testing.T) {
	tr, _ := openTraffic(t)
	records := make([]harImportRecord, 0, 1007)
	for index := 0; index < 1005; index++ {
		id := fmt.Sprintf("row-%04d", index)
		records = append(records, harImportRecord{
			id: id,
			record: exchangeRecord{
				TS:              int64(1000 + index),
				TaskID:          "bulk",
				Host:            "bulk.example.com",
				Method:          "GET",
				URLTemplate:     "/",
				URL:             "http://bulk.example.com/",
				Status:          200,
				ContentType:     "text/plain",
				ReqHead:         "GET / HTTP/1.1\nHost: bulk.example.com\n",
				RespHead:        "HTTP 200\nContent-Type: text/plain\n",
				ReqContentType:  "text/plain",
				RespContentType: "text/plain",
				RespBody:        []byte("bulk"),
			},
		})
	}
	records = append(records,
		harImportRecord{id: "company-1", record: exchangeRecord{
			TS: 2000, TaskID: "task-7", Host: "app.acme.com", Method: "POST", URLTemplate: "/login", URL: "http://app.acme.com/login",
			Status: 200, ContentType: "text/plain", ReqHead: "POST /login HTTP/1.1\nHost: app.acme.com\n",
			RespHead: "HTTP 200\nContent-Type: text/plain\n", ReqBody: []byte("user=a"), RespBody: []byte("ok"),
		}},
		harImportRecord{id: "company-2", record: exchangeRecord{
			TS: 2001, TaskID: "task-8", Host: "acme.com", Method: "GET", URLTemplate: "/", URL: "http://acme.com/",
			Status: 200, ContentType: "text/plain", ReqHead: "GET / HTTP/1.1\nHost: acme.com\n",
			RespHead: "HTTP 200\nContent-Type: text/plain\n", RespBody: []byte("home"),
		}},
	)
	imported, skipped, err := tr.storeImportedRecords(records)
	if err != nil || imported != len(records) || skipped != 0 {
		t.Fatalf("seed imported=%d skipped=%d err=%v", imported, skipped, err)
	}

	raw, meta, err := tr.ExportHAR(HARExportQuery{RespMin: -1, RespMax: -1})
	if err != nil {
		t.Fatalf("ExportHAR: %v", err)
	}
	if meta.TotalMatched != len(records) || meta.Entries != MaxHARExportEntries || !meta.Truncated || meta.TruncatedReason != "max_entries" {
		t.Fatalf("export meta=%+v", meta)
	}
	var document HAR
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Log.Entries) != MaxHARExportEntries || !document.Log.Truncated || document.Log.TotalMatched != len(records) {
		t.Fatalf("document log meta=%+v entries=%d", document.Log.HARExportMeta, len(document.Log.Entries))
	}
	if document.Log.Entries[0].IMTREXExchangeID != "row-0000" || document.Log.Entries[len(document.Log.Entries)-1].IMTREXExchangeID != "row-0999" {
		t.Fatalf("unstable order first=%s last=%s", document.Log.Entries[0].IMTREXExchangeID, document.Log.Entries[len(document.Log.Entries)-1].IMTREXExchangeID)
	}

	raw, meta, err = tr.ExportHAR(HARExportQuery{RespMin: -1, RespMax: -1, TaskID: "task-7"})
	if err != nil || meta.TotalMatched != 1 || meta.Entries != 1 || meta.Truncated {
		t.Fatalf("task filter meta=%+v err=%v", meta, err)
	}
	if !bytes.Contains(raw, []byte(`"_imtrexExchangeId":"company-1"`)) {
		t.Fatalf("task filter export=%s", raw)
	}

	raw, meta, err = tr.ExportHAR(HARExportQuery{
		RespMin:        -1,
		RespMax:        -1,
		Company:        "1",
		CompanyHosts:   []string{"app.acme.com"},
		CompanyDomains: []string{"acme.com"},
	})
	if err != nil || meta.TotalMatched != 2 || meta.Entries != 2 {
		t.Fatalf("company filter meta=%+v err=%v", meta, err)
	}
	if !bytes.Contains(raw, []byte("company-1")) || !bytes.Contains(raw, []byte("company-2")) || bytes.Contains(raw, []byte("bulk.example.com")) {
		t.Fatalf("company filter export=%s", raw)
	}

	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,task_id,path)
VALUES('huge-1',3000,'huge.example.com','GET','/','http://huge.example.com/',200,'application/octet-stream',0,?,'raw','')`, MaxHARExportRawBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES('huge-1','GET / HTTP/1.1',X'','HTTP 200',X'')`); err != nil {
		t.Fatal(err)
	}
	raw, meta, err = tr.ExportHAR(HARExportQuery{RespMin: -1, RespMax: -1, TaskID: "raw"})
	if err != nil || meta.Entries != 0 || meta.TotalMatched != 1 || !meta.Truncated || meta.TruncatedReason != "max_raw_bytes" {
		t.Fatalf("raw cap meta=%+v err=%v body=%s", meta, err, raw)
	}
}

func TestReplayNonceStrippedByRecordingProxy(t *testing.T) {
	var mutex sync.Mutex
	var targetHeaders http.Header
	var targetPath string
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mutex.Lock()
		targetHeaders = request.Header.Clone()
		targetPath = request.URL.Path
		mutex.Unlock()
		_, _ = io.WriteString(writer, "proxied-ok")
	}))
	t.Cleanup(target.Close)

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
	tr.EnsureReplayNonceStripping()
	t.Cleanup(func() {
		if tr.proxy != nil {
			_ = tr.proxy.Close()
		}
		_ = tr.Close()
	})
	go func() { _ = tr.Start() }()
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

	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
	request, err := http.NewRequest(http.MethodGet, target.URL+"/through-proxy", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(ReplayNonceHeader, "nonce-value")
	request.Header.Set("X-Keep", "yes")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || string(body) != "proxied-ok" || response.StatusCode != http.StatusOK {
		t.Fatalf("proxy response status=%d body=%q err=%v", response.StatusCode, body, readErr)
	}
	mutex.Lock()
	headers := targetHeaders.Clone()
	path := targetPath
	mutex.Unlock()
	if path != "/through-proxy" || headers.Get("X-Keep") != "yes" {
		t.Fatalf("target path=%q headers=%v", path, headers)
	}
	if headers.Get(ReplayNonceHeader) != "" {
		t.Fatal("recording proxy forwarded the replay nonce header upstream")
	}
}
