package traffic

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	ReplayNonceHeader           = "X-IMTREX-Replay-Nonce"
	MaxHARImportBytes     int64 = 32 << 20
	MaxHARImportEntries         = 2000
	MaxHARImportDecoded   int64 = 32 << 20
	MaxHARExportEntries         = 1000
	MaxHARExportRawBytes  int64 = 20 << 20
	MaxHARExportJSONBytes int64 = 31 << 20
	harVersion                  = "1.2"
	harCreatorName              = "IMTREX"
	harIDPrefix                 = "har-"
	harMaxIDLength              = 256
)

var ErrHARTooLarge = errors.New("HAR exceeds the size limits")

var errHARSkippedEntry = errors.New("unsupported HAR entry")

type HAR struct {
	Log HARLog `json:"log"`
	HARExportMeta
}

type HARLog struct {
	Version string     `json:"version"`
	Creator HARCreator `json:"creator"`
	Entries []HAREntry `json:"entries"`
	Comment string     `json:"comment,omitempty"`
	HARExportMeta
}

type HARExportMeta struct {
	Truncated       bool   `json:"_truncated"`
	TruncatedReason string `json:"_truncatedReason,omitempty"`
	TotalMatched    int    `json:"_totalMatched"`
	Entries         int    `json:"-"`
}

type HARCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Comment string `json:"comment,omitempty"`
}

type HAREntry struct {
	StartedDateTime  string      `json:"startedDateTime"`
	Time             float64     `json:"time"`
	Request          HARRequest  `json:"request"`
	Response         HARResponse `json:"response"`
	Cache            any         `json:"cache,omitempty"`
	Timings          HARTimings  `json:"timings"`
	ServerIPAddress  string      `json:"serverIPAddress,omitempty"`
	Connection       string      `json:"connection,omitempty"`
	Comment          string      `json:"comment,omitempty"`
	IMTREXExchangeID string      `json:"_imtrexExchangeId,omitempty"`
	IMTREXTaskID     string      `json:"_imtrexTaskId,omitempty"`
}

type HARTimings struct {
	Blocked float64 `json:"blocked,omitempty"`
	DNS     float64 `json:"dns,omitempty"`
	Connect float64 `json:"connect,omitempty"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
	SSL     float64 `json:"ssl,omitempty"`
}

type HARRequest struct {
	Method      string          `json:"method"`
	URL         string          `json:"url"`
	HTTPVersion string          `json:"httpVersion"`
	Cookies     []HARCookie     `json:"cookies"`
	Headers     []HARHeader     `json:"headers"`
	QueryString []HARQueryParam `json:"queryString"`
	PostData    *HARPostData    `json:"postData,omitempty"`
	HeadersSize int64           `json:"headersSize"`
	BodySize    int64           `json:"bodySize"`
	Comment     string          `json:"comment,omitempty"`
}

type HARResponse struct {
	Status      int         `json:"status"`
	StatusText  string      `json:"statusText"`
	HTTPVersion string      `json:"httpVersion"`
	Cookies     []HARCookie `json:"cookies"`
	Headers     []HARHeader `json:"headers"`
	Content     HARContent  `json:"content"`
	RedirectURL string      `json:"redirectURL"`
	HeadersSize int64       `json:"headersSize"`
	BodySize    int64       `json:"bodySize"`
	Comment     string      `json:"comment,omitempty"`
}

type HARContent struct {
	Size        int64  `json:"size"`
	Compression int64  `json:"compression,omitempty"`
	MimeType    string `json:"mimeType"`
	Text        string `json:"text,omitempty"`
	Encoding    string `json:"encoding,omitempty"`
	Comment     string `json:"comment,omitempty"`
}

type HARHeader struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

type HARQueryParam struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

type HARCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Path     string `json:"path,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	SameSite string `json:"sameSite,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

type HARPostData struct {
	MimeType string             `json:"mimeType"`
	Params   []HARPostDataParam `json:"params,omitempty"`
	Text     string             `json:"text,omitempty"`
	Encoding string             `json:"encoding,omitempty"`
	Comment  string             `json:"comment,omitempty"`
}

type HARPostDataParam struct {
	Name        string `json:"name"`
	Value       string `json:"value,omitempty"`
	FileName    string `json:"fileName,omitempty"`
	ContentType string `json:"contentType,omitempty"`
	Comment     string `json:"comment,omitempty"`
}

type HARImportResult struct {
	Imported int      `json:"imported"`
	Skipped  int      `json:"skipped"`
	Failed   int      `json:"failed"`
	Errors   []string `json:"errors"`
}

type HARExportQuery struct {
	Host           string
	Method         string
	Keyword        string
	Body           string
	Path           string
	Status         string
	RespMin        int64
	RespMax        int64
	Sort           string
	Order          string
	TaskID         string
	Company        string
	CompanyHosts   []string
	CompanyDomains []string
}

type StoredRequest struct {
	Method  string
	URL     string
	Proto   string
	Headers http.Header
	Body    []byte
}

type harStoredExchange struct {
	ID          string
	TS          int64
	Host        string
	Method      string
	URLTemplate string
	URL         string
	Status      int
	ContentType string
	TaskID      string
	ReqLen      int
	RespLen     int
	LegacyPath  string
	ReqHead     string
	RespHead    string
	ReqBody     []byte
	RespBody    []byte
}

type harImportRecord struct {
	id     string
	record exchangeRecord
}

// ImportHAR imports a HAR 1.2 document into the SQLite index. Oversized
// documents are rejected before any row is written; individual malformed
// entries are counted and reported while valid entries still import.
func (t *Traffic) ImportHAR(raw []byte) (HARImportResult, error) {
	result := HARImportResult{Errors: []string{}}
	if t == nil || t.db == nil {
		return result, errors.New("traffic recording storage is unavailable")
	}
	if int64(len(raw)) > MaxHARImportBytes {
		return result, fmt.Errorf("%w: the JSON body is larger than %d bytes", ErrHARTooLarge, MaxHARImportBytes)
	}
	var document HAR
	if err := json.Unmarshal(raw, &document); err != nil {
		return result, fmt.Errorf("invalid HAR JSON: %w", err)
	}
	if document.Log.Version == "" && document.Log.Creator.Name == "" && document.Log.Entries == nil {
		return result, errors.New("invalid HAR JSON: missing log")
	}
	if version := strings.TrimSpace(document.Log.Version); version != "" && !strings.HasPrefix(version, "1.2") {
		return result, fmt.Errorf("unsupported HAR version %q", version)
	}
	entries := document.Log.Entries
	if len(entries) > MaxHARImportEntries {
		return result, fmt.Errorf("%w: %d entries, limit is %d", ErrHARTooLarge, len(entries), MaxHARImportEntries)
	}

	records := make([]harImportRecord, 0, len(entries))
	decodedBytes := int64(0)
	hashOccurrences := map[string]int{}
	for index := range entries {
		entry := &entries[index]
		exchange, err := harEntryToExternal(entry)
		if errors.Is(err, errHARSkippedEntry) {
			result.Skipped++
			continue
		}
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("entry %d: %v", index, err))
			continue
		}
		decodedBytes += int64(len(exchange.ReqBody) + len(exchange.RespBody))
		if decodedBytes > MaxHARImportDecoded {
			return result, fmt.Errorf("%w: decoded bodies exceed %d bytes", ErrHARTooLarge, MaxHARImportDecoded)
		}
		record, err := t.externalRecord(exchange)
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("entry %d: %v", index, err))
			continue
		}
		exchangeID := strings.TrimSpace(entry.IMTREXExchangeID)
		if exchangeID == "" {
			exchangeID = deterministicHARID(entry, hashOccurrences)
		} else if !validHARID(exchangeID) {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("entry %d: invalid _imtrexExchangeId", index))
			continue
		}
		records = append(records, harImportRecord{id: exchangeID, record: record})
	}

	imported, skipped, err := t.storeImportedRecords(records)
	if err != nil {
		return result, err
	}
	result.Imported += imported
	result.Skipped += skipped
	return result, nil
}

func harEntryToExternal(entry *HAREntry) (ExternalExchange, error) {
	method := entry.Request.Method
	if !isHTTPToken(method) {
		return ExternalExchange{}, fmt.Errorf("invalid HTTP method %q", entry.Request.Method)
	}
	if len(method) > 32 {
		return ExternalExchange{}, errors.New("HTTP method is too long")
	}
	method = strings.ToUpper(method)
	rawURL := strings.TrimSpace(entry.Request.URL)
	if rawURL == "" {
		return ExternalExchange{}, errors.New("missing request URL")
	}
	if strings.ContainsAny(rawURL, "\r\n\x00") {
		return ExternalExchange{}, errors.New("request URL contains control characters")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" {
		return ExternalExchange{}, errors.New("invalid request URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ExternalExchange{}, errHARSkippedEntry
	}
	if parsed.Host == "" {
		return ExternalExchange{}, errors.New("invalid request URL")
	}
	parsed.User = nil

	requestHeaders, err := harHeadersToHTTP(entry.Request.Headers)
	if err != nil {
		return ExternalExchange{}, fmt.Errorf("request headers: %w", err)
	}
	requestHeaders.Del("Host")
	if hasCookieHeader(requestHeaders) == false && len(entry.Request.Cookies) > 0 {
		requestHeaders.Set("Cookie", harRequestCookies(entry.Request.Cookies))
	}

	var requestBody []byte
	if postData := entry.Request.PostData; postData != nil {
		encoding := strings.ToLower(strings.TrimSpace(postData.Encoding))
		switch {
		case encoding == "base64":
			decoded, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(postData.Text))
			if decodeErr != nil {
				return ExternalExchange{}, fmt.Errorf("invalid base64 request body: %w", decodeErr)
			}
			requestBody = decoded
		case encoding != "" && encoding != "identity":
			return ExternalExchange{}, fmt.Errorf("unsupported request body encoding %q", postData.Encoding)
		case postData.Text != "":
			requestBody = []byte(postData.Text)
		case len(postData.Params) > 0:
			requestBody = []byte(harFormBody(postData.Params))
		}
		mimeType := strings.TrimSpace(postData.MimeType)
		if mimeType == "" && len(postData.Params) > 0 && postData.Text == "" {
			mimeType = "application/x-www-form-urlencoded"
		}
		if mimeType != "" && requestHeaders.Get("Content-Type") == "" {
			requestHeaders.Set("Content-Type", mimeType)
		}
	}

	responseHeaders, err := harHeadersToHTTP(entry.Response.Headers)
	if err != nil {
		return ExternalExchange{}, fmt.Errorf("response headers: %w", err)
	}
	if responseHeaders.Get("Set-Cookie") == "" && len(entry.Response.Cookies) > 0 {
		for _, cookie := range entry.Response.Cookies {
			if value := harSetCookie(cookie); value != "" {
				responseHeaders.Add("Set-Cookie", value)
			}
		}
	}

	content := entry.Response.Content
	responseEncoding := strings.ToLower(strings.TrimSpace(content.Encoding))
	var responseBody []byte
	switch responseEncoding {
	case "", "identity":
		if content.Text != "" {
			responseBody = []byte(content.Text)
		}
	case "base64":
		decoded, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(content.Text))
		if decodeErr != nil {
			return ExternalExchange{}, fmt.Errorf("invalid base64 response body: %w", decodeErr)
		}
		responseBody = decoded
	default:
		return ExternalExchange{}, fmt.Errorf("unsupported response content encoding %q", content.Encoding)
	}
	contentType := responseHeaders.Get("Content-Type")
	if contentType == "" {
		contentType = strings.TrimSpace(content.MimeType)
		if contentType != "" {
			responseHeaders.Set("Content-Type", contentType)
		}
	}

	timestamp := int64(0)
	if started := strings.TrimSpace(entry.StartedDateTime); started != "" {
		if parsedTime, parseErr := time.Parse(time.RFC3339Nano, started); parseErr == nil {
			timestamp = parsedTime.Unix()
		} else if parsedTime, parseErr := time.Parse(time.RFC3339, started); parseErr == nil {
			timestamp = parsedTime.Unix()
		}
	}
	status := entry.Response.Status
	if status < 0 {
		status = 0
	}
	return ExternalExchange{
		TS:                  timestamp,
		TaskID:              strings.TrimSpace(entry.IMTREXTaskID),
		URL:                 parsed.String(),
		Method:              method,
		Status:              status,
		ContentType:         contentType,
		ReqHeaders:          requestHeaders,
		RespHeaders:         responseHeaders,
		ReqBody:             requestBody,
		RespBody:            responseBody,
		ReqContentEncoding:  requestHeaders.Get("Content-Encoding"),
		RespContentEncoding: responseHeaders.Get("Content-Encoding"),
	}, nil
}

func deterministicHARID(entry *HAREntry, occurrences map[string]int) string {
	payload, _ := json.Marshal(entry)
	contentHash := sha256.Sum256(payload)
	occurrence := occurrences[string(contentHash[:])]
	occurrences[string(contentHash[:])] = occurrence + 1
	sum := sha256.Sum256(append([]byte(strconv.Itoa(occurrence)+":"), payload...))
	return harIDPrefix + hex.EncodeToString(sum[:16])
}

func validHARID(id string) bool {
	if id == "" || len(id) > harMaxIDLength || strings.TrimSpace(id) != id {
		return false
	}
	for _, character := range id {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func harHeadersToHTTP(headers []HARHeader) (http.Header, error) {
	converted := make(http.Header)
	for _, header := range headers {
		name := strings.TrimSpace(header.Name)
		if !isHTTPToken(name) {
			return nil, fmt.Errorf("invalid HTTP header name %q", header.Name)
		}
		if strings.ContainsAny(header.Value, "\r\n\x00") {
			return nil, fmt.Errorf("HTTP header %q contains CR, LF or NUL", name)
		}
		converted.Add(name, header.Value)
	}
	return converted, nil
}

func harFormBody(params []HARPostDataParam) string {
	parts := make([]string, 0, len(params))
	for _, param := range params {
		if param.Name == "" {
			continue
		}
		parts = append(parts, url.QueryEscape(param.Name)+"="+url.QueryEscape(param.Value))
	}
	return strings.Join(parts, "&")
}

func harRequestCookies(cookies []HARCookie) string {
	parts := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		if cookie.Name == "" {
			continue
		}
		parts = append(parts, cookie.Name+"="+cookie.Value)
	}
	return strings.Join(parts, "; ")
}

func harSetCookie(cookie HARCookie) string {
	if cookie.Name == "" {
		return ""
	}
	parts := []string{cookie.Name + "=" + cookie.Value}
	if cookie.Path != "" {
		parts = append(parts, "Path="+cookie.Path)
	}
	if cookie.Domain != "" {
		parts = append(parts, "Domain="+cookie.Domain)
	}
	if cookie.Expires != "" {
		parts = append(parts, "Expires="+cookie.Expires)
	}
	if cookie.HTTPOnly {
		parts = append(parts, "HttpOnly")
	}
	if cookie.Secure {
		parts = append(parts, "Secure")
	}
	if cookie.SameSite != "" {
		parts = append(parts, "SameSite="+cookie.SameSite)
	}
	return strings.Join(parts, "; ")
}

func hasCookieHeader(headers http.Header) bool {
	return len(headers.Values("Cookie")) > 0
}

func (t *Traffic) storeImportedRecords(records []harImportRecord) (imported int, skipped int, err error) {
	if len(records) == 0 {
		return 0, 0, nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()

	type spilledRecord struct {
		id      string
		record  exchangeRecord
		request storedBody
		reply   storedBody
	}
	prepared := make([]spilledRecord, 0, len(records))
	for _, item := range records {
		record := item.record
		if record.TS == 0 {
			record.TS = time.Now().Unix()
		}
		if record.Host == "" {
			if parsed, parseErr := url.Parse(record.URL); parseErr == nil {
				record.Host = parsed.Hostname()
			}
		}
		if record.URLTemplate == "" {
			if parsed, parseErr := url.Parse(record.URL); parseErr == nil {
				record.URLTemplate = db.TemplatePath(parsed.EscapedPath())
			}
		}
		if record.ContentType == "" {
			record.ContentType = record.RespContentType
		}
		prepared = append(prepared, spilledRecord{
			id:      item.id,
			record:  record,
			request: t.spillEncoded(record.ReqBody, record.ReqContentType, record.ReqEncoding),
			reply:   t.spillEncoded(record.RespBody, record.RespContentType, record.RespEncoding),
		})
	}

	tx, err := t.db.Begin()
	if err != nil {
		return 0, 0, fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	inserted := make([]spilledRecord, 0, len(prepared))
	for _, item := range prepared {
		record := item.record
		result, execErr := tx.Exec(`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,task_id,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?,'')`,
			item.id, record.TS, record.Host, record.Method, record.URLTemplate, record.URL, record.Status, record.ContentType,
			len(record.ReqBody), len(record.RespBody), record.TaskID)
		if execErr != nil {
			return 0, 0, fmt.Errorf("write index: %w", execErr)
		}
		affected, affectedErr := result.RowsAffected()
		if affectedErr != nil {
			return 0, 0, affectedErr
		}
		if affected == 0 {
			skipped++
			continue
		}
		if _, execErr = tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
			item.id, record.ReqHead, item.request.inline, nullIfEmpty(item.request.hash), record.RespHead, item.reply.inline, nullIfEmpty(item.reply.hash)); execErr != nil {
			return 0, 0, fmt.Errorf("write body: %w", execErr)
		}
		for _, hash := range []string{item.request.hash, item.reply.hash} {
			if hash == "" {
				continue
			}
			if _, execErr = tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, item.id); execErr != nil {
				return 0, 0, fmt.Errorf("register blob reference: %w", execErr)
			}
		}
		if t.fts {
			indexText := strings.Join([]string{record.URL, record.ReqHead, item.request.index, record.RespHead, item.reply.index}, "\n")
			if _, execErr = tx.Exec(`INSERT OR REPLACE INTO ex_fts_pending(exchange_id,body_text,queued_at) VALUES(?,?,?)`,
				item.id, indexText, time.Now().UnixNano()); execErr != nil {
				return 0, 0, fmt.Errorf("queue full-text index: %w", execErr)
			}
		}
		inserted = append(inserted, item)
		imported++
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("commit: %w", err)
	}
	if t.fts && imported > 0 {
		t.notePendingFTSQueued(int64(imported))
	}
	for _, item := range inserted {
		t.publishExchangeStream(item.id, item.record)
	}
	return imported, skipped, nil
}

// ExportHAR serializes matching exchanges as a HAR 1.2 document. It reads in a
// stable (ts, id) order and stops at the entry, raw-byte or JSON-size caps.
func (t *Traffic) ExportHAR(query HARExportQuery) ([]byte, HARExportMeta, error) {
	meta := HARExportMeta{}
	if t == nil || t.db == nil {
		return nil, meta, errors.New("traffic recording storage is unavailable")
	}
	if t.ftsTermReady(query.Keyword) || t.ftsTermReady(query.Body) {
		t.waitForPendingFTS()
	}
	where, args := t.harExportWhere(query)
	var totalMatched int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges e`+where, args...).Scan(&totalMatched); err != nil {
		return nil, meta, err
	}
	meta.TotalMatched = totalMatched

	rows, err := t.db.Query(`SELECT e.id,e.ts,e.host,e.method,e.url_template,e.url,e.status,e.content_type,
       e.req_len,e.resp_len,e.path,COALESCE(e.task_id,''),
       COALESCE(b.req_head,''),COALESCE(b.req_body,X''),b.req_blob,
       COALESCE(b.resp_head,''),COALESCE(b.resp_body,X''),b.resp_blob
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id`+where+` ORDER BY e.ts ASC, e.id ASC LIMIT ?`,
		append(append([]any{}, args...), MaxHARExportEntries)...)
	if err != nil {
		return nil, meta, err
	}
	defer rows.Close()

	entries := make([]HAREntry, 0, min(totalMatched, MaxHARExportEntries))
	rawBytes := int64(0)
	jsonBytes := int64(0)
	stopReason := ""
	for rows.Next() {
		var row harStoredExchange
		var reqBlob, respBlob sql.NullString
		var inlineReq, inlineResp []byte
		if err := rows.Scan(&row.ID, &row.TS, &row.Host, &row.Method, &row.URLTemplate, &row.URL, &row.Status, &row.ContentType,
			&row.ReqLen, &row.RespLen, &row.LegacyPath, &row.TaskID,
			&row.ReqHead, &inlineReq, &reqBlob, &row.RespHead, &inlineResp, &respBlob); err != nil {
			return nil, meta, err
		}
		rawEstimate := int64(len(row.URL)+len(row.ReqHead)+len(row.RespHead)) + int64(row.ReqLen) + int64(row.RespLen)
		if rawBytes+rawEstimate > MaxHARExportRawBytes {
			stopReason = "max_raw_bytes"
			break
		}
		row.ReqBody = inlineReq
		row.RespBody = inlineResp
		if reqBlob.Valid && reqBlob.String != "" {
			body, readErr := t.readHARBlob(reqBlob.String)
			if readErr != nil {
				return nil, meta, readErr
			}
			row.ReqBody = body
		}
		if respBlob.Valid && respBlob.String != "" {
			body, readErr := t.readHARBlob(respBlob.String)
			if readErr != nil {
				return nil, meta, readErr
			}
			row.RespBody = body
		}
		if strings.TrimSpace(row.LegacyPath) != "" && row.ReqHead == "" && !reqBlob.Valid {
			loadErr := t.loadLegacyHARBodies(&row)
			if loadErr != nil {
				return nil, meta, loadErr
			}
		}
		actualRaw := int64(len(row.URL) + len(row.ReqHead) + len(row.RespHead) + len(row.ReqBody) + len(row.RespBody))
		if rawBytes+actualRaw > MaxHARExportRawBytes {
			stopReason = "max_raw_bytes"
			break
		}
		rawBytes += actualRaw
		entry := buildHAREntry(row)
		encodedEntry, marshalErr := json.Marshal(entry)
		if marshalErr != nil {
			return nil, meta, marshalErr
		}
		if jsonBytes+int64(len(encodedEntry))+256 > MaxHARExportJSONBytes {
			stopReason = "max_json_bytes"
			break
		}
		entries = append(entries, entry)
		jsonBytes += int64(len(encodedEntry))
	}
	if err := rows.Err(); err != nil {
		return nil, meta, err
	}

	meta.Entries = len(entries)
	if stopReason != "" {
		meta.Truncated = true
		meta.TruncatedReason = stopReason
	} else if totalMatched > len(entries) {
		meta.Truncated = true
		meta.TruncatedReason = "max_entries"
	}
	document := HAR{
		Log: HARLog{
			Version:       harVersion,
			Creator:       HARCreator{Name: harCreatorName, Version: harVersion},
			Entries:       entries,
			HARExportMeta: meta,
		},
		HARExportMeta: meta,
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, meta, err
	}
	for int64(len(raw)) > MaxHARExportJSONBytes && len(entries) > 0 {
		entries = entries[:len(entries)-1]
		meta.Entries = len(entries)
		meta.Truncated = true
		meta.TruncatedReason = "max_json_bytes"
		document.Log.Entries = entries
		document.Log.HARExportMeta = meta
		document.HARExportMeta = meta
		raw, err = json.Marshal(document)
		if err != nil {
			return nil, meta, err
		}
	}
	return raw, meta, nil
}

func (t *Traffic) harExportWhere(query HARExportQuery) (string, []any) {
	where := " WHERE 1=1"
	var args []any
	add := func(condition string, values ...any) {
		where += " AND " + condition
		args = append(args, values...)
	}
	if host := strings.TrimSpace(query.Host); host != "" {
		add("LOWER(e.host) LIKE ?", "%"+strings.ToLower(host)+"%")
	}
	if method := strings.TrimSpace(query.Method); method != "" {
		add("e.method=?", strings.ToUpper(method))
	}
	if path := strings.TrimSpace(query.Path); path != "" {
		add("e.url_template LIKE ?", "%"+path+"%")
	}
	if condition, statusArgs, ok := statusFilter(query.Status); ok {
		add("("+strings.ReplaceAll(condition, "status", "e.status")+")", statusArgs...)
	}
	if query.RespMin > 0 {
		add("e.resp_len>=?", query.RespMin)
	}
	if query.RespMax > 0 {
		add("e.resp_len<=?", query.RespMax)
	}
	if taskID := strings.TrimSpace(query.TaskID); taskID != "" {
		add("e.task_id=?", taskID)
	}
	if term := strings.TrimSpace(query.Keyword); term != "" {
		like := "%" + term + "%"
		const metadata = "e.host LIKE ? OR e.url LIKE ? OR e.url_template LIKE ? OR e.method LIKE ? OR e.content_type LIKE ? OR CAST(e.status AS TEXT) LIKE ?"
		if _, argument, ok := t.ftsFilter(term); ok {
			add("(("+metadata+") OR e.rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?))",
				like, like, like, like, like, like, argument)
		} else {
			add("("+metadata+")", like, like, like, like, like, like)
		}
	}
	if body := strings.TrimSpace(query.Body); body != "" {
		if _, argument, ok := t.ftsFilter(body); ok {
			add("e.rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)", argument)
		}
	}
	if strings.TrimSpace(query.Company) != "" || len(query.CompanyHosts) > 0 || len(query.CompanyDomains) > 0 {
		hosts := query.CompanyHosts
		if hosts == nil {
			hosts = []string{}
		}
		domains := query.CompanyDomains
		if domains == nil {
			domains = []string{}
		}
		hostsJSON, _ := json.Marshal(hosts)
		domainsJSON, _ := json.Marshal(domains)
		add("(LOWER(e.host) IN (SELECT LOWER(value) FROM json_each(?)) OR EXISTS (SELECT 1 FROM json_each(?) AS domain WHERE LOWER(e.host)=LOWER(domain.value) OR LOWER(e.host) LIKE '%.'||LOWER(domain.value)))",
			string(hostsJSON), string(domainsJSON))
	}
	return where, args
}

func (t *Traffic) readHARBlob(hash string) ([]byte, error) {
	reader, _, err := t.Blob(hash)
	if err != nil {
		return nil, err
	}
	body, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return body, nil
}

func (t *Traffic) loadLegacyHARBodies(row *harStoredExchange) error {
	if t == nil || row == nil || !filepath.IsLocal(row.LegacyPath) {
		return errors.New("invalid legacy traffic path")
	}
	requestRaw, err := os.ReadFile(filepath.Join(t.dir, row.LegacyPath, "request.http"))
	if err != nil {
		return err
	}
	responseRaw, err := os.ReadFile(filepath.Join(t.dir, row.LegacyPath, "response.http"))
	if err != nil {
		return err
	}
	reqHead, reqBody, _ := splitRawHTTPMessage(string(requestRaw))
	row.ReqHead, row.ReqBody = reqHead, []byte(reqBody)
	respHead, respBody, _ := splitRawHTTPMessage(string(responseRaw))
	row.RespHead, row.RespBody = respHead, []byte(respBody)
	return nil
}

func buildHAREntry(row harStoredExchange) HAREntry {
	requestFirstLine, requestHeaders := parseHeadHeaders(row.ReqHead)
	responseFirstLine, responseHeaders := parseHeadHeaders(row.RespHead)
	if row.Host != "" && headerValues(requestHeaders, "Host") == nil {
		requestHeaders = append([]HARHeader{{Name: "Host", Value: row.Host}}, requestHeaders...)
	}
	sanitizedURL := stripURLUserinfo(row.URL)
	parsedURL, _ := url.Parse(sanitizedURL)
	queryString := []HARQueryParam{}
	if parsedURL != nil && parsedURL.RawQuery != "" {
		for _, pair := range strings.Split(parsedURL.RawQuery, "&") {
			name, value, _ := strings.Cut(pair, "=")
			decodedName, nameErr := url.QueryUnescape(name)
			if nameErr != nil {
				decodedName = name
			}
			decodedValue, valueErr := url.QueryUnescape(value)
			if valueErr != nil {
				decodedValue = value
			}
			queryString = append(queryString, HARQueryParam{Name: decodedName, Value: decodedValue})
		}
	}
	requestCookies := cookiesFromHeaders(requestHeaders)
	responseCookies := cookiesFromSetCookieHeaders(responseHeaders)

	var postData *HARPostData
	if len(row.ReqBody) > 0 {
		mimeType := headerFirstValue(requestHeaders, "Content-Type")
		contentEncoding := headerFirstValue(requestHeaders, "Content-Encoding")
		isBinary := harBodyIsBinary(mimeType, contentEncoding, row.ReqBody)
		if mimeType == "" && isBinary {
			mimeType = "application/octet-stream"
		}
		postData = &HARPostData{MimeType: mimeType}
		if isBinary {
			postData.Text = base64.StdEncoding.EncodeToString(row.ReqBody)
			postData.Encoding = "base64"
		} else {
			postData.Text = string(row.ReqBody)
			if strings.HasPrefix(strings.ToLower(mimeType), "application/x-www-form-urlencoded") {
				postData.Params = formParamsFromBody(row.ReqBody)
			}
		}
	}

	responseContentType := row.ContentType
	if responseContentType == "" {
		responseContentType = headerFirstValue(responseHeaders, "Content-Type")
	}
	responseEncoding := headerFirstValue(responseHeaders, "Content-Encoding")
	content := HARContent{Size: int64(len(row.RespBody)), MimeType: responseContentType}
	if len(row.RespBody) > 0 {
		if harBodyIsBinary(responseContentType, responseEncoding, row.RespBody) {
			content.Text = base64.StdEncoding.EncodeToString(row.RespBody)
			content.Encoding = "base64"
		} else {
			content.Text = string(row.RespBody)
		}
	}

	requestMethod := strings.ToUpper(strings.TrimSpace(row.Method))
	if requestMethod == "" {
		fields := strings.Fields(requestFirstLine)
		if len(fields) > 0 {
			requestMethod = fields[0]
		}
	}
	requestVersion := "HTTP/1.1"
	if fields := strings.Fields(requestFirstLine); len(fields) >= 3 && strings.HasPrefix(strings.ToUpper(fields[2]), "HTTP/") {
		requestVersion = fields[2]
	}
	responseVersion := "HTTP/1.1"
	if fields := strings.Fields(responseFirstLine); len(fields) > 0 && strings.HasPrefix(strings.ToUpper(fields[0]), "HTTP/") {
		responseVersion = fields[0]
	}
	statusText := http.StatusText(row.Status)
	if fields := strings.Fields(responseFirstLine); len(fields) >= 3 {
		statusText = strings.Join(fields[2:], " ")
	}

	return HAREntry{
		StartedDateTime: time.Unix(row.TS, 0).UTC().Format("2006-01-02T15:04:05.000Z"),
		Time:            0,
		Request: HARRequest{
			Method:      requestMethod,
			URL:         sanitizedURL,
			HTTPVersion: requestVersion,
			Cookies:     requestCookies,
			Headers:     requestHeaders,
			QueryString: queryString,
			PostData:    postData,
			HeadersSize: int64(len(row.ReqHead)),
			BodySize:    int64(len(row.ReqBody)),
		},
		Response: HARResponse{
			Status:      row.Status,
			StatusText:  statusText,
			HTTPVersion: responseVersion,
			Cookies:     responseCookies,
			Headers:     responseHeaders,
			Content:     content,
			RedirectURL: headerFirstValue(responseHeaders, "Location"),
			HeadersSize: int64(len(row.RespHead)),
			BodySize:    int64(len(row.RespBody)),
		},
		Timings:          HARTimings{},
		IMTREXExchangeID: row.ID,
		IMTREXTaskID:     row.TaskID,
	}
}

func parseHeadHeaders(raw string) (string, []HARHeader) {
	headers := []HARHeader{}
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	firstLine := ""
	seenFirstLine := false
	for _, line := range strings.Split(normalized, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !seenFirstLine {
			firstLine = line
			seenFirstLine = true
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if len(headers) > 0 {
				headers[len(headers)-1].Value += " " + strings.TrimSpace(line)
			}
			continue
		}
		name, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		headers = append(headers, HARHeader{Name: name, Value: strings.TrimSpace(value)})
	}
	return firstLine, headers
}

func headerValues(headers []HARHeader, name string) []string {
	var values []string
	for _, header := range headers {
		if strings.EqualFold(header.Name, name) {
			values = append(values, header.Value)
		}
	}
	return values
}

func headerFirstValue(headers []HARHeader, name string) string {
	values := headerValues(headers, name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func cookiesFromHeaders(headers []HARHeader) []HARCookie {
	cookies := []HARCookie{}
	for _, value := range headerValues(headers, "Cookie") {
		for _, part := range strings.Split(value, ";") {
			name, cookieValue, found := strings.Cut(strings.TrimSpace(part), "=")
			if !found || name == "" {
				continue
			}
			cookies = append(cookies, HARCookie{Name: name, Value: cookieValue})
		}
	}
	return cookies
}

func cookiesFromSetCookieHeaders(headers []HARHeader) []HARCookie {
	cookies := []HARCookie{}
	for _, value := range headerValues(headers, "Set-Cookie") {
		parts := strings.Split(value, ";")
		if len(parts) == 0 {
			continue
		}
		name, cookieValue, found := strings.Cut(strings.TrimSpace(parts[0]), "=")
		if !found || name == "" {
			continue
		}
		cookie := HARCookie{Name: name, Value: cookieValue}
		for _, attribute := range parts[1:] {
			attribute = strings.TrimSpace(attribute)
			lower := strings.ToLower(attribute)
			switch {
			case lower == "httponly":
				cookie.HTTPOnly = true
			case lower == "secure":
				cookie.Secure = true
			case strings.HasPrefix(lower, "path="):
				cookie.Path = attribute[len("path="):]
			case strings.HasPrefix(lower, "domain="):
				cookie.Domain = attribute[len("domain="):]
			case strings.HasPrefix(lower, "expires="):
				cookie.Expires = attribute[len("expires="):]
			case strings.HasPrefix(lower, "samesite="):
				cookie.SameSite = attribute[len("samesite="):]
			}
		}
		cookies = append(cookies, cookie)
	}
	return cookies
}

func formParamsFromBody(body []byte) []HARPostDataParam {
	params := []HARPostDataParam{}
	for _, pair := range strings.Split(string(body), "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		decodedName, nameErr := url.QueryUnescape(name)
		if nameErr != nil {
			decodedName = name
		}
		decodedValue, valueErr := url.QueryUnescape(value)
		if valueErr != nil {
			decodedValue = value
		}
		params = append(params, HARPostDataParam{Name: decodedName, Value: decodedValue})
	}
	return params
}

func harBodyIsBinary(contentType, contentEncoding string, body []byte) bool {
	if isBinaryBodyWithEncoding(contentType, contentEncoding, body) {
		return true
	}
	return !utf8.Valid(body)
}

func stripURLUserinfo(raw string) string {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.User == nil {
		return trimmed
	}
	parsed.User = nil
	return parsed.String()
}

// LoadStoredRequest reads the complete recorded request of one exchange for
// replay, loading a spilled body from the blob store rather than its preview.
func (t *Traffic) LoadStoredRequest(id string) (StoredRequest, error) {
	var request StoredRequest
	if t == nil || t.db == nil {
		return request, errors.New("traffic recording storage is unavailable")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return request, errors.New("missing exchange id")
	}
	var method, rawURL, legacyPath string
	if err := t.db.QueryRow(`SELECT method,url,path FROM exchanges WHERE id=?`, id).Scan(&method, &rawURL, &legacyPath); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return request, fmt.Errorf("exchange %s does not exist", id)
		}
		return request, err
	}
	var head string
	var inline []byte
	var blob sql.NullString
	err := t.db.QueryRow(`SELECT req_head,req_body,req_blob FROM exchange_bodies WHERE id=?`, id).Scan(&head, &inline, &blob)
	var body []byte
	switch {
	case err == nil:
		if blob.Valid && blob.String != "" {
			loaded, readErr := t.readHARBlob(blob.String)
			if readErr != nil {
				return request, fmt.Errorf("load the recorded request body: %w", readErr)
			}
			body = loaded
		} else {
			body = append([]byte(nil), inline...)
		}
	case errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacyPath) != "":
		if !filepath.IsLocal(legacyPath) {
			return request, errors.New("invalid legacy traffic path")
		}
		raw, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "request.http"))
		if readErr != nil {
			return request, readErr
		}
		rawHead, rawBody, _ := splitRawHTTPMessage(string(raw))
		head, body = rawHead, []byte(rawBody)
	case err != nil:
		return request, err
	}
	request = StoredRequest{
		Method:  method,
		URL:     rawURL,
		Proto:   "HTTP/1.1",
		Headers: make(http.Header),
		Body:    body,
	}
	firstLine, headers := parseHeadHeaders(head)
	for _, header := range headers {
		request.Headers.Add(header.Name, header.Value)
	}
	fields := strings.Fields(firstLine)
	if request.Method == "" && len(fields) > 0 {
		request.Method = fields[0]
	}
	if len(fields) >= 3 && strings.HasPrefix(strings.ToUpper(fields[2]), "HTTP/") {
		request.Proto = fields[2]
	}
	return request, nil
}

// EnsureReplayNonceStripping registers the addon that removes the internal
// replay marker before the recording proxy forwards a request upstream.
func (t *Traffic) EnsureReplayNonceStripping() {
	if t == nil || t.proxy == nil {
		return
	}
	if _, loaded := replayNonceInstalled.LoadOrStore(t, struct{}{}); loaded {
		return
	}
	t.proxy.AddAddon(&replayNonceAddon{})
}

type replayNonceAddon struct {
	mproxy.BaseAddon
}

func (addon *replayNonceAddon) Requestheaders(flow *mproxy.Flow) {
	if flow == nil || flow.Request == nil || flow.Request.Header == nil {
		return
	}
	flow.Request.Header.Del(ReplayNonceHeader)
}

var replayNonceInstalled sync.Map

// ValidHTTPToken reports whether value is a non-empty RFC 7230 token.
func ValidHTTPToken(value string) bool {
	return isHTTPToken(value)
}

// ValidHTTPMethod reports whether method is a valid HTTP method token.
func ValidHTTPMethod(method string) bool {
	return len(method) <= 32 && isHTTPToken(method)
}
