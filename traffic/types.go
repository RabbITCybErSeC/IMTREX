package traffic

import (
	"fmt"
	"net/http"
	"strings"
)

// Stream directions carried by traffic stream messages. Requests travel
// client-to-server (c2s); responses travel server-to-client (s2c).
const (
	StreamDirectionClientToServer = "c2s"
	StreamDirectionServerToClient = "s2c"
)

// Stream message kinds. A meta row reports dropped stream entries without
// consuming a directional message slot; its Seq stays at the original stream
// position of the last dropped entry.
const (
	StreamTypeMessage = "message"
	StreamTypeMeta    = "meta"
)

// ExchangeMeta is one row of the index (returned by Search and Page).
type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Path        string `json:"path"`
	TaskID      string `json:"task_id,omitempty"`
}

// PageQuery bundles the optional filters and sort order for Page. Every filter
// is combined with AND; an empty string skips that filter, and RespMin/RespMax
// of -1 skip the response-size bounds. An empty Sort/Order defaults to
// newest-first by timestamp.
type PageQuery struct {
	Host    string // host substring
	Method  string // exact method (case-insensitive)
	Query   string // broad search box: metadata columns OR captured text
	Body    string // content box: captured request/response text only (full-text)
	Path    string // url_template substring — the vulnerability's path
	Status  string // exact code ("404") or class bucket ("4xx")
	RespMin int64  // minimum resp_len, or -1 when unset
	RespMax int64  // maximum resp_len, or -1 when unset
	Sort    string // ts | status | resp_len (default ts)
	Order   string // asc | desc (default desc)
	TaskID  string // capture-chain task attribution filter
}

// StreamMessage is one directional event in the recorded traffic stream.
type StreamMessage struct {
	Seq        int64  `json:"seq"`
	Type       string `json:"type"`
	Direction  string `json:"direction,omitempty"`
	ExchangeID string `json:"exchange_id,omitempty"`
	TaskID     string `json:"task_id,omitempty"`
	TS         int64  `json:"ts,omitempty"`
	Host       string `json:"host,omitempty"`
	Method     string `json:"method,omitempty"`
	URL        string `json:"url,omitempty"`
	Status     int    `json:"status,omitempty"`
	ReqLen     int    `json:"req_len,omitempty"`
	RespLen    int    `json:"resp_len,omitempty"`
	Dropped    int64  `json:"dropped,omitempty"`
}

// StreamQuery selects a slice of the traffic stream while retaining each
// message's original sequence number and any dropped-count meta row.
type StreamQuery struct {
	Since     int64
	Direction string
	TaskID    string
	Limit     int
}

// NormalizeStreamDirection validates the optional direction filter. An empty
// value means all directions; anything other than c2s/s2c is rejected.
func NormalizeStreamDirection(raw string) (string, error) {
	direction := strings.ToLower(strings.TrimSpace(raw))
	switch direction {
	case "", StreamDirectionClientToServer, StreamDirectionServerToClient:
		return direction, nil
	default:
		return "", fmt.Errorf("direction must be %s or %s", StreamDirectionClientToServer, StreamDirectionServerToClient)
	}
}

// ExternalExchange is a pre-parsed exchange recorded by an external capture
// source (browser extension, collector, or replay import). Empty header blocks
// and derived fields are filled in by RecordExternal.
type ExternalExchange struct {
	TS                  int64
	TaskID              string
	Host                string
	Method              string
	URL                 string
	Status              int
	ContentType         string
	ReqHead             string
	RequestHead         string
	ReqBody             []byte
	RequestBody         []byte
	ReqHeaders          http.Header
	RequestHeaders      http.Header
	ReqContentEncoding  string
	RespHead            string
	ResponseHead        string
	RespBody            []byte
	ResponseBody        []byte
	RespHeaders         http.Header
	ResponseHeaders     http.Header
	RespContentEncoding string
}

// exchangeRecord is the normalized payload shared by the proxy recorder and
// RecordExternal before it is persisted into SQLite.
type exchangeRecord struct {
	TS              int64
	TaskID          string
	Host            string
	Method          string
	URLTemplate     string
	URL             string
	Status          int
	ContentType     string
	ReqHead         string
	RespHead        string
	ReqBody         []byte
	RespBody        []byte
	ReqContentType  string
	ReqEncoding     string
	RespContentType string
	RespEncoding    string
}
