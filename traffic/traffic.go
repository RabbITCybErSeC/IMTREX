// Package traffic implements the request-recording subsystem (docs §10): an
// embedded go-mitmproxy proxy whose addon writes every target HTTP exchange into
// a human-browsable file tree, with a sidecar SQLite index for paged queries.
// Full capture, plaintext (no redaction), target HTTP only.
package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/egress"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/permission"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	sqlite "modernc.org/sqlite"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT,
  task_id      TEXT
);
CREATE INDEX IF NOT EXISTS idx_ex_host_ts ON exchanges(host, ts DESC);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);

CREATE TABLE IF NOT EXISTS exchange_rewrites (
  exchange_id TEXT NOT NULL,
  rule_id     INTEGER NOT NULL,
  PRIMARY KEY (exchange_id, rule_id)
);
CREATE INDEX IF NOT EXISTS idx_exchange_rewrites_ex ON exchange_rewrites(exchange_id);
`

// ftsSchema is applied separately from indexSchema: a driver build without FTS5
// must degrade to "no full-text search" rather than take the whole recorder down.
// trigram (not the default unicode61) is required for two reasons this subsystem
// depends on: it matches arbitrary substrings — "ssw0r" finds "P@ssw0rd" — and it
// handles CJK, which unicode61 does not tokenize. Contentless (content=”) keeps
// only the index, since the text itself lives in exchange_bodies; contentless_delete
// lets rows be deleted without replaying the original text back in.
const ftsSchema = `CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);`

const (
	// maxInlineBody is the cutoff between a body stored inline (SQLite column) and
	// one spilled to the content-addressed blob store.
	maxInlineBody = 256 * 1024
	// blobPreview is how much of a spilled body stays inline so readers can tell
	// what it is (JSON shape, SQL dump header, ZIP magic) without fetching it.
	blobPreview = 8 * 1024
	// maxIndexBody caps a single body's contribution to the full-text index. Text
	// is indexed in full below this; binary never reaches the index at all.
	maxIndexBody = 4 * 1024 * 1024
	// minTrigram is the shortest term the trigram tokenizer can match; shorter
	// queries fall back to metadata LIKE.
	minTrigram = 3
	// maxBlobRead caps one traffic_blob read so paging through a large body never
	// floods the agent's context.
	maxBlobRead = 8 * 1024
	// autoVacuumIncremental is SQLite's numeric value for auto_vacuum=incremental.
	autoVacuumIncremental = 2
	// reclaimChunkPages bounds how much index space one locked step returns to the
	// filesystem (pages are 4KiB, so ~32MB). Reclamation holds the write lock, and
	// record() runs before go-mitmproxy replies to the client, so an unbounded
	// pass would stall the very requests being recorded.
	reclaimChunkPages = 8192
	// reclaimMergePages bounds the full-text merge done alongside each chunk.
	// Deleting from a contentless_delete index only writes tombstones; merging is
	// what discards them, and left undone the index grows on every deletion.
	reclaimMergePages = 256
	// reclaimMergeSteps bounds how many merges one reclamation performs. fts5
	// offers no way to ask whether an index has settled — its special INSERT
	// registers a row change of its own, so change counting cannot tell a real
	// merge from a no-op — so the budget is simply spent down, and whatever is
	// left over falls to the next deletion.
	reclaimMergeSteps = 16
	// reclaimMaxSteps backstops the loop. Both merging and incremental_vacuum are
	// documented to stop making progress eventually, but a reclamation that cannot
	// converge must give up rather than spin holding the write lock.
	reclaimMaxSteps = 512
	// reclaimBudget caps one background reclamation. Deleting a busy host can free
	// gigabytes, and the next deletion resumes wherever this one stopped.
	reclaimBudget = 5 * time.Minute
	// captureTokenHeader/captureTaskHeader are injected by the sandbox egress
	// proxy when it chains into this recording proxy. A valid token attributes
	// every exchange on that connection to the task id; both headers are removed
	// before the request is forwarded or recorded.
	captureTokenHeader = "X-Imtrex-Capture-Token"
	captureTaskHeader  = "X-Imtrex-Task-ID"
)

// TrafficSearchDescription is persisted into the tool catalog for new and
// upgraded installations. Keep it in the traffic package so the runtime tool
// and the catalog migration cannot drift apart.
const TrafficSearchDescription = "Search the target traffic captured by the recording proxy (host is required; a bare host, host:port or a full URL all work, and results can be filtered further by a URL substring or a body keyword). When a port is given, only that service's traffic is returned, so different ports on the same IP are never mixed up. body_contains runs a full-text search over the captured request/response headers and bodies, supporting arbitrary substrings and non-ASCII text (at least 3 characters). Only an extremely light index is returned (id/method/url/status/resp_len), with no response content; once results are non-empty you must verify each request/response with traffic_get, and only then pass the IDs that genuinely support the current finding to bind_finding_traffic. The default page size is 3 and the maximum is 10; use page to page through larger result sets."

// Traffic runs the recording proxy and owns the file tree + index.
type Traffic struct {
	dir   string
	addr  string
	db    *sql.DB
	wmu   sync.Mutex // serializes record() vs DeleteHost (incl. blob GC)
	seq   atomic.Int64
	proxy *mproxy.Proxy
	// fts reports whether the full-text index is available. False on a driver
	// build without FTS5: recording and metadata search still work, body search
	// degrades to unsupported rather than erroring.
	fts bool
	// reaping tracks background reclamation of legacy trees and index space, so
	// shutdown and tests can wait for it instead of racing it.
	reaping sync.WaitGroup
	// incrementalVacuum reports whether the index can return freed pages to the
	// filesystem on its own. False on a database created before this was the
	// default: PRAGMA incremental_vacuum is a silent no-op there, so deletions
	// reclaim nothing until an explicit full compaction converts the file.
	incrementalVacuum bool
	// reclaiming keeps a single background reclamation in flight. Concurrent ones
	// would only contend for wmu, never finish sooner.
	reclaiming atomic.Bool
	// closed is shut by Close so a reclamation abandons its remaining budget
	// instead of holding shutdown open for minutes. Nil on the zero value, which
	// stopping() treats as "not closing".
	closed    chan struct{}
	closeOnce sync.Once
	// pass is the set of hosts whose MITM interception failed for a proxy/protocol
	// reason; connections to them are tunneled transparently (fail-open) so the
	// request still reaches the target — unrecorded — instead of being killed.
	pass sync.Map // hostname(string) -> struct{}
	// upstream is the global egress proxy every captured request is forwarded
	// through (nil = dial targets directly). Both the intercepted and the
	// transparent-passthrough paths honor it (go-mitmproxy's getUpstreamConn),
	// so no host escapes it. Hot-swappable at runtime via SetUpstreamProxy.
	upstream atomic.Pointer[url.URL]

	// captureMu guards the shared secret used to authenticate sandbox capture
	// chain markers. Empty disables task attribution.
	captureMu    sync.RWMutex
	captureToken string
	flowCapture  sync.Map // *mproxy.Flow -> task id string (plain HTTP request)
	connCapture  sync.Map // ClientConn.Id (uuid) -> task id string (CONNECT tunnel)
	flowReleases sync.Map // *mproxy.Flow -> func() pacing release callback

	// Background full-text index worker state (see index_async.go).
	ftsMu       sync.Mutex
	ftsWake     chan struct{}
	ftsProgress chan struct{}
	ftsQueued   int64
	ftsDrained  int64
	ftsStarted  bool
	ftsHook     func()
	ftsBarrier  func()
	ftsWG       sync.WaitGroup

	// Traffic stream history (see publishTrafficStream).
	streamMu      sync.Mutex
	streamSeq     int64
	streamHistory []StreamMessage
	streamDropped int64
	streamMetaSeq int64

	// retentionOnce starts the hourly retention sweep at most once.
	retentionOnce sync.Once

	// Declarative rewrite rules (see rewrite.go). The compiled snapshot is read
	// lock-free on the proxy hot path; only rule writes swap it atomically.
	rewrites               atomic.Pointer[CompiledRuleSet]
	rewriteStateMu         sync.Mutex
	rewriteStates          map[*mproxy.Flow]*rewriteFlowState
	rewriteStateSeq        uint64
	rewriteSnapshotEntries int
	rewriteSnapshotBytes   int64
	rewriteRequestApplied  atomic.Int64
	rewriteResponseApplied atomic.Int64
	rewriteSkipped         atomic.Int64
}

// Open initializes the traffic tree, blob store and SQLite index under dir.
func Open(dir, addr string) (*Traffic, error) {
	blobRoot := filepath.Join(dir, "_blobs")
	for _, d := range []string{dir, filepath.Join(dir, "_index"), blobRoot, filepath.Join(dir, "_ca")} {
		mode := os.FileMode(0o755)
		if d == blobRoot {
			mode = 0o700
		}
		if err := os.MkdirAll(d, mode); err != nil {
			return nil, err
		}
	}
	if err := tightenBlobTree(blobRoot); err != nil {
		log.Printf("[traffic] failed to tighten blob store permissions: %v", err)
	}
	// busy_timeout is a per-connection setting, so it belongs in the DSN rather
	// than in a one-off Exec: the pool opens connections on demand, and an Exec
	// only configures whichever one happened to serve it — leaving every other
	// connection to fail instantly the moment a writer holds the database.
	// Transactions start IMMEDIATE so a write transaction waits for the write
	// lock at BEGIN instead of upgrading a read snapshot after the FTS worker
	// commits (which SQLite rejects with SQLITE_BUSY_SNAPSHOT instead of retrying).
	// The driver splits the DSN at the first '?', so a data directory containing
	// one would silently name a different file; that path falls back to a bare
	// DSN, where initIndex still applies the pragmas to its own connection.
	index := filepath.Join(dir, "_index", "index.sqlite")
	dsn := index
	if !strings.ContainsRune(index, '?') {
		dsn = "file:" + index + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	t := &Traffic{
		dir:          dir,
		addr:         addr,
		db:           db,
		closed:       make(chan struct{}),
		captureToken: strings.TrimSpace(os.Getenv("IMTREX_CAPTURE_TOKEN")),
	}
	if err := t.initIndex(); err != nil {
		db.Close()
		return nil, err
	}

	p, err := mproxy.NewProxy(&mproxy.Options{
		Addr:        addr,
		SslInsecure: true,
		CaRootPath:  filepath.Join(dir, "_ca"),
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	// Upstream selection. By default (no global egress proxy set) targets are
	// dialed DIRECTLY: go-mitmproxy's own default upstream uses
	// http.ProxyFromEnvironment, so an HTTP_PROXY/HTTPS_PROXY in the environment
	// (a VPN/system proxy) would make it forward target requests through that
	// external proxy — which can't reach the target → 502. Returning nil forces
	// a direct dial. When a global egress proxy IS configured (SetUpstreamProxy),
	// every captured request — intercepted AND transparently tunneled — is
	// forwarded through it instead, so no host leaks the real source IP.
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return t.upstream.Load(), nil })
	// Fail-open: MITM every host by default, EXCEPT ones a prior request proved we
	// can't intercept without breaking (see maybePassthrough). Those are tunneled
	// transparently so the request still reaches the target instead of being killed.
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		_, tunnel := t.pass.Load(hostOnly(req.Host))
		return !tunnel
	})
	p.AddAddon(&sink{t: t})
	t.proxy = p
	t.startAsyncIndexer()
	egress.RegisterRecordingProxy(t.ProxyAddr())
	return t, nil
}

// tightenBlobTree clamps an existing blob store to owner-only permissions. It
// walks via os.OpenRoot and skips symlinks/non-regular entries instead of
// chmodding through them.
func tightenBlobTree(rootDir string) error {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer root.Close()
	var tighten func(rel string) error
	tighten = func(rel string) error {
		info, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
			return nil
		}
		file, err := root.OpenFile(rel, os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if info.IsDir() {
			mode = 0o700
		}
		if err := file.Chmod(info.Mode().Perm() & mode); err != nil {
			_ = file.Close()
			return err
		}
		if !info.IsDir() {
			return file.Close()
		}
		entries, err := file.ReadDir(-1)
		closeErr := file.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		for _, entry := range entries {
			if err := tighten(path.Join(rel, entry.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	return tighten(".")
}

// initIndex applies the schema on a single pinned connection. Pinning is what
// makes auto_vacuum reliable: it can only be set while the database still holds
// no tables, and only the VACUUM that follows writes it into the file header —
// two steps a pooled *sql.DB is free to route to different connections, which
// would silently drop the setting.
//
// auto_vacuum=incremental is what lets a deletion hand freed pages back to the
// filesystem. Without it SQLite merely chains them onto its freelist, so the
// index file never shrinks no matter how much traffic is deleted — and since
// every body below maxInlineBody lives in that file, plus a trigram index
// roughly twice the size of the text it covers, a capture-heavy install ends up
// holding gigabytes for traffic it no longer has. On a database that already has
// tables the pragma is a documented no-op, so installs created before this keep
// auto_vacuum=0 until a full compaction converts the file; incrementalVacuum
// records that so reclaim can say so instead of pretending to reclaim.
func (t *Traffic) initIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Re-applied rather than left to the DSN so the bare-DSN fallback in Open is
	// still correct: journal_mode persists in the file header, which is what every
	// later connection reads.
	for _, p := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return err
		}
	}
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		for _, p := range []string{`PRAGMA auto_vacuum=incremental`, `VACUUM`} {
			if _, err := conn.ExecContext(ctx, p); err != nil {
				return err
			}
		}
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	t.incrementalVacuum = mode == autoVacuumIncremental
	if !t.incrementalVacuum {
		log.Printf("[traffic] the index database has incremental vacuum disabled (auto_vacuum=%d): deleting traffic will not shrink index.sqlite; run a storage compaction once to convert it", mode)
	}
	if _, err := conn.ExecContext(ctx, indexSchema); err != nil {
		return err
	}
	if err := ensureExchangeTaskColumn(ctx, conn); err != nil {
		return err
	}
	for _, statement := range []string{
		`DROP INDEX IF EXISTS idx_ex_host`,
		`CREATE INDEX IF NOT EXISTS idx_ex_task_ts ON exchanges(task_id, ts DESC)`,
		asyncFTSSchema,
	} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, ftsSchema); err != nil {
		log.Printf("[traffic] the full-text index is unavailable, body search will be disabled (metadata search is unaffected): %v", err)
		return nil
	}
	t.fts = true
	return nil
}

// ensureExchangeTaskColumn upgrades an existing index in place. SQLite has no
// ADD COLUMN IF NOT EXISTS, so the column list is checked first.
func ensureExchangeTaskColumn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(exchanges)`)
	if err != nil {
		return err
	}
	hasTaskID := false
	for rows.Next() {
		var cid, notNull, pk int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			rows.Close()
			return err
		}
		if strings.EqualFold(name, "task_id") {
			hasTaskID = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if hasTaskID {
		return nil
	}
	_, err = conn.ExecContext(ctx, `ALTER TABLE exchanges ADD COLUMN task_id TEXT`)
	return err
}

// hostOnly strips an optional :port, so passthrough keys match whether the host
// arrives as "example.com:443" (CONNECT) or "example.com" (request URL).
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// ProxyAddr returns the address workers should set as HTTP(S)_PROXY. A bare
// ":port" means "bind all interfaces" (legacy default), so map it to loopback.
func (t *Traffic) ProxyAddr() string {
	if strings.HasPrefix(t.addr, ":") {
		return "http://127.0.0.1" + t.addr
	}
	return "http://" + t.addr
}

// SetUpstreamProxy points every captured request at a global egress proxy
// (http/https/socks5, optional user:pass in the URL). An empty raw string clears
// it, restoring direct dialing. The change is atomic and takes effect on the next
// connection — no restart, no proxy rebuild. go-mitmproxy dials all three schemes
// itself, so socks5 works uniformly here regardless of the target tool.
func (t *Traffic) SetUpstreamProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		t.upstream.Store(nil)
		return nil
	}
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return err
	}
	t.upstream.Store(u)
	return nil
}

// ValidateProxyURL parses and checks a proxy URL (http/https/socks5, optional
// user:pass), returning the parsed URL. Exposed so callers can validate a global
// proxy before persisting it even when the traffic proxy itself is disabled.
func ValidateProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse proxy address %q: %w", raw, err)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	case "":
		return nil, fmt.Errorf("proxy %q is missing a scheme (use http://, https:// or socks5://)", raw)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (use http, https or socks5)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("proxy %q is missing a host", raw)
	}
	return u, nil
}

// CACertPath returns the PEM CA cert clients must trust to verify HTTPS through
// the MITM proxy (go-mitmproxy writes it here on first start).
func (t *Traffic) CACertPath() string {
	return filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem")
}

// Start runs the proxy (blocking); run in a goroutine.
func (t *Traffic) Start() error { return t.proxy.Start() }

// Close waits for background tree reclamation to finish before closing the
// index, so shutdown never leaves a goroutine unlinking files out from under a
// removed data directory. Index-space reclamation is signalled to stop first:
// it holds a whole minutes-long budget, and finishing it is never worth delaying
// shutdown for — the next deletion resumes it.
func (t *Traffic) Close() error {
	if t != nil {
		egress.UnregisterRecordingProxy(t.ProxyAddr())
	}
	if t.closed != nil {
		t.closeOnce.Do(func() { close(t.closed) })
	}
	t.stopAsyncIndexer()
	t.reaping.Wait()
	return t.db.Close()
}

// stopping reports whether Close has been called. A nil channel (the zero value)
// is never ready, so this reads as "not closing" without a separate guard.
func (t *Traffic) stopping() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}
func (t *Traffic) DB() *sql.DB { return t.db }

// sink is the go-mitmproxy addon that records completed exchanges.
type sink struct {
	mproxy.BaseAddon
	t *Traffic
}

// Requestheaders authenticates sandbox capture-chain markers and strips them
// before the request reaches the target. Plain HTTP requests also use the
// attacker's per-host-segregated client instead of the connection's fixed
// upstream server connection, so two hosts can never share a connection.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil {
		return
	}
	if f.Request.URL != nil && strings.EqualFold(f.Request.URL.Scheme, "http") {
		f.UseSeparateClient = true
	}
	shouldPace := egress.ShouldPaceProxyRequest(f.Request.Header)
	if f.Request.Header != nil && strings.TrimSpace(f.Request.Header.Get(ReplayNonceHeader)) != "" {
		s.t.markRewriteSkipped(f)
	}
	taskID, ok := s.t.authenticateCaptureHeaders(f.Request.Header)
	if f.Request.Header != nil {
		f.Request.Header.Del(captureTokenHeader)
		f.Request.Header.Del(captureTaskHeader)
		f.Request.Header.Del("Proxy-Authorization")
		f.Request.Header.Del("Proxy-Authenticate")
		f.Request.Header.Del(egress.PaceMarkerHeader)
		f.Request.Header.Del(ReplayNonceHeader)
	}
	egress.ApplyTargetUserAgent(f.Request.Header)
	if shouldPace && !(strings.EqualFold(f.Request.Method, http.MethodConnect) && f.ConnContext != nil && f.ConnContext.Intercept) {
		s.paceFlow(f)
	}
	if !ok {
		return
	}
	if strings.EqualFold(f.Request.Method, http.MethodConnect) {
		if f.ConnContext != nil {
			s.t.connCapture.Store(f.ConnContext.Id(), taskID)
		}
		return
	}
	s.t.flowCapture.Store(f, taskID)
}

// Request applies the compiled request rewrite rules after the request body
// has been buffered and before the proxy forwards it upstream.
func (s *sink) Request(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	s.t.applyRequestRewrite(f)
}

func (s *sink) paceFlow(f *mproxy.Flow) {
	target := ""
	if f != nil && f.Request != nil && f.Request.URL != nil {
		if strings.EqualFold(f.Request.Method, http.MethodConnect) {
			host := f.Request.URL.Host
			if raw := f.Request.Raw(); raw != nil {
				if raw.URL != nil && raw.URL.Host != "" {
					host = raw.URL.Host
				}
				if raw.Host != "" {
					host = raw.Host
				}
			}
			target = "https://" + host
		} else {
			target = f.Request.URL.String()
		}
	}
	if target == "" {
		return
	}
	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	release, err := egress.Default().Acquire(ctx, target)
	if err != nil || release == nil {
		return
	}
	s.t.flowReleases.Store(f, release)
}

func (s *sink) releasePace(f *mproxy.Flow) {
	if s == nil || s.t == nil || f == nil {
		return
	}
	if value, ok := s.t.flowReleases.LoadAndDelete(f); ok {
		if release, ok := value.(func()); ok {
			release()
		}
	}
}

func (s *sink) Responseheaders(f *mproxy.Flow) {
	s.releasePace(f)
	if f == nil || f.Request == nil || f.Request.URL == nil || f.Response == nil || strings.EqualFold(f.Request.Method, http.MethodConnect) {
		return
	}
	egress.Default().Observe(f.Request.URL.String(), f.Response.StatusCode)
}

// ClientDisconnected releases any task attribution bound to a tunnel.
func (s *sink) ClientDisconnected(conn *mproxy.ClientConn) {
	if conn != nil {
		s.t.connCapture.Delete(conn.Id)
	}
}

func (s *sink) Response(f *mproxy.Flow) {
	s.releasePace(f)
	if f.Request == nil || f.Response == nil {
		return
	}
	s.t.applyResponseRewrite(f)
	s.t.record(f)
}

// RequestError fires when a request through an established MITM tunnel fails. If
// the failure looks proxy/protocol-caused (h2 quirks, HEAD-with-body, protocol
// errors) — not a plain target-unreachable error — we flag the host for
// transparent passthrough so future requests to it succeed instead of dying.
func (s *sink) RequestError(f *mproxy.Flow, err error) {
	s.releasePace(f)
	if f != nil {
		s.t.flowCapture.Delete(f)
		s.t.dropRewriteState(f)
	}
	s.t.maybePassthrough(f, err)
}

func (s *sink) HTTPConnectError(f *mproxy.Flow, err error) {
	s.releasePace(f)
	s.t.dropRewriteState(f)
}

// SetCaptureToken sets the shared secret that authenticates sandbox capture
// chain headers. Empty disables task attribution.
func (t *Traffic) SetCaptureToken(token string) {
	if t == nil {
		return
	}
	t.captureMu.Lock()
	t.captureToken = strings.TrimSpace(token)
	t.captureMu.Unlock()
}

func (t *Traffic) authenticateCaptureHeaders(header http.Header) (string, bool) {
	if t == nil || header == nil {
		return "", false
	}
	t.captureMu.RLock()
	expected := t.captureToken
	t.captureMu.RUnlock()
	if expected == "" {
		return "", false
	}
	provided := strings.TrimSpace(header.Get(captureTokenHeader))
	if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		return "", false
	}
	rawTask := strings.TrimSpace(header.Get(captureTaskHeader))
	if rawTask == "" {
		return "", false
	}
	taskID, err := strconv.ParseInt(rawTask, 10, 64)
	if err != nil || taskID <= 0 {
		return "", false
	}
	return strconv.FormatInt(taskID, 10), true
}

// resolveCaptureTask consumes any authenticated task attribution for f and
// strips the internal marker headers so they never reach the target or capture.
func (t *Traffic) resolveCaptureTask(f *mproxy.Flow) string {
	if t == nil || f == nil {
		return ""
	}
	taskID := ""
	if value, ok := t.flowCapture.LoadAndDelete(f); ok {
		if id, ok := value.(string); ok {
			taskID = id
		}
	}
	if f.Request != nil {
		if taskID == "" {
			if id, ok := t.authenticateCaptureHeaders(f.Request.Header); ok {
				taskID = id
			}
		}
		if f.Request.Header != nil {
			f.Request.Header.Del(captureTokenHeader)
			f.Request.Header.Del(captureTaskHeader)
		}
	}
	if taskID == "" && f.ConnContext != nil {
		if value, ok := t.connCapture.Load(f.ConnContext.Id()); ok {
			if id, ok := value.(string); ok {
				taskID = id
			}
		}
	}
	return taskID
}

// maybePassthrough marks a host to be tunneled transparently on the next
// connection, but only for errors the proxy itself caused — a target that is
// simply down/filtered would fail without us too, and must stay MITM'd+recorded.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	if _, loaded := t.pass.LoadOrStore(host, struct{}{}); !loaded {
		log.Printf("[traffic] MITM with %s failed, falling back to pass-through (this host now connects directly to the target and is no longer recorded, but requests still go through): %v", host, err)
	}
}

// proxyCausedErr reports whether err indicates the interception layer (not the
// target) is at fault — HTTP/2 handling, HEAD-with-body, or a protocol violation.
func proxyCausedErr(err error) bool {
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error", "malformed"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// record persists one proxy exchange entirely in SQLite. Metadata and bodies
// are committed together with a lightweight ex_fts_pending row; the background
// indexer tokenizes the body after the response has already been released.
func (t *Traffic) record(f *mproxy.Flow) {
	if t == nil || f == nil || f.Request == nil || f.Request.URL == nil || f.Response == nil {
		if t != nil && f != nil {
			t.dropRewriteState(f)
		}
		return
	}
	rewriteState := t.takeRewriteState(f)
	taskID := t.resolveCaptureTask(f)
	ct := f.Response.Header.Get("Content-Type")
	rec := exchangeRecord{
		TaskID:          taskID,
		Host:            f.Request.URL.Hostname(),
		Method:          f.Request.Method,
		URLTemplate:     db.TemplatePath(f.Request.URL.EscapedPath()),
		URL:             f.Request.URL.String(),
		Status:          f.Response.StatusCode,
		ContentType:     ct,
		ReqHead:         fmt.Sprintf("%s %s %s\n%s", f.Request.Method, f.Request.URL.RequestURI(), f.Request.Proto, requestHeaderLines(f.Request)),
		RespHead:        fmt.Sprintf("HTTP %d\n%s", f.Response.StatusCode, headerLines(f.Response.Header)),
		ReqBody:         f.Request.Body,
		RespBody:        f.Response.Body,
		ReqContentType:  f.Request.Header.Get("Content-Type"),
		ReqEncoding:     f.Request.Header.Get("Content-Encoding"),
		RespContentType: ct,
		RespEncoding:    f.Response.Header.Get("Content-Encoding"),
	}
	if _, err := t.storeExchangeWithRewrite(rec, rewriteState); err != nil {
		log.Printf("[traffic] failed to record %s: %v", rec.URL, err)
	}
}

// storeExchange writes one normalized exchange (proxy or external) into SQLite
// under the same write lock used by deletions and blob GC.
func (t *Traffic) storeExchange(rec exchangeRecord) (string, error) {
	return t.storeExchangeWithRewrite(rec, nil)
}

func (t *Traffic) storeExchangeWithRewrite(rec exchangeRecord, rewriteState *rewriteFlowState) (string, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	now := time.Now()
	if rec.TS == 0 {
		rec.TS = now.Unix()
	}
	if rec.Host == "" {
		if parsed, err := url.Parse(rec.URL); err == nil {
			rec.Host = parsed.Hostname()
		}
	}
	if rec.URLTemplate == "" {
		if parsed, err := url.Parse(rec.URL); err == nil {
			rec.URLTemplate = db.TemplatePath(parsed.EscapedPath())
		}
	}
	if rec.ContentType == "" {
		rec.ContentType = rec.RespContentType
	}
	n := t.seq.Add(1)
	id := fmt.Sprintf("%d-%04d", now.Unix(), n%10000)

	// Bodies are spilled before the transaction opens: blob writes are filesystem
	// work and must not sit inside the SQLite write lock.
	reqB := t.spillEncoded(rec.ReqBody, rec.ReqContentType, rec.ReqEncoding)
	respB := t.spillEncoded(rec.RespBody, rec.RespContentType, rec.RespEncoding)

	tx, err := t.db.Begin()
	if err != nil {
		return "", fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	// path stays empty for db-resident exchanges; a non-empty path marks a legacy
	// row whose bodies still live in the old on-disk tree (see Get).
	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,task_id,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?,'')`,
		id, rec.TS, rec.Host, rec.Method, rec.URLTemplate, rec.URL, rec.Status, rec.ContentType,
		len(rec.ReqBody), len(rec.RespBody), rec.TaskID); err != nil {
		return "", fmt.Errorf("write index: %w", err)
	}

	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, rec.ReqHead, reqB.inline, nullIfEmpty(reqB.hash), rec.RespHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		return "", fmt.Errorf("write body: %w", err)
	}

	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			return "", fmt.Errorf("register blob reference: %w", err)
		}
	}

	var appliedRuleIDs []string
	if rewriteState != nil {
		appliedRuleIDs = sortedUniqueRewriteIDs(rewriteState.appliedRuleIDs)
		for _, ruleID := range appliedRuleIDs {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO exchange_rewrites(exchange_id,rule_id) VALUES(?,?)`, id, ruleID); err != nil {
				return "", fmt.Errorf("record rewrite audit: %w", err)
			}
		}
	}

	if t.fts {
		// The queue row is indexed from memory later, so a body that spilled to
		// _blobs is still fully searchable even though only its preview is inline.
		// Rewritten sensitive values are redacted and request rewrites index the
		// original request snapshot so secrets never enter the search index.
		idx := buildRewriteIndexText(rewriteState, rec, reqB.index, respB.index)
		if _, err := tx.Exec(`INSERT OR REPLACE INTO ex_fts_pending(exchange_id,body_text,queued_at) VALUES(?,?,?)`,
			id, idx, time.Now().UnixNano()); err != nil {
			return "", fmt.Errorf("queue full-text index: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit: %w", err)
	}
	if t.fts {
		t.notePendingFTSQueued(1)
	}
	t.publishExchangeStream(id, rec)
	return id, nil
}

// storedBody is one body after the inline/spill decision: inline is what goes in
// the SQLite column (the whole body, or a preview when spilled), hash names the
// blob when it spilled, and index is the text handed to FTS (empty for binary).
type storedBody struct {
	inline []byte
	hash   string
	index  string
}

// spill decides where one body lives. Small bodies stay inline. Large ones are
// written to the content-addressed store and keep a readable preview inline so a
// reader can identify them without fetching the blob. Either way, text bodies
// are handed to the full-text index in full (up to maxIndexBody) — indexing is
// independent of where the bytes end up.
func (t *Traffic) spill(body []byte, contentType string) storedBody {
	return t.spillEncoded(body, contentType, "")
}

func (t *Traffic) spillEncoded(body []byte, contentType, contentEncoding string) storedBody {
	if len(body) == 0 {
		return storedBody{}
	}
	text := !isBinaryBodyWithEncoding(contentType, contentEncoding, body)
	indexText := func() string {
		if !text {
			return ""
		}
		return string(clipBytes(body, maxIndexBody))
	}
	if len(body) <= maxInlineBody {
		return storedBody{inline: body, index: indexText()}
	}

	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	// One bucket level (256 buckets) is enough to keep any single directory small;
	// the store only ever holds bodies above maxInlineBody, deduplicated by hash.
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		log.Printf("[traffic] failed to create the blob directory: %v", err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	if _, err := os.Stat(blobPath); os.IsNotExist(err) {
		if err := os.WriteFile(blobPath, body, 0o600); err != nil {
			log.Printf("[traffic] failed to write blob %s: %v", h, err)
			return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
		}
	} else if err == nil {
		if err := os.Chmod(blobPath, 0o600); err != nil {
			log.Printf("[traffic] failed to tighten blob %s: %v", h, err)
		}
	}
	sb := storedBody{hash: h, index: indexText()}
	if text {
		sb.inline = []byte(truncateUTF8(body, blobPreview))
	} else {
		sb.inline = []byte(binaryTag(contentType, body))
	}
	return sb
}

// binaryTypes are content-type prefixes whose bodies are never worth indexing or
// previewing as text. Anything not listed is treated as text (with a NUL-byte
// check as backstop), so unusual-but-searchable types like application/sql or a
// bare text/* are not silently dropped from the index.
var binaryTypes = []string{
	"image/", "audio/", "video/", "font/",
	"application/octet-stream", "application/zip", "application/gzip",
	"application/x-gzip", "application/x-tar", "application/x-7z-compressed",
	"application/x-rar", "application/pdf", "application/x-msdownload",
	"application/vnd.android.package-archive", "application/java-archive",
	"application/wasm", "application/x-shockwave-flash",
}

// compressedMagics are leading byte signatures of common compressed or binary
// container formats. They catch compressed bodies even when the Content-Type
// claims text and the first 512 bytes happen to contain no NUL.
var compressedMagics = [][]byte{
	{0x1f, 0x8b},             // gzip
	{0x78, 0x01},             // zlib no compression
	{0x78, 0x9c},             // zlib default
	{0x78, 0xda},             // zlib best compression
	{0x28, 0xb5, 0x2f, 0xfd}, // zstd
	{0x50, 0x4b, 0x03, 0x04}, // zip
	{0x04, 0x22, 0x4d, 0x18}, // lz4 frame
	{0x42, 0x5a, 0x68},       // bzip2
}

func isCompressedBody(body []byte) bool {
	head := clipBytes(body, 8)
	for _, magic := range compressedMagics {
		if len(head) >= len(magic) && bytes.Equal(head[:len(magic)], magic) {
			return true
		}
	}
	return false
}

func isBinaryBody(contentType string, body []byte) bool {
	return isBinaryBodyWithEncoding(contentType, "", body)
}

func isBinaryBodyWithEncoding(contentType, contentEncoding string, body []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	for _, p := range binaryTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	encoding := strings.ToLower(strings.TrimSpace(contentEncoding))
	if encoding != "" && encoding != "identity" {
		return true
	}
	if isCompressedBody(body) {
		return true
	}
	// Backstop for mislabeled or absent content types: real text does not carry
	// NUL bytes, so a NUL in the head of the body means binary regardless.
	return bytes.IndexByte(clipBytes(body, 512), 0) >= 0
}

// binaryTag describes a spilled binary body in one line, including the leading
// magic bytes so a reader can recognize the format without downloading it.
func binaryTag(contentType string, body []byte) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	magic := hex.EncodeToString(clipBytes(body, 4))
	return fmt.Sprintf("[binary %s, %d bytes, magic=%s]", ct, len(body), magic)
}

func clipBytes(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[:n]
}

// truncateUTF8 cuts b to at most n bytes without splitting a multi-byte rune,
// so a preview never ends in half a CJK character.
func truncateUTF8(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	b = b[:n]
	// A rune is at most 4 bytes, so backing off 3 bytes always finds the boundary
	// (unless the input was already invalid UTF-8, in which case we keep the cut).
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return string(b)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// requestHeaderLines restores the HTTP Host header, which net/http stores on
// Request.Host rather than in Header. Keeping it in request.http makes the raw
// capture complete and directly replayable.
func requestHeaderLines(req *mproxy.Request) string {
	headers := req.Header.Clone()
	headers.Del("Host")
	headers.Del("Proxy-Authorization")
	headers.Del("Proxy-Authenticate")
	headers.Del(egress.PaceMarkerHeader)
	host := req.URL.Host
	if raw := req.Raw(); raw != nil && strings.TrimSpace(raw.Host) != "" {
		host = raw.Host
	}
	var b strings.Builder
	if host = strings.TrimSpace(host); host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString(headerLines(headers))
	return b.String()
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "?", "_", "*", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	out := r.Replace(s)
	if out == "" || out == "_" {
		return "root"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

var blobHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// blobPath locates a stored blob. Current writes use one bucket level; blobs
// written before that change used two, so both layouts are probed rather than
// migrated.
func (t *Traffic) blobPath(hash string) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	// Validated as pure hex before touching the filesystem, so a crafted hash can
	// never traverse out of the blob directory.
	if !blobHashRe.MatchString(hash) {
		return "", fmt.Errorf("invalid blob hash")
	}
	for _, p := range []string{
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin"),
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin"),
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("blob %s does not exist", hash)
}

// Blob opens a spilled body for streaming; the caller must close the file.
// Streaming matters here: the driver exposes no incremental BLOB API, so keeping
// large bodies on disk is what lets them be served without loading them whole.
func (t *Traffic) Blob(hash string) (*os.File, int64, error) {
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// BlobRange reads at most length bytes of a blob from offset, and reports the
// blob's total size. Used by the agent tool to page through a large body without
// pulling all of it into the model's context.
func (t *Traffic) BlobRange(hash string, offset, length int64) (data []byte, total int64, err error) {
	f, size, err := t.Blob(hash)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	if offset < 0 {
		offset = 0
	}
	if offset >= size {
		return nil, size, nil
	}
	if length <= 0 || length > size-offset {
		length = size - offset
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, size, err
	}
	return buf[:n], size, nil
}

// Search returns paged exchange metadata (never bodies).
func (t *Traffic) Search(host string, page, size int) ([]ExchangeMeta, error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,COALESCE(task_id,'') FROM exchanges`
	args := []any{}
	if host != "" {
		q += ` WHERE host=?`
		args = append(args, host)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, size, page*size)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.TaskID); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ftsFilter builds the SQL condition restricting rows to those whose indexed
// text matches term. ok is false when full-text search cannot serve the term —
// no FTS index on this build, or fewer than three characters, which the trigram
// tokenizer cannot match — leaving callers to fall back to metadata matching.
func (t *Traffic) ftsFilter(term string) (cond string, arg any, ok bool) {
	term = strings.TrimSpace(term)
	if !t.fts || utf8.RuneCountInString(term) < minTrigram {
		return "", nil, false
	}
	return `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(term), true
}

// ftsQuote wraps a term as an FTS5 string literal so that punctuation and query
// operators inside it (quotes, AND/OR/NEAR, *, ^) are matched literally instead
// of being parsed as query syntax.
func ftsQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// sortColumns whitelists the columns Page may order by, so the caller-supplied
// Sort can never reach the SQL as anything but one of these fixed names.
var sortColumns = map[string]string{"ts": "ts", "status": "status", "resp_len": "resp_len"}

// statusFilter turns a status token into a SQL condition: an exact code ("404")
// matches that status, an "Nxx" class ("4xx") matches the whole hundreds band.
// ok is false for an empty or unrecognized token.
func statusFilter(s string) (cond string, args []any, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil, false
	}
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1] == 'x' && s[2] == 'x' {
		base := int(s[0]-'0') * 100
		return "status>=? AND status<?", []any{base, base + 100}, true
	}
	if n, err := strconv.Atoi(s); err == nil {
		return "status=?", []any{n}, true
	}
	return "", nil, false
}

// Page returns one page of exchange metadata for the traffic list, filtered by
// the criteria in f (all optional, combined with AND) and ordered by the
// requested column. Query is the broad search box (metadata columns OR, when the
// term is long enough for the trigram index, captured request/response text);
// Body narrows to exchanges whose captured text matches, via that same index.
// Also returns the total number of rows matching the filter (for the UI's
// pagination). Bodies are never included in the rows.
func (t *Traffic) Page(f PageQuery, page, size int) (rows []ExchangeMeta, total int, err error) {
	return t.pageFiltered(f, "all", page, size)
}

func (t *Traffic) pageFiltered(f PageQuery, rewrittenFilter string, page, size int) (rows []ExchangeMeta, total int, err error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	if page < 0 {
		page = 0
	}
	if t.ftsTermReady(f.Query) || t.ftsTermReady(f.Body) {
		t.waitForPendingFTS()
	}
	where := ""
	var args []any
	add := func(cond string, vs ...any) {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += cond
		args = append(args, vs...)
	}
	if h := strings.TrimSpace(f.Host); h != "" {
		add("LOWER(host) LIKE ?", "%"+strings.ToLower(h)+"%")
	}
	if m := strings.TrimSpace(f.Method); m != "" {
		add("method=?", strings.ToUpper(m))
	}
	if p := strings.TrimSpace(f.Path); p != "" {
		add("url_template LIKE ?", "%"+p+"%")
	}
	if cond, sargs, ok := statusFilter(f.Status); ok {
		add(cond, sargs...)
	}
	if f.RespMin >= 0 {
		add("resp_len>=?", f.RespMin)
	}
	if f.RespMax >= 0 {
		add("resp_len<=?", f.RespMax)
	}
	if taskID := strings.TrimSpace(f.TaskID); taskID != "" {
		add("task_id=?", taskID)
	}
	switch rewrittenFilter {
	case "rewritten":
		add("EXISTS (SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id)")
	case "original":
		add("NOT EXISTS (SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id)")
	}
	if s := strings.TrimSpace(f.Query); s != "" {
		like := "%" + s + "%"
		const meta = "host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?"
		// Metadata match OR full-text match: one search box, widest recall. Terms
		// too short for trigram silently fall back to metadata only.
		if cond, arg, ok := t.ftsFilter(s); ok {
			add("(("+meta+") OR "+cond+")", like, like, like, like, like, like, arg)
		} else {
			add("("+meta+")", like, like, like, like, like, like)
		}
	}
	// Body is the dedicated content box: it only searches captured request/response
	// text, so it goes straight to the full-text index with no metadata fallback. A
	// term too short for the trigram tokenizer cannot be served and is skipped
	// rather than guessed at — the UI hints at the three-character minimum.
	if b := strings.TrimSpace(f.Body); b != "" {
		if cond, arg, ok := t.ftsFilter(b); ok {
			add(cond, arg)
		}
	}
	if err = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	col := sortColumns[strings.ToLower(strings.TrimSpace(f.Sort))]
	if col == "" {
		col = "ts"
	}
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		dir = "ASC"
	}
	// id embeds capture timestamp + sequence, so a trailing id DESC makes the order
	// total and pagination stable even when the sort column has many ties.
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,COALESCE(task_id,'') FROM exchanges` +
		where + ` ORDER BY ` + col + ` ` + dir + `, id DESC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), size, page*size)
	rs, err := t.db.Query(sel, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.TaskID); err != nil {
			return nil, 0, err
		}
		rows = append(rows, m)
	}
	return rows, total, rs.Err()
}

// Get returns the full request/response text of one exchange. Bodies come from
// the database; rows recorded before bodies moved into SQLite carry a non-empty
// path and are read from the legacy on-disk tree instead, so history stays
// readable without being migrated.
func (t *Traffic) Get(id string) (req, resp string, err error) {
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	var reqLen, respLen int
	err = t.db.QueryRow(`SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob, &reqLen, &respLen)
	if err == nil {
		return assembleRaw(reqHead, reqBody, reqBlob, reqLen), assembleRaw(respHead, respBody, respBlob, respLen), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}

	var rel string
	if err = t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(rel) == "" {
		return "", "", fmt.Errorf("exchange %s has no recorded body", id)
	}
	rb, _ := os.ReadFile(filepath.Join(t.dir, rel, "request.http"))
	pb, _ := os.ReadFile(filepath.Join(t.dir, rel, "response.http"))
	return string(rb), string(pb), nil
}

// assembleRaw rebuilds one side's raw HTTP text: head, blank line, body. A body
// that spilled to the blob store shows its inline preview followed by the blob
// pointer, so the reader can see what it is and fetch the rest by hash.
func assembleRaw(head string, body []byte, blob sql.NullString, total int) string {
	var b strings.Builder
	b.WriteString(head)
	b.WriteByte('\n')
	b.Write(body)
	if blob.Valid && blob.String != "" {
		fmt.Fprintf(&b, "\n...[truncated] @blob sha256:%s (len=%d)", blob.String, total)
	}
	return b.String()
}

// HostCount is one distinct recorded host plus its exchange count.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// Hosts returns distinct recorded hosts with exchange counts, most recent
// activity first — powers the page's target picker.
func (t *Traffic) Hosts() ([]HostCount, error) {
	rows, err := t.db.Query(`SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges GROUP BY host ORDER BY last DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostCount
	for rows.Next() {
		var h HostCount
		var last int64
		if err := rows.Scan(&h.Host, &h.Count, &last); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Count returns total recorded exchanges.
func (t *Traffic) Count() (int, error) {
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n)
	return n, err
}

// DeleteHost removes every recorded exchange whose host contains the given
// substring — mirroring the UI's host filter, so what you filtered is what gets
// deleted. Everything lives in SQLite, so the deletion is one transaction across
// the index, bodies, full-text index and blob references. Content-addressed
// blobs are shared across hosts and so are garbage-collected afterwards rather
// than deleted by host. Returns rows deleted.
func (t *Traffic) DeleteHost(host string) (int64, error) {
	like := "%" + host + "%"
	t.wmu.Lock()
	defer t.wmu.Unlock()
	// Resolved before the rows go away: with a substring match, the index is the
	// only record of which host directories the filter actually hit.
	legacy, err := t.hostTrees(`host LIKE ?`, like)
	if err != nil {
		return 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	n, err := t.deleteWhere(tx, `host LIKE ?`, like)
	if err != nil {
		return 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, and before gcBlobs so reference collection sees the correct live
	// set — a staged tree is invisible to it.
	stageDir, moves, err := t.stageTrees(legacy)
	if err != nil {
		return 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, errors.Join(fmt.Errorf("commit the traffic index deletion: %w", err), restoreTrees(stageDir, moves))
	}
	t.reapStage(stageDir)
	if n > 0 {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// DeleteAll removes every recorded exchange — the page's clear-everything
// action. It differs from the host-scoped deletions in two ways. It sweeps host
// directories without consulting the index, because "clear everything" should
// leave nothing behind and a directory whose rows are already gone would
// otherwise survive. And it ends with a full compaction: VACUUM costs what it
// keeps, so an emptied index is the one moment it is free, and it is also the
// only way to switch on auto_vacuum for a database created without it.
//
// Evidence already bound to a finding is untouched. Those bodies were copied
// into the evidence store when they were bound, precisely so that disposable
// traffic could be cleared without taking proof with it.
//
// Returns the number of exchanges deleted and how many bytes of index the
// compaction handed back.
func (t *Traffic) DeleteAll() (deleted int64, reclaimed int64, err error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	before := t.indexBytes()
	trees, err := t.allHostTrees()
	if err != nil {
		return 0, 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if deleted, err = t.deleteWhere(tx, `1=1`); err != nil {
		return 0, 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, exactly as in DeleteHost.
	stageDir, moves, err := t.stageTrees(trees)
	if err != nil {
		return 0, 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, errors.Join(fmt.Errorf("commit the traffic index deletion: %w", err), restoreTrees(stageDir, moves))
	}
	t.reapStage(stageDir)
	if err := t.gcBlobs(); err != nil {
		return deleted, 0, err
	}
	if err := t.compactIndex(); err != nil {
		// The deletion is already durable; compaction is disk space, not
		// correctness, so it must not turn a completed purge into a failed one.
		log.Printf("[traffic] failed to compact the index: %v", err)
		return deleted, 0, nil
	}
	return deleted, before - t.indexBytes(), nil
}

// allHostTrees lists every host directory left by the pre-SQLite layout. Unlike
// hostTrees it does not go through the index, so it also finds directories whose
// rows are already gone. Underscore-prefixed entries are the store's own
// (_index, _blobs, _ca, _delete_staging) and are never hosts.
func (t *Traffic) allHostTrees() ([]string, error) {
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), "_") {
			dirs = append(dirs, filepath.Join(t.dir, e.Name()))
		}
	}
	return dirs, nil
}

// compactIndex rewrites the index into a fresh file, which is what actually
// returns its pages to the filesystem. VACUUM's runtime and temporary space
// scale with the content it keeps, so this is only reached right after DeleteAll
// has emptied the index — never as a routine step. It doubles as the conversion
// path for a database created before auto_vacuum=incremental: that pragma only
// takes effect through the VACUUM that follows it, and both must run on the same
// connection. Callers must hold wmu.
func (t *Traffic) compactIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if t.fts {
		// A full merge, not the bounded one reclaim uses: with the index emptied
		// there is nothing left to merge, so this only discards the tombstones.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`); err != nil {
			return fmt.Errorf("merge the full-text index: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA auto_vacuum=incremental`); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("compact the index: %w", err)
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	// A legacy database has just been converted, so later deletions can reclaim
	// space on their own instead of waiting for another purge.
	t.incrementalVacuum = mode == autoVacuumIncremental
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("truncate the WAL: %w", err)
	}
	return nil
}

// SQLite primary result codes for lock contention; extended codes keep the
// primary code in the low byte.
const (
	sqliteBusyCode     = 5
	sqliteLockedCode   = 6
	deleteBusyAttempts = 3
	deleteBusyBackoff  = 100 * time.Millisecond
)

// isSQLiteBusy reports whether err is a transient SQLite lock conflict that can
// be retried instead of treated as a permanent failure.
func isSQLiteBusy(err error) bool {
	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) {
		return false
	}
	code := sqliteErr.Code() & 0xff
	return code == sqliteBusyCode || code == sqliteLockedCode
}

// execWithBusyRetry retries a write statement after a transient lock conflict.
// Only the first write of a delete transaction can contend: the background FTS
// drain holds SQLite's write lock while tokenizing a batch, and once this
// statement acquires the lock the transaction holds it until commit.
func execWithBusyRetry(tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	for attempt := 1; ; attempt++ {
		result, err := tx.Exec(query, args...)
		if err == nil || !isSQLiteBusy(err) || attempt >= deleteBusyAttempts {
			return result, err
		}
		time.Sleep(deleteBusyBackoff)
	}
}

// deleteWhere removes every trace of the exchanges matching the condition:
// full-text index rows, bodies, blob references, and finally the index rows.
// Order matters — each sub-select reads exchanges, so that table is emptied last.
func (t *Traffic) deleteWhere(tx *sql.Tx, where string, args ...any) (int64, error) {
	if t.fts {
		// ex_fts is contentless and addressed by rowid, hence the rowid sub-select.
		if _, err := execWithBusyRetry(tx, `DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE `+where+`)`, args...); err != nil {
			return 0, fmt.Errorf("delete the full-text index: %w", err)
		}
	}
	if _, err := execWithBusyRetry(tx, `DELETE FROM exchange_rewrites WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete rewrite audit rows: %w", err)
	}
	if _, err := execWithBusyRetry(tx, `DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete bodies: %w", err)
	}
	if _, err := execWithBusyRetry(tx, `DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete blob references: %w", err)
	}
	res, err := execWithBusyRetry(tx, `DELETE FROM exchanges WHERE `+where, args...)
	if err != nil {
		return 0, fmt.Errorf("delete index rows: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// hostTrees returns the on-disk directory of every host matching the condition.
// Exchanges recorded since bodies moved into SQLite have no directory at all, so
// most of these paths simply will not exist — staging skips those. The lookup is
// deliberately not restricted to rows with a path: a host whose index rows are
// already gone can still have an orphaned directory, and deleting the host should
// take that with it.
func (t *Traffic) hostTrees(where string, args ...any) ([]string, error) {
	rows, err := t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var dirs []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		dirs = append(dirs, filepath.Join(t.dir, sanitize(h)))
	}
	return dirs, rows.Err()
}

// stageableHostTree reports whether source is a host tree under the data
// directory and not one of the store's internal underscore-prefixed trees
// (_index, _blobs, _ca, _delete_staging). Host names can be crafted to collide
// with those names, so deletion must never stage them.
func (t *Traffic) stageableHostTree(source string) bool {
	if t == nil || strings.TrimSpace(t.dir) == "" {
		return false
	}
	root := filepath.Clean(t.dir)
	if source == root || !pathWithin(root, source) {
		return false
	}
	relative, err := filepath.Rel(root, source)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false
	}
	first := relative
	if index := strings.IndexRune(relative, filepath.Separator); index >= 0 {
		first = relative[:index]
	}
	return first != "" && !strings.HasPrefix(first, "_")
}

type stagedTrafficPath struct {
	source string
	staged string
}

type hostDeleteStageJournal struct {
	Version   int                   `json:"version"`
	ArchiveID string                `json:"archive_id,omitempty"`
	TaskID    string                `json:"task_id,omitempty"`
	Hosts     []string              `json:"hosts,omitempty"`
	Moves     []hostDeleteStageMove `json:"moves"`
}

type hostDeleteStageMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const hostDeleteStageJournalName = "journal.json"

// stageTrees moves host directories aside onto the same filesystem. The rename is
// atomic and instant, which buys two things the unlink cannot: the deletion stays
// reversible until the transaction commits, and the tree stops being visible to
// blob reference collection right away (legacyBlobRefs skips underscore-prefixed
// directories, so anything under _delete_staging is already out of the live set).
// An empty stageDir is returned when there was nothing to stage.
func (t *Traffic) stageTrees(dirs []string) (stageDir string, moves []stagedTrafficPath, err error) {
	return t.stageTreesForArchive(dirs, nil, "", "")
}

func (t *Traffic) stageTreesForArchive(dirs, hosts []string, archiveID string, taskID string) (stageDir string, moves []stagedTrafficPath, err error) {
	seen := make(map[string]struct{}, len(dirs))
	planned := make([]stagedTrafficPath, 0, len(dirs))
	for _, source := range dirs {
		source = filepath.Clean(source)
		if _, dup := seen[source]; dup {
			continue
		}
		seen[source] = struct{}{}
		if !t.stageableHostTree(source) {
			continue
		}
		nested := false
		for _, existing := range planned {
			if pathWithin(existing.source, source) {
				nested = true
				break
			}
		}
		if nested {
			continue
		}
		if _, err := os.Lstat(source); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return stageDir, moves, fmt.Errorf("check the historical traffic directory %s: %w", source, err)
		}
		planned = append(planned, stagedTrafficPath{source: source})
	}
	// The archive path must leave a journal even when there is not a single historical host directory
	// (traffic on a fresh install lands only in SQLite + _blobs): if the crash point falls between the
	// PostgreSQL commit and the SQLite commit, the SQLite transaction is rolled back on restart and
	// only this journal lets recovery redo the deletion of the host rows. Without it, traffic owned
	// exclusively by an already-archived task would stay in the hot database forever.
	uniqueHosts := uniqueArchiveHosts(hosts)
	if len(planned) == 0 && len(uniqueHosts) == 0 {
		return "", nil, nil
	}
	parent := filepath.Join(t.dir, "_delete_staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", nil, fmt.Errorf("create the traffic staging directory: %w", err)
	}
	if stageDir, err = os.MkdirTemp(parent, "hosts-"); err != nil {
		return "", nil, fmt.Errorf("create the traffic staging directory: %w", err)
	}
	journal := hostDeleteStageJournal{Version: 1, ArchiveID: archiveID, TaskID: taskID, Hosts: uniqueHosts}
	for i := range planned {
		planned[i].staged = filepath.Join(stageDir, fmt.Sprintf("%d-%s", i, filepath.Base(planned[i].source)))
		journal.Moves = append(journal.Moves, hostDeleteStageMove{Source: planned[i].source, Staged: planned[i].staged})
	}
	if err := writeHostDeleteStageJournal(filepath.Join(stageDir, hostDeleteStageJournalName), journal); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", nil, err
	}
	for _, move := range planned {
		source, staged := move.source, move.staged
		if err := os.Rename(source, staged); err != nil {
			return stageDir, moves, fmt.Errorf("move out the historical traffic directory %s: %w", source, err)
		}
		moves = append(moves, stagedTrafficPath{source: source, staged: staged})
	}
	return stageDir, moves, nil
}

func writeHostDeleteStageJournal(path string, journal hostDeleteStageJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// restoreTrees puts staged directories back where they came from, newest move
// first, and drops the staging directory once everything is home.
func restoreTrees(stageDir string, moves []stagedTrafficPath) error {
	var errs []error
	for i := len(moves) - 1; i >= 0; i-- {
		move := moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && stageDir != "" {
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove traffic stage: %w", err))
		}
	}
	return errors.Join(errs...)
}

// reapStage unlinks a committed staging directory in the background. This is the
// step that used to stall the recorder: a legacy tree mirrors the URL path per
// request and can hold hundreds of thousands of small files, and the whole unlink
// ran while the write lock was held. The rows are already gone by now, so losing
// this to a shutdown leaves garbage under _delete_staging, never inconsistent
// state.
func (t *Traffic) reapStage(stageDir string) {
	if stageDir == "" {
		return
	}
	t.reaping.Go(func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("[traffic] failed to clean up the historical traffic directory %s: %v", stageDir, err)
		}
	})
}

// DeleteHostsExact removes recorded exchanges for a set of EXACT hosts (the
// batch path for the page's multi-select delete): index rows + each host's file
// tree, then one blob-GC pass. Exact match — unlike DeleteHost's substring —
// so picking "api.example.com" never sweeps "api.example.com.cn". Returns rows
// deleted. Duplicate hosts are harmless (idempotent deletes, single tree pass).
func (t *Traffic) DeleteHostsExact(hosts []string) (int64, error) {
	stage, err := t.StageDeleteHostsExact(hosts)
	if err != nil {
		return 0, err
	}
	deleted := stage.Deleted()
	if err := stage.Commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// HostDeleteStage keeps the SQLite delete transaction open so a task deletion
// can be coordinated with PostgreSQL: the traffic side is staged here and only
// committed once the caller's own transaction has succeeded. The Traffic write
// lock is held until Commit or Rollback, so no recorder can add rows or a blob
// reference for a host that is mid-deletion. Rolling back is just a transaction
// rollback now that nothing is moved on disk.
type HostDeleteStage struct {
	traffic  *Traffic
	tx       *sql.Tx
	stageDir string
	moves    []stagedTrafficPath
	deleted  int64
	done     bool
}

// Deleted reports the number of exchange rows selected by this stage.
func (s *HostDeleteStage) Deleted() int64 {
	if s == nil {
		return 0
	}
	return s.deleted
}

// StageDeleteHostsExact prepares a reversible exact-host deletion. Callers must
// finish every successful stage with Commit or Rollback.
func (t *Traffic) StageDeleteHostsExact(hosts []string) (*HostDeleteStage, error) {
	return t.stageDeleteHostsExact(hosts, "", "")
}

// StageDeleteHostsExactForArchive ties the reversible traffic deletion to a
// persistent task archive. Startup recovery uses archiveCommitted to decide
// whether an interrupted stage must be completed or rolled back.
func (t *Traffic) StageDeleteHostsExactForArchive(hosts []string, archiveID string, taskID string) (*HostDeleteStage, error) {
	if archiveID == "" || taskID == "" {
		return nil, errors.New("archive and task ids are required")
	}
	return t.stageDeleteHostsExact(hosts, archiveID, taskID)
}

func (t *Traffic) stageDeleteHostsExact(hosts []string, archiveID string, taskID string) (*HostDeleteStage, error) {
	t.wmu.Lock()
	stage := &HostDeleteStage{traffic: t}
	fail := func(cause error) (*HostDeleteStage, error) {
		if rollbackErr := stage.rollbackLocked(); rollbackErr != nil {
			return nil, errors.Join(cause, fmt.Errorf("roll back the traffic deletion: %w", rollbackErr))
		}
		return nil, cause
	}
	abort := func(cause error) (*HostDeleteStage, error) {
		t.wmu.Unlock()
		stage.done = true
		return nil, cause
	}

	unique := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}

	// Exact hosts are known up front, so their directories are derived directly
	// rather than looked up: a host whose index rows are already gone can still
	// own an orphaned directory that this deletion should take with it.
	legacy := make([]string, 0, len(unique))
	for _, h := range unique {
		legacy = append(legacy, filepath.Join(t.dir, sanitize(h)))
	}

	tx, err := t.db.Begin()
	if err != nil {
		return abort(err)
	}
	stage.tx = tx
	for _, h := range unique {
		n, err := t.deleteWhere(tx, `host=?`, h)
		if err != nil {
			return fail(err)
		}
		stage.deleted += n
	}

	stage.stageDir, stage.moves, err = t.stageTreesForArchive(legacy, unique, archiveID, taskID)
	if err != nil {
		return fail(err)
	}
	return stage, nil
}

// RecoverHostDeleteStages resolves filesystem moves left by a process exit.
// SQLite rolls open transactions back on restart, while the supplied callback
// identifies task archives whose PostgreSQL compaction already committed.
func (t *Traffic) RecoverHostDeleteStages(archiveCommitted func(string, string) (bool, error)) error {
	if t == nil {
		return nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	parent := filepath.Join(t.dir, "_delete_staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	needsGC := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		stageDir := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(stageDir, hostDeleteStageJournalName))
		if os.IsNotExist(err) {
			// Older versions did not persist enough information for lossless
			// recovery. Keep the directory for manual inspection.
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal hostDeleteStageJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, fmt.Errorf("read the traffic staging journal %s: %w", stageDir, err))
			continue
		}
		if journal.Version != 1 {
			errs = append(errs, fmt.Errorf("version %d of the traffic staging journal %s is not supported", journal.Version, stageDir))
			continue
		}
		moves := make([]stagedTrafficPath, 0, len(journal.Moves))
		for _, move := range journal.Moves {
			if !pathWithin(t.dir, move.Source) || !pathWithin(stageDir, move.Staged) {
				errs = append(errs, fmt.Errorf("the traffic staging journal contains an out-of-bounds path: %s", stageDir))
				moves = nil
				break
			}
			if _, err := os.Lstat(move.Staged); err == nil {
				moves = append(moves, stagedTrafficPath{source: move.Source, staged: move.Staged})
			} else if !os.IsNotExist(err) {
				errs = append(errs, err)
				moves = nil
				break
			}
		}
		if moves == nil {
			continue
		}
		committed := false
		if journal.ArchiveID != "" {
			if archiveCommitted == nil {
				errs = append(errs, fmt.Errorf("traffic archive %s has no state resolver", journal.ArchiveID))
				continue
			}
			committed, err = archiveCommitted(journal.ArchiveID, journal.TaskID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		} else if len(journal.Hosts) > 0 {
			committed, err = t.hostsHaveNoExchanges(journal.Hosts)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if !committed {
			if err := restoreTrees(stageDir, moves); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := t.deleteArchivedHosts(journal.Hosts); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, err)
			continue
		}
		needsGC = true
	}
	if needsGC {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *Traffic) hostsHaveNoExchanges(hosts []string) (bool, error) {
	for _, host := range hosts {
		var count int
		if err := t.db.QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return false, nil
		}
	}
	return true, nil
}

func (t *Traffic) deleteArchivedHosts(hosts []string) error {
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, host := range hosts {
		if _, err := t.deleteWhere(tx, `host=?`, host); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func pathWithin(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(rootAbs, candidateAbs)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// Rollback discards the staged deletion, leaving the traffic store untouched.
func (s *HostDeleteStage) Rollback() error {
	if s == nil || s.done {
		return nil
	}
	return s.rollbackLocked()
}

func (s *HostDeleteStage) rollbackLocked() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	if s.tx != nil {
		if err := s.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			errs = append(errs, fmt.Errorf("roll back the traffic index: %w", err))
		}
	}
	if err := restoreTrees(s.stageDir, s.moves); err != nil {
		errs = append(errs, err)
	}
	s.done = true
	s.traffic.wmu.Unlock()
	return errors.Join(errs...)
}

// Commit makes the staged deletion permanent. SQLite is committed only after
// the caller has committed its PostgreSQL task deletion.
func (s *HostDeleteStage) Commit() error {
	if s == nil || s.done {
		return nil
	}
	if err := s.tx.Commit(); err != nil {
		// A failed SQLite commit normally rolls the transaction back. Restore the
		// trees so the traffic store remains internally consistent and recoverable.
		restoreErr := restoreTrees(s.stageDir, s.moves)
		s.done = true
		s.traffic.wmu.Unlock()
		return errors.Join(fmt.Errorf("commit the traffic index deletion: %w", err), restoreErr)
	}
	// Unlinking the staged trees is what used to hold the write lock for hours;
	// it now runs in the background, while collection below only needs them to be
	// out of the live tree — which the staging rename already guaranteed.
	s.traffic.reapStage(s.stageDir)
	s.traffic.reclaim()
	var errs []error
	if err := s.traffic.gcBlobs(); err != nil {
		errs = append(errs, fmt.Errorf("reclaim traffic blobs: %w", err))
	}
	s.done = true
	s.traffic.wmu.Unlock()
	return errors.Join(errs...)
}

// indexBytes is the index's real footprint on disk: the database plus its
// write-ahead log and shared-memory file, since those are what an operator sees
// the data directory holding.
func (t *Traffic) indexBytes() int64 {
	base := filepath.Join(t.dir, "_index", "index.sqlite")
	var total int64
	for _, p := range []string{base, base + "-wal", base + "-shm"} {
		if st, err := os.Stat(p); err == nil {
			total += st.Size()
		}
	}
	return total
}

// reclaim hands space freed by a deletion back to the filesystem. Deleting rows
// only makes them invisible: SQLite chains their pages onto a freelist, and
// deleting from the contentless_delete full-text index writes tombstones rather
// than removing the postings they hide. Neither shrinks a single byte on disk,
// and since bodies below maxInlineBody live in that same file, an install that
// captures heavily ends up holding far more than the traffic it still has.
//
// The work is done in the background, in bounded steps that drop the write lock
// between them, because it is proportional to what was deleted — freeing several
// gigabytes under one lock would stall record(), which go-mitmproxy calls before
// it replies to the client, and so would stall the requests being recorded.
// Safe to call with wmu held: the background pass simply waits for it.
//
// Best-effort throughout. Failing to reclaim costs disk space, never
// correctness, so errors are logged and the next deletion resumes the work.
func (t *Traffic) reclaim() {
	if !t.reclaiming.CompareAndSwap(false, true) {
		return // one pass at a time; a second would only contend for the lock
	}
	t.reaping.Go(func() {
		defer t.reclaiming.Store(false)
		// One pinned connection for the whole pass: a long reclamation issues
		// hundreds of statements, and letting the pool hand each one a different
		// connection would both churn connections and split the freelist readings
		// that decide when to stop away from the vacuum they measure.
		ctx := context.Background()
		conn, err := t.db.Conn(ctx)
		if err != nil {
			log.Printf("[traffic] failed to reclaim index space (acquire connection): %v", err)
			return
		}
		defer conn.Close()
		deadline := time.Now().Add(reclaimBudget)
		merges := reclaimMergeSteps
		for step := 0; ; step++ {
			t.wmu.Lock()
			progressed, err := t.reclaimChunk(ctx, conn, &merges)
			t.wmu.Unlock()
			if err != nil {
				log.Printf("[traffic] failed to reclaim index space: %v", err)
				return
			}
			if !progressed {
				break
			}
			if t.stopping() {
				return // shutdown must not wait out the remaining budget
			}
			if step+1 >= reclaimMaxSteps {
				log.Printf("[traffic] index space reclamation is incomplete (the %d-step limit was used up), continuing on the next deletion", reclaimMaxSteps)
				return
			}
			if time.Now().After(deadline) {
				log.Printf("[traffic] index space reclamation is incomplete (the %s budget was used up), continuing on the next deletion", reclaimBudget)
				return
			}
		}
		// Truncating the log is what makes the reclamation visible on disk: in WAL
		// mode the freed pages are recorded there first, and a PASSIVE checkpoint
		// would leave the log itself sitting at its high-water mark.
		t.wmu.Lock()
		defer t.wmu.Unlock()
		if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			log.Printf("[traffic] failed to truncate the WAL: %v", err)
		}
	})
}

// reclaimChunk does one bounded step and reports whether it made progress, which
// is what the caller loops on. merges carries the remaining full-text merge
// budget and is spent down here. Callers must hold wmu.
func (t *Traffic) reclaimChunk(ctx context.Context, conn *sql.Conn, merges *int) (bool, error) {
	progressed := false
	if t.fts && *merges > 0 {
		// A negative rank is fts5's page budget for one incremental merge.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)`, -reclaimMergePages); err != nil {
			return false, fmt.Errorf("merge the full-text index: %w", err)
		}
		*merges--
		progressed = true
	}
	if !t.incrementalVacuum {
		// incremental_vacuum is a silent no-op on a database created with
		// auto_vacuum=0; only a full compaction can convert one. Merging the
		// full-text index above still pays off, so stop here rather than earlier.
		return progressed, nil
	}
	var before, after int
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before); err != nil {
		return false, err
	}
	if before == 0 {
		return progressed, nil
	}
	// The budget is a constant and PRAGMA arguments cannot be bound as parameters.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, reclaimChunkPages)); err != nil {
		return false, fmt.Errorf("reclaim free index pages: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
		return false, err
	}
	// Progress, not an empty freelist, is the right stopping condition:
	// incremental_vacuum can only release pages it manages to move to the end of
	// the file, so a residual freelist it cannot shrink is a normal outcome.
	return progressed || after < before, nil
}

// gcBlobs removes blobs that no remaining exchange references. Live references
// come from blob_refs, so collection is one query plus a sweep of the blob
// directory — no exchange body is ever read. Emptied bucket directories are
// removed as well; the previous file-scanning collector deleted only files and
// left the buckets behind permanently. Best-effort: walk errors only skip the
// affected entries. Callers must hold wmu so this never races a concurrent
// record() writing a fresh blob + reference.
func (t *Traffic) gcBlobs() error {
	refs := make(map[string]struct{})
	rows, err := t.db.Query(`SELECT DISTINCT hash FROM blob_refs`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return err
		}
		refs[h] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := t.legacyBlobRefs(refs); err != nil {
		return err
	}

	root := filepath.Join(t.dir, "_blobs", "sha256")
	var buckets []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				buckets = append(buckets, p)
			}
			return nil
		}
		h := strings.TrimSuffix(d.Name(), ".bin")
		if _, ok := refs[h]; !ok {
			os.Remove(p)
		}
		return nil
	}); err != nil {
		return err
	}
	// Deepest first, so a two-level bucket left by the old layout collapses fully.
	// Remove fails harmlessly on a non-empty directory — exactly the guard needed
	// to avoid deleting a bucket that still holds live blobs.
	sort.Slice(buckets, func(i, j int) bool { return len(buckets[i]) > len(buckets[j]) })
	for _, b := range buckets {
		os.Remove(b)
	}
	return nil
}

// legacyBlobRefs adds hashes referenced by pre-SQLite exchanges, whose bodies are
// still .http files on disk holding "@blob sha256:<hex>" pointers. Without this
// the first collection after the upgrade would delete blobs that history still
// points at. Skipped entirely once no legacy rows remain — the steady state — so
// the tree walk is transitional rather than a permanent cost.
func (t *Traffic) legacyBlobRefs(refs map[string]struct{}) error {
	var n int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE path<>''`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	blobRe := regexp.MustCompile(`@blob sha256:([0-9a-f]{64})`)
	return filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			// _blobs/_index/_ca never contain references; skip their subtrees.
			if p != t.dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if nm := d.Name(); nm != "request.http" && nm != "response.http" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, m := range blobRe.FindAllSubmatch(b, -1) {
			refs[string(m[1])] = struct{}{}
		}
		return nil
	})
}

// query returns one page of exchange metadata filtered by host and/or a url
// substring. Default page size is intentionally small (3) to keep tool results
// lightweight and capped at 10; page is 0-based (page*limit offset).
func (t *Traffic) query(host, contains, bodyContains string, page, limit int) ([]ExchangeMeta, error) {
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}
	if page < 0 {
		page = 0
	}
	if t.ftsTermReady(bodyContains) {
		t.waitForPendingFTS()
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,COALESCE(task_id,'') FROM exchanges WHERE 1=1`
	args := []any{}
	if host != "" {
		hostName, port, err := normalizeSearchHost(host)
		if err != nil {
			return nil, err
		}
		q += ` AND LOWER(host)=?`
		args = append(args, hostName)
		if port != "" {
			// Recorded rows historically store URL.Hostname() (without the port),
			// so constrain the original URL authority as a compatibility fallback.
			// New and old captures therefore share the same search contract.
			authority := net.JoinHostPort(hostName, port)
			urlCond, urlArgs := authorityURLFilter(authority)
			q += ` AND ` + urlCond
			args = append(args, urlArgs...)
		}
	}
	if contains != "" {
		q += ` AND (url LIKE ? OR url_template LIKE ?)`
		args = append(args, "%"+contains+"%", "%"+contains+"%")
	}
	if b := strings.TrimSpace(bodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return nil, fmt.Errorf("this instance has no full-text index enabled, so searching by body is not possible")
			}
			return nil, fmt.Errorf("a body search keyword needs at least %d characters (got %d)", minTrigram, utf8.RuneCountInString(b))
		}
		q += ` AND ` + cond
		args = append(args, arg)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, limit, page*limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.TaskID); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// authorityURLFilter anchors a host:port search to the schemes the recorder
// supports (http/https/ws/wss), case-insensitively, and to an exact authority
// boundary so a URL inside another host's query string cannot match.
func authorityURLFilter(authority string) (string, []any) {
	authority = strings.ToLower(authority)
	schemes := []string{"http", "https", "ws", "wss"}
	parts := make([]string, 0, len(schemes)*4)
	args := make([]any, 0, len(schemes)*4)
	for _, scheme := range schemes {
		prefix := scheme + "://" + authority
		parts = append(parts,
			`LOWER(url)=?`,
			`LOWER(url) LIKE ?`,
			`LOWER(url) LIKE ?`,
			`LOWER(url) LIKE ?`,
		)
		args = append(args,
			prefix,
			prefix+"/%",
			prefix+"?%",
			prefix+"#%",
		)
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// normalizeSearchHost accepts the forms agents commonly have at hand while
// keeping the stored host (URL.Hostname()) as the canonical host key. A port,
// when supplied, is applied to the URL authority so captures from different
// services on the same IP cannot be mixed.
func normalizeSearchHost(raw string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("host is a required parameter")
	}
	if strings.Contains(raw, "://") {
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Host == "" {
			return "", "", fmt.Errorf("cannot parse host: %q", raw)
		}
		host, port = u.Hostname(), u.Port()
	} else if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
		host, port = h, p
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	} else {
		host = raw
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return "", "", fmt.Errorf("cannot parse host: %q", raw)
	}
	if port != "" {
		p, parseErr := strconv.Atoi(port)
		if parseErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid port: %q", port)
		}
		port = strconv.Itoa(p)
	}
	return strings.ToLower(host), port, nil
}

// streamHistoryLimit bounds the in-memory traffic stream history. Messages
// dropped past the cap are reported through a meta row; retained messages keep
// their original sequence numbers.
const streamHistoryLimit = 1024

// publishExchangeStream emits the request (c2s) and response (s2c) messages for
// one committed exchange.
func (t *Traffic) publishExchangeStream(id string, rec exchangeRecord) {
	if t == nil {
		return
	}
	base := StreamMessage{
		Type:       StreamTypeMessage,
		ExchangeID: id,
		TaskID:     rec.TaskID,
		TS:         rec.TS,
		Host:       rec.Host,
		Method:     rec.Method,
		URL:        rec.URL,
	}
	request := base
	request.Direction = StreamDirectionClientToServer
	request.ReqLen = len(rec.ReqBody)
	t.publishStreamMessage(request)
	response := base
	response.Direction = StreamDirectionServerToClient
	response.Status = rec.Status
	response.RespLen = len(rec.RespBody)
	t.publishStreamMessage(response)
}

func (t *Traffic) publishStreamMessage(message StreamMessage) {
	t.streamMu.Lock()
	defer t.streamMu.Unlock()
	t.streamSeq++
	message.Seq = t.streamSeq
	if message.Type == "" {
		message.Type = StreamTypeMessage
	}
	t.streamHistory = append(t.streamHistory, message)
	if overflow := len(t.streamHistory) - streamHistoryLimit; overflow > 0 {
		for _, dropped := range t.streamHistory[:overflow] {
			t.streamMetaSeq = dropped.Seq
			t.streamDropped++
		}
		copy(t.streamHistory, t.streamHistory[overflow:])
		t.streamHistory = t.streamHistory[:len(t.streamHistory)-overflow]
	}
}

// StreamMessages returns the recorded traffic stream filtered by direction
// and/or task id. Sequence numbers are never renumbered, and the dropped-count
// meta row is preserved even when a direction filter is active.
func (t *Traffic) StreamMessages(query StreamQuery) ([]StreamMessage, int64) {
	if t == nil {
		return []StreamMessage{}, 0
	}
	direction, err := NormalizeStreamDirection(query.Direction)
	if err != nil {
		return []StreamMessage{}, 0
	}
	limit := query.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	t.streamMu.Lock()
	history := append([]StreamMessage(nil), t.streamHistory...)
	metaSeq, dropped := t.streamMetaSeq, t.streamDropped
	cursor := t.streamSeq
	t.streamMu.Unlock()

	out := make([]StreamMessage, 0, len(history)+1)
	if dropped > 0 && (query.Since == 0 || metaSeq > query.Since) {
		out = append(out, StreamMessage{
			Seq:     metaSeq,
			Type:    StreamTypeMeta,
			Dropped: dropped,
		})
	}
	for _, message := range history {
		if message.Seq <= query.Since {
			continue
		}
		if direction != "" && message.Direction != direction {
			continue
		}
		if taskID := strings.TrimSpace(query.TaskID); taskID != "" && message.Type != StreamTypeMeta && message.TaskID != taskID {
			continue
		}
		out = append(out, message)
		if len(out) >= limit {
			break
		}
	}
	return out, cursor
}

// RecordExternal stores an exchange captured outside the MITM proxy. It accepts
// an ExternalExchange value or pointer (and any struct with matching exported
// fields) as well as positional method/url/headers/body arguments.
func (t *Traffic) RecordExternal(args ...any) error {
	if t == nil || t.db == nil {
		return errors.New("traffic recording storage is unavailable")
	}
	exchange, err := parseExternalExchange(args)
	if err != nil {
		return err
	}
	record, err := t.externalRecord(exchange)
	if err != nil {
		return err
	}
	_, err = t.storeExchange(record)
	return err
}

func parseExternalExchange(args []any) (ExternalExchange, error) {
	var exchange ExternalExchange
	if len(args) == 0 {
		return exchange, errors.New("missing external exchange")
	}
	for _, arg := range args {
		if arg == nil {
			continue
		}
		if _, isContext := arg.(context.Context); isContext {
			continue
		}
		value := reflect.ValueOf(arg)
		for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
			if value.IsNil() {
				value = reflect.Value{}
				break
			}
			value = value.Elem()
		}
		if !value.IsValid() {
			continue
		}
		if value.Type() == reflect.TypeOf(time.Time{}) {
			if exchange.TS == 0 {
				exchange.TS = value.Interface().(time.Time).Unix()
			}
			continue
		}
		switch value.Kind() {
		case reflect.Struct:
			fillExternalStruct(&exchange, value, 0)
		case reflect.String:
			text := value.String()
			switch {
			case exchange.Method == "":
				exchange.Method = text
			case exchange.URL == "":
				exchange.URL = text
			case strings.Contains(text, "HTTP/") && exchange.ReqHead == "":
				exchange.ReqHead = text
			case strings.Contains(text, "HTTP/") && exchange.RespHead == "":
				exchange.RespHead = text
			}
		case reflect.Slice:
			if value.Type().Elem().Kind() == reflect.Uint8 {
				body := append([]byte(nil), value.Bytes()...)
				if exchange.ReqBody == nil {
					exchange.ReqBody = body
				} else if exchange.RespBody == nil {
					exchange.RespBody = body
				}
			}
		case reflect.Map:
			headers := headersFromValue(value)
			if len(headers) > 0 {
				if exchange.ReqHeaders == nil {
					exchange.ReqHeaders = headers
				} else if exchange.RespHeaders == nil {
					exchange.RespHeaders = headers
				}
			}
		default:
			if number, ok := integerValue(value); ok {
				if number >= 100 && number <= 599 && exchange.Status == 0 {
					exchange.Status = int(number)
				} else if number > 1_000_000_000 && exchange.TS == 0 {
					exchange.TS = number
				}
			}
		}
	}
	return exchange, nil
}

func fillExternalStruct(exchange *ExternalExchange, value reflect.Value, side int) {
	typ := value.Type()
	for index := 0; index < value.NumField(); index++ {
		field := typ.Field(index)
		if field.PkgPath != "" {
			continue
		}
		fieldValue := value.Field(index)
		if !fieldValue.CanInterface() {
			continue
		}
		name := strings.ToLower(field.Name)
		if fieldValue.Kind() == reflect.Pointer || fieldValue.Kind() == reflect.Interface {
			if fieldValue.IsNil() {
				continue
			}
			fieldValue = fieldValue.Elem()
		}
		if name == "request" || name == "req" {
			if fieldValue.Kind() == reflect.Struct {
				fillExternalStruct(exchange, fieldValue, 1)
				continue
			}
		}
		if name == "response" || name == "resp" {
			if fieldValue.Kind() == reflect.Struct {
				fillExternalStruct(exchange, fieldValue, 2)
				continue
			}
		}
		if fieldValue.Type() == reflect.TypeOf(time.Time{}) {
			if exchange.TS == 0 {
				exchange.TS = fieldValue.Interface().(time.Time).Unix()
			}
			continue
		}
		switch name {
		case "method":
			exchange.Method = stringValue(fieldValue)
		case "url":
			exchange.URL = stringValue(fieldValue)
		case "host":
			exchange.Host = stringValue(fieldValue)
		case "status", "statuscode":
			if number, ok := integerValue(fieldValue); ok {
				exchange.Status = int(number)
			}
		case "ts":
			if number, ok := integerValue(fieldValue); ok {
				exchange.TS = number
			}
		case "timestamp", "time":
			if fieldValue.Type() == reflect.TypeOf(time.Time{}) {
				exchange.TS = fieldValue.Interface().(time.Time).Unix()
			} else if number, ok := integerValue(fieldValue); ok {
				exchange.TS = number
			}
		case "taskid":
			exchange.TaskID = stringValue(fieldValue)
		case "contenttype":
			exchange.ContentType = stringValue(fieldValue)
		case "reqhead":
			exchange.ReqHead = stringValue(fieldValue)
		case "requesthead":
			exchange.RequestHead = stringValue(fieldValue)
		case "reqbody":
			exchange.ReqBody = bytesValue(fieldValue)
		case "requestbody":
			exchange.RequestBody = bytesValue(fieldValue)
		case "reqheaders":
			exchange.ReqHeaders = headersFromValue(fieldValue)
		case "requestheaders":
			exchange.RequestHeaders = headersFromValue(fieldValue)
		case "reqcontentencoding", "requestcontentencoding":
			exchange.ReqContentEncoding = stringValue(fieldValue)
		case "resphead":
			exchange.RespHead = stringValue(fieldValue)
		case "responsehead":
			exchange.ResponseHead = stringValue(fieldValue)
		case "respbody":
			exchange.RespBody = bytesValue(fieldValue)
		case "responsebody":
			exchange.ResponseBody = bytesValue(fieldValue)
		case "respheaders":
			exchange.RespHeaders = headersFromValue(fieldValue)
		case "responseheaders":
			exchange.ResponseHeaders = headersFromValue(fieldValue)
		case "respcontentencoding", "responsecontentencoding":
			exchange.RespContentEncoding = stringValue(fieldValue)
		case "headers":
			headers := headersFromValue(fieldValue)
			if side == 2 {
				exchange.RespHeaders = headers
			} else {
				exchange.ReqHeaders = headers
			}
		default:
			if fieldValue.Kind() == reflect.Struct && fieldValue.Type() != reflect.TypeOf(time.Time{}) {
				fillExternalStruct(exchange, fieldValue, side)
			}
		}
	}
}

func stringValue(value reflect.Value) string {
	if value.Kind() == reflect.String {
		return value.String()
	}
	return ""
}

func bytesValue(value reflect.Value) []byte {
	if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Uint8 {
		return append([]byte(nil), value.Bytes()...)
	}
	if value.Kind() == reflect.String {
		return []byte(value.String())
	}
	return nil
}

func integerValue(value reflect.Value) (int64, bool) {
	switch value.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return int64(value.Uint()), true
	default:
		return 0, false
	}
}

func headersFromValue(value reflect.Value) http.Header {
	if !value.IsValid() {
		return nil
	}
	if value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
		if value.IsNil() {
			return nil
		}
		return headersFromValue(value.Elem())
	}
	if value.Kind() != reflect.Map {
		return nil
	}
	headers := http.Header{}
	iterator := value.MapRange()
	for iterator.Next() {
		key := iterator.Key()
		if key.Kind() != reflect.String {
			continue
		}
		name := key.String()
		entry := iterator.Value()
		if entry.Kind() == reflect.Pointer || entry.Kind() == reflect.Interface {
			if entry.IsNil() {
				continue
			}
			entry = entry.Elem()
		}
		switch entry.Kind() {
		case reflect.String:
			headers.Add(name, entry.String())
		case reflect.Slice:
			for index := 0; index < entry.Len(); index++ {
				item := entry.Index(index)
				if item.Kind() == reflect.String {
					headers.Add(name, item.String())
				}
			}
		}
	}
	if len(headers) == 0 {
		return nil
	}
	return headers
}

func (t *Traffic) externalRecord(exchange ExternalExchange) (exchangeRecord, error) {
	if !isHTTPToken(exchange.Method) {
		return exchangeRecord{}, fmt.Errorf("invalid HTTP method %q", exchange.Method)
	}
	requestHeaders := exchange.ReqHeaders
	if requestHeaders == nil {
		requestHeaders = exchange.RequestHeaders
	}
	requestHeaders = requestHeaders.Clone()
	responseHeaders := exchange.RespHeaders
	if responseHeaders == nil {
		responseHeaders = exchange.ResponseHeaders
	}
	responseHeaders = responseHeaders.Clone()
	if err := validateExternalHeaders(requestHeaders); err != nil {
		return exchangeRecord{}, err
	}
	if err := validateExternalHeaders(responseHeaders); err != nil {
		return exchangeRecord{}, err
	}
	taskID := strings.TrimSpace(exchange.TaskID)
	if taskID == "" {
		if id, ok := t.authenticateCaptureHeaders(requestHeaders); ok {
			taskID = id
		}
	}
	if requestHeaders != nil {
		requestHeaders.Del(captureTokenHeader)
		requestHeaders.Del(captureTaskHeader)
	}
	requestBody := exchange.ReqBody
	if requestBody == nil {
		requestBody = exchange.RequestBody
	}
	responseBody := exchange.RespBody
	if responseBody == nil {
		responseBody = exchange.ResponseBody
	}
	rawURL := strings.TrimSpace(exchange.URL)
	if rawURL == "" {
		if strings.TrimSpace(exchange.Host) == "" {
			return exchangeRecord{}, errors.New("external exchange needs a URL or host")
		}
		rawURL = "http://" + strings.TrimSpace(exchange.Host) + "/"
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return exchangeRecord{}, fmt.Errorf("parse external URL: %w", err)
	}
	if parsed.Scheme == "" && parsed.Host == "" {
		parsed, err = url.Parse("http://" + rawURL)
		if err != nil {
			return exchangeRecord{}, fmt.Errorf("parse external URL: %w", err)
		}
	}
	host := strings.TrimSpace(exchange.Host)
	if host == "" {
		host = parsed.Hostname()
	}
	if host == "" {
		return exchangeRecord{}, errors.New("external exchange host is empty")
	}
	contentType := strings.TrimSpace(exchange.ContentType)
	if contentType == "" && responseHeaders != nil {
		contentType = responseHeaders.Get("Content-Type")
	}
	reqHead := exchange.ReqHead
	if reqHead == "" {
		reqHead = exchange.RequestHead
	}
	if strings.IndexByte(reqHead, 0) >= 0 {
		return exchangeRecord{}, errors.New("external request headers contain a NUL byte")
	}
	if reqHead == "" {
		target := parsed.RequestURI()
		if target == "" {
			target = "/"
		}
		reqHead = fmt.Sprintf("%s %s HTTP/1.1\nHost: %s\n%s", exchange.Method, target, parsed.Host, headerLines(requestHeaders))
	}
	respHead := exchange.RespHead
	if respHead == "" {
		respHead = exchange.ResponseHead
	}
	if strings.IndexByte(respHead, 0) >= 0 {
		return exchangeRecord{}, errors.New("external response headers contain a NUL byte")
	}
	if respHead == "" {
		respHead = fmt.Sprintf("HTTP %d\n%s", exchange.Status, headerLines(responseHeaders))
	}
	reqEncoding := strings.TrimSpace(exchange.ReqContentEncoding)
	if reqEncoding == "" && requestHeaders != nil {
		reqEncoding = requestHeaders.Get("Content-Encoding")
	}
	respEncoding := strings.TrimSpace(exchange.RespContentEncoding)
	if respEncoding == "" && responseHeaders != nil {
		respEncoding = responseHeaders.Get("Content-Encoding")
	}
	reqContentType := ""
	if requestHeaders != nil {
		reqContentType = requestHeaders.Get("Content-Type")
	}
	return exchangeRecord{
		TS:              exchange.TS,
		TaskID:          taskID,
		Host:            host,
		Method:          exchange.Method,
		URLTemplate:     db.TemplatePath(parsed.EscapedPath()),
		URL:             parsed.String(),
		Status:          exchange.Status,
		ContentType:     contentType,
		ReqHead:         reqHead,
		RespHead:        respHead,
		ReqBody:         requestBody,
		RespBody:        responseBody,
		ReqContentType:  reqContentType,
		ReqEncoding:     reqEncoding,
		RespContentType: contentType,
		RespEncoding:    respEncoding,
	}, nil
}

// isHTTPToken reports whether value is a valid RFC 7230 token (used for HTTP
// methods and header names).
func isHTTPToken(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		switch {
		case character >= '0' && character <= '9':
		case character >= 'A' && character <= 'Z':
		case character >= 'a' && character <= 'z':
		case strings.IndexByte("!#$%&'*+-.^_`|~", character) >= 0:
		default:
			return false
		}
	}
	return true
}

func validateExternalHeaders(headers http.Header) error {
	for name, values := range headers {
		if !isHTTPToken(name) {
			return fmt.Errorf("invalid HTTP header name %q", name)
		}
		for _, value := range values {
			if strings.ContainsAny(value, "\r\n\x00") {
				return fmt.Errorf("HTTP header %q contains CR, LF or NUL", name)
			}
		}
	}
	return nil
}

// Tools exposes traffic lookup to work agents so they query already-captured
// traffic instead of re-curling the same resource (token + dedup win).
func (t *Traffic) Tools() []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }

	search := actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: TrafficSearchDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":          map[string]any{"type": "string", "description": "Filter by host (required; e.g. '107.172.96.177', '107.172.96.177:8082' or 'http://107.172.96.177:8082/path')"},
				"contains":      map[string]any{"type": "string", "description": "Filter by URL substring (optional, e.g. 'api' / 'login')"},
				"body_contains": map[string]any{"type": "string", "description": "Full-text body search (optional, at least 3 characters), matching request/response headers and bodies, e.g. 'password' / 'root:x:0' / 'internal test'"},
				"limit":         map[string]any{"type": "integer", "description": "Results per page, default 3, maximum 10"},
				"page":          map[string]any{"type": "integer", "description": "Page number starting at 0, default 0 (paged by ts descending)"},
			},
			"required": []any{"host"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host, Contains string
				BodyContains   string `json:"body_contains"`
				Limit          int
				Page           int
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host is a required parameter: specify a bare host, host:port or a full URL to avoid scanning the whole database."), nil
			}
			rows, err := t.query(a.Host, a.Contains, a.BodyContains, a.Page, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rows) == 0 {
				return actool.Text("No matching traffic."), nil
			}
			// Reduced to a minimal index: only the fields needed to locate an exchange plus the status code and length, with no response content.
			type liteRow struct {
				ID      string `json:"id"`
				Method  string `json:"method"`
				URL     string `json:"url"`
				Status  int    `json:"status"`
				RespLen int    `json:"resp_len"`
			}
			lite := make([]liteRow, 0, len(rows))
			for _, r := range rows {
				lite = append(lite, liteRow{ID: r.ID, Method: r.Method, URL: r.URL, Status: r.Status, RespLen: r.RespLen})
			}
			b, _ := json.Marshal(lite)
			return actool.Text(string(b)), nil
		},
	})

	get := actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: "Fetch the raw request/response of one captured exchange by id (oversized bodies are truncated). Use it together with traffic_search to avoid repeating a curl.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string", "description": "The id returned by traffic_search"}},
			"required":   []any{"id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct{ ID string }
			_ = json.Unmarshal(in, &a)
			req, resp, err := t.Get(a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rewrittenLine := ""
			if ruleIDs, ruleErr := t.RewriteRuleIDsForExchange(a.ID); ruleErr == nil && len(ruleIDs) > 0 {
				labels := make([]string, 0, len(ruleIDs))
				for _, ruleID := range ruleIDs {
					labels = append(labels, ruleID)
				}
				rewrittenLine = "REWRITTEN: rule_ids=" + strings.Join(labels, ",") + "\n\n"
			}
			return actool.Text(rewrittenLine + "=== REQUEST ===\n" + clipAgentHTTP(req, 2500) + "\n\n=== RESPONSE ===\n" + clipAgentHTTP(resp, 4000)), nil
		},
	})

	blob := actool.Build(actool.Spec{
		Name:        "traffic_blob",
		Description: "Read the raw body of an oversized request/response in chunks. The parts shown as '...[truncated] @blob sha256:<hash>' in traffic_get are stored here; pass that hash to retrieve the full content. At most 8KB is returned per call; use offset to keep reading (the result reports the total length). Useful for paging through backup files, leaked source code, large JSON exports and other responses above the inline threshold.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"hash":   map[string]any{"type": "string", "description": "The 64-character hex value after @blob sha256: in traffic_get"},
				"offset": map[string]any{"type": "integer", "description": "Starting byte offset, default 0"},
				"length": map[string]any{"type": "integer", "description": "Number of bytes to read, default and maximum 8192"},
			},
			"required": []any{"hash"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Hash   string
				Offset int64
				Length int64
			}
			_ = json.Unmarshal(in, &a)
			if a.Length <= 0 || a.Length > maxBlobRead {
				a.Length = maxBlobRead
			}
			data, total, err := t.BlobRange(a.Hash, a.Offset, a.Length)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(data) == 0 {
				return actool.Text(fmt.Sprintf("Offset %d is past the end of the content (total length %d bytes).", a.Offset, total)), nil
			}
			head := fmt.Sprintf("[offset=%d this chunk=%d total=%d]\n", a.Offset, len(data), total)
			if isBinaryBody("", data) {
				return actool.Text(head + "Binary content; the first 512 bytes shown as hexadecimal:\n" + hex.EncodeToString(clipBytes(data, 512))), nil
			}
			return actool.Text(head + truncateUTF8(data, len(data))), nil
		},
	})

	messages := actool.Build(actool.Spec{
		Name:        "traffic_messages",
		Description: "Read the recorded traffic stream messages in sequence order. Requests have direction c2s and responses s2c. An optional direction filter (c2s or s2c) keeps the original sequence numbers and always retains the dropped-count meta row; use since to continue after a previous cursor.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"direction": map[string]any{"type": "string", "enum": []string{StreamDirectionClientToServer, StreamDirectionServerToClient}, "description": "Optional direction filter: c2s (client to server) or s2c (server to client)"},
				"since":     map[string]any{"type": "integer", "description": "Only return messages with seq greater than this cursor, default 0"},
				"limit":     map[string]any{"type": "integer", "description": "Maximum messages to return, default 100, maximum 1000"},
				"task_id":   map[string]any{"type": "string", "description": "Optional capture-chain task attribution filter"},
			},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Direction string `json:"direction"`
				Since     int64  `json:"since"`
				Limit     int    `json:"limit"`
				TaskID    string `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid traffic_messages input: %v", err)), nil
			}
			direction, err := NormalizeStreamDirection(a.Direction)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			items, cursor := t.StreamMessages(StreamQuery{
				Since:     a.Since,
				Direction: direction,
				TaskID:    a.TaskID,
				Limit:     a.Limit,
			})
			payload, _ := json.Marshal(map[string]any{"messages": items, "cursor": cursor})
			return actool.Text(string(payload)), nil
		},
	})

	return []actool.CoreTool{search, get, blob, messages}
}

// clipAgentHTTP shortens a raw HTTP message for model output and replaces a
// compressed or binary body with a compact tag before the bytes can turn into
// unusable text. Already-tagged previews and text bodies are returned normally.
func clipAgentHTTP(raw string, max int) string {
	head, body, found := splitRawHTTPMessage(raw)
	if !found || strings.HasPrefix(strings.TrimSpace(body), "[binary ") {
		return clip(raw, max)
	}
	contentType := rawHTTPHeaderValue(head, "Content-Type")
	contentEncoding := rawHTTPHeaderValue(head, "Content-Encoding")
	bodyBytes := []byte(body)
	if !rawHTTPBodyIsBinary(contentType, contentEncoding, bodyBytes) {
		return clip(raw, max)
	}
	tagged := head + "\n" + binaryTag(contentType, bodyBytes)
	if contentEncoding != "" && !strings.EqualFold(strings.TrimSpace(contentEncoding), "identity") {
		tagged = head + "\n" + fmt.Sprintf("[binary %s, %d bytes, encoding=%s, magic=%s]",
			strings.TrimSpace(contentType), len(bodyBytes), strings.TrimSpace(contentEncoding), hex.EncodeToString(clipBytes(bodyBytes, 4)))
	}
	return clip(tagged, max)
}

func rawHTTPBodyIsBinary(contentType, contentEncoding string, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	if isBinaryBodyWithEncoding(contentType, contentEncoding, body) {
		return true
	}
	return isCompressedBody(body) || !utf8.Valid(body) || bytes.IndexByte(clipBytes(body, 512), 0) >= 0
}

func splitRawHTTPMessage(raw string) (head, body string, ok bool) {
	if index := strings.Index(raw, "\r\n\r\n"); index >= 0 {
		return raw[:index], raw[index+4:], true
	}
	if index := strings.Index(raw, "\n\n"); index >= 0 {
		return raw[:index], raw[index+2:], true
	}
	return raw, "", false
}

func rawHTTPHeaderValue(head, name string) string {
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, value, found := strings.Cut(line, ":")
		if !found || !strings.EqualFold(strings.TrimSpace(key), name) {
			continue
		}
		return strings.TrimSpace(value)
	}
	return ""
}

// SeedToolMetas returns the traffic tools built on a ZERO receiver, for seeding the
// tools catalog (metadata only — Name/Description/InputSchema). The handlers close
// over the nil receiver but are never invoked on this instance, so it is safe.
func SeedToolMetas() []actool.CoreTool { return (&Traffic{}).Tools() }

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n... [truncated, %d bytes in total; the full content is in the traffic file tree] ...", len(s))
}
