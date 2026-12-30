// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in docs/asset-model-and-auto-linking-design.md §5: an async worker pool that resolves domains
// (dnsx) and probes web assets (HTTP, through the recording proxy) and writes the
// results back into the asset graph — creating IP/port nodes, resolves/exposes
// edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP probing is gated
// by RoE (§5.2). Under a gated task scope, enrichment refuses to resolve or probe
// targets not covered by an active pin, stored exemption or approved scope grant.
package enrich

import (
	"context"
	"crypto/tls"
	"errors"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/egress"
	"github.com/RabbITCybErSeC/IMTREX/intercept"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

// DNSLookup is the resolver output consumed by the enrichment engine.
type DNSLookup struct {
	A     []string
	AAAA  []string
	CNAME []string
}

// DNSResolver is the injectable DNS boundary; the default wraps dnsx.
type DNSResolver interface {
	Lookup(ctx context.Context, host string) (DNSLookup, error)
}

type dnsxResolver struct {
	resolver *dnsx.DNSX
}

func (r dnsxResolver) Lookup(_ context.Context, host string) (DNSLookup, error) {
	if r.resolver == nil {
		return DNSLookup{}, nil
	}
	data, err := r.resolver.QueryMultiple(host)
	if err != nil || data == nil {
		return DNSLookup{}, err
	}
	return DNSLookup{A: data.A, AAAA: data.AAAA, CNAME: data.CNAME}, nil
}

type jobKind int

const (
	jobDNS  jobKind = iota // resolve a domain
	jobHTTP                // probe a web asset (site)
)

type job struct {
	kind jobKind
	id   int64  // asset id (domain for DNS, site for HTTP)
	arg  string // host (DNS) or url (HTTP)
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as       *db.AssetStore
	resolv   *dnsx.DNSX
	resolver DNSResolver
	gate     *intercept.TargetGate
	scope    intercept.TargetScope
	probe    *http.Client
	client   *http.Client
	proxy    func() string
	jobs     chan job
	cool     sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	once     sync.Once
	closed   chan struct{}
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		log.Printf("[enrich] dnsx initialization failed, DNS resolution disabled: %v", err)
		resolv = nil
	}
	var resolver DNSResolver
	if resolv != nil {
		resolver = dnsxResolver{resolver: resolv}
	}
	var gate *intercept.TargetGate
	if as != nil && as.TargetGateDatabase() != nil {
		gate = intercept.NewTargetGate(as.TargetGateDatabase(), nil)
	}
	e := &Engine{
		as:       as,
		resolv:   resolv,
		resolver: resolver,
		gate:     gate,
		client:   buildClient(proxy),
		proxy:    proxy,
		jobs:     make(chan job, queueSize),
		closed:   make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		go e.worker()
	}
	return e
}

// SetResolver injects a DNS resolver (used by offline tests).
func (e *Engine) SetResolver(resolver DNSResolver) {
	if e != nil {
		e.resolver = resolver
	}
}

// SetTargetGate installs an explicit target gate and scope. When scope is zero
// the engine derives every linked task scope from the asset id.
func (e *Engine) SetTargetGate(gate *intercept.TargetGate, scope intercept.TargetScope) {
	if e != nil {
		e.gate = gate
		e.scope = scope
	}
}

// SetProbeClient overrides the HTTP client used for probes (tests).
func (e *Engine) SetProbeClient(client *http.Client) {
	if e != nil {
		e.probe = client
	}
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live) and skips
// TLS verification (the proxy re-signs with its MITM CA; targets are often
// self-signed — this is a pentest probe).
func buildClient(proxy func() string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
	}
	if proxy != nil {
		tr.Proxy = func(*http.Request) (*url.URL, error) {
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset (ungated unless a
// target gate scope covers it). host is the FQDN. No-op for an empty engine.
func (e *Engine) ResolveDomain(id int64, host string) { e.enqueue(job{jobDNS, id, host}) }

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
func (e *Engine) ProbeSite(id int64, rawURL string) { e.enqueue(job{jobHTTP, id, rawURL}) }

// ResolveDomainNow performs one synchronous, gate-checked DNS resolution.
func (e *Engine) ResolveDomainNow(ctx context.Context, id int64, host string) error {
	if e == nil || id0(id) || strings.TrimSpace(host) == "" {
		return nil
	}
	return e.doDNS(ctx, id, host)
}

// ProbeSiteNow performs one synchronous, gate-checked HTTP probe.
func (e *Engine) ProbeSiteNow(ctx context.Context, id int64, rawURL string) error {
	if e == nil || id0(id) || strings.TrimSpace(rawURL) == "" {
		return nil
	}
	return e.doHTTP(ctx, id, rawURL)
}

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		log.Printf("[enrich] queue full, dropping job kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
}

func (e *Engine) worker() {
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			switch j.kind {
			case jobDNS:
				_ = e.doDNS(ctx, j.id, j.arg)
			case jobHTTP:
				_ = e.doHTTP(ctx, j.id, j.arg)
			}
			cancel()
		}
	}
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// authorizeTarget enforces the target gate for an enrichment job. It returns
// the gated scope that must be used for pinned dialing, whether a gate is in
// force, and a TargetError when the target is not covered. Uncovered hostnames
// are rejected before any resolver call.
func (e *Engine) authorizeTarget(ctx context.Context, assetID int64, target intercept.Target) (intercept.TargetScope, bool, error) {
	if e == nil || e.gate == nil {
		return intercept.TargetScope{}, false, nil
	}
	checkScope := func(scope intercept.TargetScope) (bool, error) {
		enabled, err := e.gate.Enabled(ctx, scope)
		if err != nil {
			return false, err
		}
		if !enabled {
			return false, nil
		}
		decision, checkErr := e.gate.CheckCoveredTarget(ctx, scope, target)
		if checkErr != nil {
			return true, checkErr
		}
		if !decision.Allowed {
			return true, &intercept.TargetError{Code: decision.ErrorCode, Target: target.Key, Reason: decision.Reason}
		}
		return true, nil
	}
	if e.scope.TaskID > 0 || e.scope.ConversationID > 0 {
		gated, err := checkScope(e.scope)
		return e.scope, gated, err
	}
	if e.as == nil {
		return intercept.TargetScope{}, false, nil
	}
	taskIDs, err := e.as.TaskIDsForAsset(ctx, assetID)
	if err != nil {
		return intercept.TargetScope{}, false, err
	}
	var firstGatedScope intercept.TargetScope
	foundGated := false
	for _, taskID := range taskIDs {
		scope := intercept.TargetScope{TaskID: taskID}
		gated, checkErr := checkScope(scope)
		if checkErr != nil {
			return scope, true, checkErr
		}
		if gated {
			if !foundGated {
				foundGated = true
				firstGatedScope = scope
			}
		}
	}
	if foundGated {
		return firstGatedScope, true, nil
	}
	return intercept.TargetScope{}, false, nil
}

func (e *Engine) pinnedProbeClient(scope intercept.TargetScope) *http.Client {
	transport := e.gate.PinnedTransport(scope, &tls.Config{InsecureSkipVerify: true})
	return &http.Client{
		Transport: transport,
		Timeout:   httpTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if err := e.gate.CheckRedirect(scope, req, via); err != nil {
				return err
			}
			return http.ErrUseLastResponse
		},
	}
}

// ---- DNS ----

func (e *Engine) doDNS(ctx context.Context, id int64, host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	key, err := intercept.NormalizeTargetKey(host, 0)
	if err != nil {
		return nil
	}
	target := intercept.Target{Key: key, Raw: host}
	if _, _, authErr := e.authorizeTarget(ctx, id, target); authErr != nil {
		log.Printf("[enrich] refusing DNS resolution for %s: %v", host, authErr)
		return authErr
	}
	if e.resolver == nil {
		return nil
	}
	data, err := e.resolver.Lookup(ctx, host)
	if err != nil {
		return nil
	}
	if e.as == nil {
		return nil
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "A",
			RecordValue: []string{a},
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
	}
	return nil
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(ctx context.Context, id int64, rawURL string) error {
	host := hostOf(rawURL)
	if host == "" {
		return nil
	}
	target, err := intercept.ParseURLTarget(rawURL)
	if err != nil {
		return nil
	}
	scope, gated, authErr := e.authorizeTarget(ctx, id, target)
	if authErr != nil {
		log.Printf("[enrich] refusing HTTP probe for %s: %v", host, authErr)
		return authErr
	}
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "imtrex-enrich/1.0")
	client := e.client
	if e.probe != nil {
		client = e.probe
	} else if gated {
		client = e.pinnedProbeClient(scope)
	}
	proxyURL := ""
	if e.proxy != nil {
		proxyURL = strings.TrimSpace(e.proxy())
	}
	var resp *http.Response
	if e.probe != nil || !egress.IsRecordingProxy(proxyURL) {
		resp, err = egress.Default().Do(ctx, client, req)
	} else {
		egress.MarkPaceRequest(req.Header)
		resp, err = client.Do(req)
	}
	if err != nil {
		var checkpoint *egress.BotCheckpointError
		if errors.As(err, &checkpoint) {
			log.Printf("[enrich] bot checkpoint for %s: %v", rawURL, err)
			return err
		}
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	if e.as == nil {
		return nil
	}
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	title := extractTitle(body)
	_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:           rawURL,
		StatusCode:    &statusCode,
		ContentLength: &bodyLen,
		PageTitle:     title,
	})
	return nil
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func isBlank(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case float64:
		return x == 0
	case int:
		return x == 0
	}
	return false
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
