package egress

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var defaultGovernor = NewGovernor()

// Default returns the process-wide governor driven by the runtime profile.
func Default() *Governor { return defaultGovernor }

// NewGovernor builds a governor. With no argument it follows the active
// runtime/environment profile; with one it uses that fixed profile.
func NewGovernor(profiles ...Profile) *Governor {
	g := &Governor{
		hosts:           map[string]*hostState{},
		inflightChanged: make(chan struct{}),
		cache:           map[string]cachedResponse{},
		now:             time.Now,
		sleep:           sleepContext,
		random:          rand.Float64,
		retryAttempts:   defaultRetryAttempts,
	}
	if len(profiles) > 0 {
		g.fixedProfile = profiles[0]
	} else {
		g.dynamic = true
	}
	return g
}

// SetProfile replaces a fixed governor's profile. Dynamic governors ignore it.
func (g *Governor) SetProfile(profile Profile) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.fixedProfile = profile
	g.mu.Unlock()
}

func (g *Governor) currentProfile() Profile {
	if g.dynamic {
		return ActiveProfile()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fixedProfile
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Do sends one request under the governor: pacing, in-flight caps, checkpoint
// fail-fast, overflow-safe 429/503 retries, and short GET deduplication. When
// the active profile is off it delegates straight to client.Do.
func (g *Governor) Do(ctx context.Context, client *http.Client, req *http.Request) (*http.Response, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if req == nil {
		return nil, fmt.Errorf("egress governor: nil request")
	}
	if g == nil {
		return client.Do(req)
	}
	if ctx == nil {
		ctx = req.Context()
	}
	profile := g.currentProfile()
	ApplyTargetUserAgent(req.Header)
	if !profile.active() {
		return client.Do(req)
	}
	if req.Method == http.MethodGet {
		if cached, ok := g.lookupCachedGET(req); ok {
			return cached, nil
		}
	}
	attempts := g.retryAttempts
	if attempts < 1 {
		attempts = 1
	}
	for attempt := 0; attempt < attempts; attempt++ {
		attemptRequest, err := requestForAttempt(ctx, req, attempt)
		if err != nil {
			return nil, err
		}
		release, err := g.Acquire(ctx, attemptRequest.URL.String())
		if err != nil {
			return nil, err
		}
		response, requestErr := client.Do(attemptRequest)
		release()
		if requestErr != nil {
			return nil, requestErr
		}
		hostKey := CanonicalURLKey(attemptRequest.URL)
		g.recordStatus(hostKey, response.StatusCode)
		if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusServiceUnavailable {
			if checkpointErr := CheckBotCheckpoint(response); checkpointErr != nil {
				g.recordCheckpoint(hostKey)
				return nil, checkpointErr
			}
		}
		if response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusServiceUnavailable {
			delay, retry := retryDelayFor(response, attempt, g.now())
			if retry && attempt+1 < attempts && canRetryRequest(attemptRequest) {
				if response.Body != nil {
					_ = response.Body.Close()
				}
				g.recordRetry(hostKey)
				if sleepErr := g.sleep(ctx, delay); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return response, nil
		}
		if req.Method == http.MethodGet {
			g.storeCachedGET(req, response)
		}
		return response, nil
	}
	return nil, fmt.Errorf("egress governor exhausted retries")
}

func requestForAttempt(ctx context.Context, request *http.Request, attempt int) (*http.Request, error) {
	if attempt == 0 {
		return request.WithContext(ctx), nil
	}
	clone := request.Clone(ctx)
	if request.GetBody != nil {
		body, err := request.GetBody()
		if err != nil {
			return nil, err
		}
		clone.Body = body
	}
	return clone, nil
}

func canRetryRequest(request *http.Request) bool {
	return request.Body == nil || request.GetBody != nil
}

// Acquire applies pacing and in-flight limits for rawURL, returning the
// release callback the caller must invoke when the exchange finishes.
func (g *Governor) Acquire(ctx context.Context, rawURL string) (func(), error) {
	if g == nil {
		return func() {}, nil
	}
	profile := g.currentProfile()
	if !profile.active() {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hostKey := CanonicalKey(rawURL)
	if hostKey == "" {
		hostKey = rawURL
	}
	for {
		g.mu.Lock()
		host := g.hostLocked(hostKey)
		withinHost := profile.PerHostInflight <= 0 || host.inflight < profile.PerHostInflight
		withinGlobal := profile.GlobalInflight <= 0 || g.globalInflight < profile.GlobalInflight
		if withinHost && withinGlobal {
			host.inflight++
			g.globalInflight++
			now := g.now()
			var delay time.Duration
			if profile.PerHostRPS > 0 {
				interval := g.intervalFor(profile)
				scheduled := now
				if !host.next.IsZero() && host.next.After(now) {
					scheduled = host.next
					delay = scheduled.Sub(now)
				}
				host.next = scheduled.Add(interval)
			}
			host.requests++
			host.lastSeen = now
			if delay > 0 {
				host.delayed++
				host.totalDelay += delay
			}
			g.mu.Unlock()
			var once sync.Once
			release := func() {
				once.Do(func() { g.releaseInflight(hostKey) })
			}
			if delay > 0 {
				if err := g.sleep(ctx, delay); err != nil {
					release()
					return nil, err
				}
			}
			return release, nil
		}
		changed := g.inflightChanged
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

func (g *Governor) intervalFor(profile Profile) time.Duration {
	interval := time.Duration(float64(time.Second) / profile.PerHostRPS)
	if profile.JitterPercent > 0 && g.random != nil {
		factor := 1 + (g.random()*2-1)*float64(profile.JitterPercent)/100
		if factor < 0.1 {
			factor = 0.1
		}
		interval = time.Duration(float64(interval) * factor)
	}
	if interval < time.Nanosecond {
		return time.Nanosecond
	}
	return interval
}

func (g *Governor) releaseInflight(hostKey string) {
	g.mu.Lock()
	if host := g.hosts[hostKey]; host != nil && host.inflight > 0 {
		host.inflight--
	}
	if g.globalInflight > 0 {
		g.globalInflight--
	}
	close(g.inflightChanged)
	g.inflightChanged = make(chan struct{})
	g.mu.Unlock()
}

func (g *Governor) hostLocked(hostKey string) *hostState {
	host := g.hosts[hostKey]
	if host == nil {
		host = &hostState{}
		g.hosts[hostKey] = host
	}
	return host
}

func (g *Governor) recordStatus(hostKey string, statusCode int) {
	if g == nil || hostKey == "" {
		return
	}
	g.mu.Lock()
	host := g.hostLocked(hostKey)
	host.lastStatus = statusCode
	host.lastSeen = g.now()
	g.mu.Unlock()
}

func (g *Governor) recordRetry(hostKey string) {
	if g == nil || hostKey == "" {
		return
	}
	g.mu.Lock()
	g.hostLocked(hostKey).retries++
	g.mu.Unlock()
}

func (g *Governor) recordCheckpoint(hostKey string) {
	if g == nil || hostKey == "" {
		return
	}
	g.mu.Lock()
	g.hostLocked(hostKey).checkpoints++
	g.mu.Unlock()
}

// Observe records a status for traffic paced outside Do (the recording proxy).
func (g *Governor) Observe(rawURL string, statusCode int) {
	if g == nil || !g.currentProfile().active() {
		return
	}
	g.recordStatus(CanonicalKey(rawURL), statusCode)
}

// Stats snapshots all per-host counters ordered by host key.
func (g *Governor) Stats() []HostStats {
	if g == nil {
		return []HostStats{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]HostStats, 0, len(g.hosts))
	for hostKey, host := range g.hosts {
		out = append(out, HostStats{
			Host:         hostKey,
			Requests:     host.requests,
			Delayed:      host.delayed,
			TotalDelayMs: host.totalDelay.Milliseconds(),
			Inflight:     host.inflight,
			DedupHits:    host.dedupHits,
			Retries:      host.retries,
			Checkpoints:  host.checkpoints,
			LastStatus:   host.lastStatus,
			LastSeen:     host.lastSeen,
		})
	}
	sort.Slice(out, func(left, right int) bool { return out[left].Host < out[right].Host })
	return out
}

// ParseRetryAfter parses delta-seconds or an HTTP date into a safe duration.
// ok is false for invalid values and for waits above MaxDelay.
func ParseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return 0, false
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err == nil {
		if seconds < 0 {
			return 0, false
		}
		if seconds == 0 {
			return 0, true
		}
		if seconds > int64(MaxDelay/time.Second) {
			return 0, false
		}
		return time.Duration(seconds) * time.Second, true
	}
	when, dateErr := http.ParseTime(raw)
	if dateErr != nil {
		return 0, false
	}
	delay := when.Sub(now)
	if delay <= 0 {
		return 0, true
	}
	if delay > MaxDelay {
		return 0, false
	}
	return delay, true
}

func retryDelayFor(response *http.Response, attempt int, now time.Time) (time.Duration, bool) {
	if raw := strings.TrimSpace(response.Header.Get("Retry-After")); raw != "" {
		return ParseRetryAfter(raw, now)
	}
	delay := defaultRetryBackoff << attempt
	if delay > MaxDelay {
		delay = MaxDelay
	}
	return delay, true
}

func cacheableGET(request *http.Request) bool {
	if request == nil || request.URL == nil || request.Method != http.MethodGet || request.Body != nil {
		return false
	}
	for _, header := range []string{"Range", "Authorization", "Cookie"} {
		if strings.TrimSpace(request.Header.Get(header)) != "" {
			return false
		}
	}
	return CanonicalURLKey(request.URL) != ""
}

func dedupCacheKey(request *http.Request) string {
	hostKey := CanonicalURLKey(request.URL)
	if hostKey == "" {
		return ""
	}
	return hostKey + request.URL.RequestURI()
}

func (g *Governor) lookupCachedGET(request *http.Request) (*http.Response, bool) {
	if !cacheableGET(request) {
		return nil, false
	}
	cacheKey := dedupCacheKey(request)
	hostKey := CanonicalURLKey(request.URL)
	now := g.now()
	g.mu.Lock()
	entry, found := g.cache[cacheKey]
	if found && !now.Before(entry.expires) {
		delete(g.cache, cacheKey)
		found = false
	}
	if found {
		host := g.hostLocked(hostKey)
		host.dedupHits++
		host.lastSeen = now
	}
	g.mu.Unlock()
	if !found {
		return nil, false
	}
	body := append([]byte(nil), entry.body...)
	return &http.Response{
		Status:        entry.status,
		StatusCode:    entry.statusCode,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        entry.header.Clone(),
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       request,
	}, true
}

func (g *Governor) storeCachedGET(request *http.Request, response *http.Response) {
	if !cacheableGET(request) || response == nil || response.Body == nil {
		return
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return
	}
	if strings.TrimSpace(response.Header.Get("Set-Cookie")) != "" {
		return
	}
	if response.ContentLength > maxDedupBodyBytes {
		return
	}
	original := response.Body
	data, err := io.ReadAll(io.LimitReader(original, maxDedupBodyBytes+1))
	if err != nil {
		response.Body = &replayBody{reader: io.MultiReader(bytes.NewReader(data), original), closer: original}
		return
	}
	if len(data) > maxDedupBodyBytes {
		response.Body = &replayBody{reader: io.MultiReader(bytes.NewReader(data), original), closer: original}
		return
	}
	_ = original.Close()
	response.Body = io.NopCloser(bytes.NewReader(data))
	cacheKey := dedupCacheKey(request)
	g.mu.Lock()
	g.pruneCacheLocked(g.now())
	g.cache[cacheKey] = cachedResponse{
		statusCode: response.StatusCode,
		status:     response.Status,
		header:     response.Header.Clone(),
		body:       append([]byte(nil), data...),
		expires:    g.now().Add(getDedupWindow),
	}
	g.mu.Unlock()
}

func (g *Governor) pruneCacheLocked(now time.Time) {
	if len(g.cache) < 256 {
		return
	}
	for key, entry := range g.cache {
		if !now.Before(entry.expires) {
			delete(g.cache, key)
		}
	}
}

// CanonicalKey normalizes a URL or host:port to scheme://ascii-host:port.
func CanonicalKey(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	return CanonicalURLKey(parsed)
}

// CanonicalURLKey builds the shared per-host bucket key: lowercase scheme,
// unmapped IP or punycode ASCII hostname, and a normalized explicit port.
func CanonicalURLKey(parsed *url.URL) string {
	if parsed == nil {
		return ""
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme == "" {
		scheme = "http"
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parsed.Hostname())), ".")
	if host == "" {
		return ""
	}
	if address, err := netip.ParseAddr(host); err == nil {
		host = address.Unmap().String()
	} else {
		host = asciiHostname(host)
	}
	port := strings.TrimSpace(parsed.Port())
	if port == "" {
		switch scheme {
		case "https", "wss":
			port = "443"
		default:
			port = "80"
		}
	} else if number, err := strconv.Atoi(port); err == nil && number > 0 && number < 65536 {
		port = strconv.Itoa(number)
	} else {
		return ""
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func asciiHostname(host string) string {
	labels := strings.Split(host, ".")
	for index, label := range labels {
		ascii := true
		for _, character := range label {
			if character >= 128 {
				ascii = false
				break
			}
		}
		if ascii {
			labels[index] = strings.ToLower(label)
			continue
		}
		if encoded, ok := punycodeEncode(strings.ToLower(label)); ok {
			labels[index] = "xn--" + encoded
		}
	}
	return strings.Join(labels, ".")
}

func punycodeEncode(label string) (string, bool) {
	runes := []rune(label)
	var output []byte
	basic := 0
	for _, character := range runes {
		if character < 128 {
			output = append(output, byte(character))
			basic++
		}
	}
	if basic == len(runes) {
		return string(output), true
	}
	if basic > 0 {
		output = append(output, '-')
	}
	const (
		base        = 36
		minimum     = 1
		maximum     = 26
		skew        = 38
		damp        = 700
		initialBias = 72
	)
	codePoint := 128
	delta := 0
	bias := initialBias
	handled := basic
	for handled < len(runes) {
		next := int(^uint(0) >> 1)
		for _, character := range runes {
			if int(character) >= codePoint && int(character) < next {
				next = int(character)
			}
		}
		if next-codePoint > (int(^uint(0)>>1)-delta)/(handled+1) {
			return "", false
		}
		delta += (next - codePoint) * (handled + 1)
		codePoint = next
		for _, character := range runes {
			if int(character) < codePoint {
				delta++
				if delta < 0 {
					return "", false
				}
			}
			if int(character) != codePoint {
				continue
			}
			value := delta
			for step := base; ; step += base {
				threshold := step - bias
				if threshold < minimum {
					threshold = minimum
				} else if threshold > maximum {
					threshold = maximum
				}
				if value < threshold {
					break
				}
				digit := threshold + (value-threshold)%(base-threshold)
				if digit < 26 {
					output = append(output, byte('a'+digit))
				} else {
					output = append(output, byte('0'+(digit-26)))
				}
				value = (value - threshold) / (base - threshold)
			}
			if value < 26 {
				output = append(output, byte('a'+value))
			} else {
				output = append(output, byte('0'+(value-26)))
			}
			if handled == basic {
				delta /= damp
			} else {
				delta /= 2
			}
			delta += delta / (handled + 1)
			adjust := 0
			for delta > ((base-minimum)*maximum)/2 {
				delta /= base - minimum
				adjust += base
			}
			bias = adjust + ((base-minimum+1)*delta)/(delta+skew)
			delta = 0
			handled++
		}
		delta++
		codePoint++
	}
	return string(output), true
}

// RegisterRecordingProxy makes a recording-proxy base URL recognizable so
// callers can avoid double-pacing requests that already pass through it.
func RegisterRecordingProxy(rawURL string) {
	key := CanonicalKey(rawURL)
	if key == "" {
		return
	}
	recordingProxiesMu.Lock()
	recordingProxies[key] = struct{}{}
	recordingProxiesMu.Unlock()
}

// UnregisterRecordingProxy removes a closed recording proxy from the registry.
func UnregisterRecordingProxy(rawURL string) {
	key := CanonicalKey(rawURL)
	if key == "" {
		return
	}
	recordingProxiesMu.Lock()
	delete(recordingProxies, key)
	recordingProxiesMu.Unlock()
}

// IsRecordingProxy reports whether rawURL points at a live recording proxy.
func IsRecordingProxy(rawURL string) bool {
	key := CanonicalKey(rawURL)
	if key == "" {
		return false
	}
	recordingProxiesMu.RLock()
	_, ok := recordingProxies[key]
	recordingProxiesMu.RUnlock()
	return ok
}
