// Package egress implements the target noise governor: shared per-host pacing,
// in-flight caps, safe Retry-After backoff, short GET deduplication, and WAF
// JavaScript bot-checkpoint detection. The zero profile is a strict passthrough.
package egress

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ProfileOff        = "off"
	ProfileQuiet      = "quiet"
	ProfileBalanced   = "balanced"
	ProfileAggressive = "aggressive"

	SettingNoiseProfile = "noise_profile"
	EnvNoiseProfile     = "IMTREX_NOISE_PROFILE"
	EnvTargetUserAgent  = "IMTREX_TARGET_USER_AGENT"

	PaceMarkerHeader = "X-Imtrex-Pace"
	PaceMarkerValue  = "1"

	MaxDelay                 = 30 * time.Second
	defaultRetryAttempts     = 3
	defaultRetryBackoff      = 250 * time.Millisecond
	getDedupWindow           = 2 * time.Second
	maxDedupBodyBytes        = 1 << 20
	checkpointProbeBytes     = 8 * 1024
	proxyAuthorizationHeader = "Proxy-Authorization"
)

// Profile is one target noise policy. PerHostRPS <= 0 disables rate pacing;
// an in-flight cap <= 0 is unlimited.
type Profile struct {
	Name            string  `json:"name"`
	PerHostRPS      float64 `json:"per_host_rps"`
	JitterPercent   int     `json:"jitter_percent"`
	PerHostInflight int     `json:"per_host_inflight"`
	GlobalInflight  int     `json:"global_inflight"`
}

// profileTable is the single source of truth for the four built-in profiles.
var profileTable = map[string]Profile{
	ProfileOff:        {Name: ProfileOff},
	ProfileQuiet:      {Name: ProfileQuiet, PerHostRPS: 1, JitterPercent: 20, PerHostInflight: 2, GlobalInflight: 8},
	ProfileBalanced:   {Name: ProfileBalanced, PerHostRPS: 3, JitterPercent: 15, PerHostInflight: 4, GlobalInflight: 16},
	ProfileAggressive: {Name: ProfileAggressive, PerHostRPS: 8, JitterPercent: 10, PerHostInflight: 8, GlobalInflight: 32},
}

var profileOrder = []string{ProfileOff, ProfileQuiet, ProfileBalanced, ProfileAggressive}

// HostStats is one host bucket's live counters for GET /api/settings/noise.
type HostStats struct {
	Host         string    `json:"host"`
	Requests     uint64    `json:"requests"`
	Delayed      uint64    `json:"delayed"`
	TotalDelayMs int64     `json:"total_delay_ms"`
	Inflight     int       `json:"inflight"`
	DedupHits    uint64    `json:"dedup_hits"`
	Retries      uint64    `json:"retries"`
	Checkpoints  uint64    `json:"checkpoints"`
	LastStatus   int       `json:"last_status"`
	LastSeen     time.Time `json:"last_seen"`
}

// BotCheckpointError reports a WAF JavaScript challenge that HTTP retries cannot
// solve; the caller should switch to real browser tooling instead.
type BotCheckpointError struct {
	URL        string `json:"url"`
	Host       string `json:"host"`
	StatusCode int    `json:"status_code"`
	Marker     string `json:"marker"`
}

func (e *BotCheckpointError) Error() string {
	if e == nil {
		return "WAF JavaScript bot checkpoint detected"
	}
	location := e.URL
	if location == "" {
		location = e.Host
	}
	return fmt.Sprintf("WAF JavaScript bot checkpoint detected (%s, HTTP %d) at %s: do not retry HTTP clients; open the target with browser tooling instead", e.Marker, e.StatusCode, location)
}

// replayBody lets a response body be inspected and then restored with its
// original closer still owning the underlying stream.
type replayBody struct {
	reader io.Reader
	closer io.Closer
}

func (b *replayBody) Read(data []byte) (int, error) { return b.reader.Read(data) }
func (b *replayBody) Close() error                  { return b.closer.Close() }

type runtimeProfileState struct {
	set     bool
	profile Profile
}

var activeRuntimeProfile atomic.Value

// ParseProfile resolves a profile name case-insensitively. Empty resolves to off.
func ParseProfile(name string) (Profile, bool) {
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "" {
		return profileTable[ProfileOff], true
	}
	profile, ok := profileTable[normalized]
	return profile, ok
}

// ProfileByName returns the named built-in profile, falling back to off.
func ProfileByName(name string) Profile {
	profile, ok := ParseProfile(name)
	if !ok {
		return profileTable[ProfileOff]
	}
	return profile
}

// ProfileList returns the built-in profiles in stable UI order.
func ProfileList() []Profile {
	out := make([]Profile, 0, len(profileOrder))
	for _, name := range profileOrder {
		out = append(out, profileTable[name])
	}
	return out
}

// SetActiveProfile stores the runtime profile override (from the DB setting).
func SetActiveProfile(name string) bool {
	profile, ok := ParseProfile(name)
	if !ok {
		return false
	}
	activeRuntimeProfile.Store(runtimeProfileState{set: true, profile: profile})
	return true
}

// ClearActiveProfile removes the runtime override so IMTREX_NOISE_PROFILE applies.
func ClearActiveProfile() {
	activeRuntimeProfile.Store(runtimeProfileState{})
}

// ActiveProfile returns the runtime override, else the environment profile, else off.
func ActiveProfile() Profile {
	if value := activeRuntimeProfile.Load(); value != nil {
		state := value.(runtimeProfileState)
		if state.set {
			return state.profile
		}
	}
	if profile, ok := ParseProfile(os.Getenv(EnvNoiseProfile)); ok {
		return profile
	}
	return profileTable[ProfileOff]
}

// TargetUserAgent returns the configured target User-Agent override.
func TargetUserAgent() string {
	return strings.TrimSpace(os.Getenv(EnvTargetUserAgent))
}

// ApplyTargetUserAgent overrides the request User-Agent when configured.
func ApplyTargetUserAgent(header http.Header) {
	if header == nil {
		return
	}
	if userAgent := TargetUserAgent(); userAgent != "" {
		header.Set("User-Agent", userAgent)
	}
}

// MarkPaceRequest marks a request routed through the recording proxy for pacing.
func MarkPaceRequest(header http.Header) {
	if header != nil {
		header.Set(PaceMarkerHeader, PaceMarkerValue)
	}
}

// HasPaceMarker reports whether the request carries the internal pace marker.
func HasPaceMarker(header http.Header) bool {
	if header == nil {
		return false
	}
	return strings.TrimSpace(header.Get(PaceMarkerHeader)) != "" || strings.TrimSpace(header.Get(proxyAuthorizationHeader)) != ""
}

// ShouldPaceProxyRequest decides whether recording-proxy traffic is target
// traffic that should be paced (and not a real browser's page loads).
func ShouldPaceProxyRequest(header http.Header) bool {
	if !profileTable[ActiveProfile().Name].active() {
		return false
	}
	if HasPaceMarker(header) {
		return true
	}
	if header == nil {
		return true
	}
	userAgent := strings.ToLower(header.Get("User-Agent"))
	if strings.Contains(userAgent, "mozilla/") {
		return false
	}
	return true
}

func (p Profile) active() bool {
	return p.Name != "" && p.Name != ProfileOff && (p.PerHostRPS > 0 || p.PerHostInflight > 0 || p.GlobalInflight > 0)
}

type hostState struct {
	next        time.Time
	inflight    int
	requests    uint64
	delayed     uint64
	totalDelay  time.Duration
	dedupHits   uint64
	retries     uint64
	checkpoints uint64
	lastStatus  int
	lastSeen    time.Time
}

type cachedResponse struct {
	statusCode int
	status     string
	header     http.Header
	body       []byte
	expires    time.Time
}

// Governor owns shared per-host pacing state for one process.
type Governor struct {
	mu              sync.Mutex
	dynamic         bool
	fixedProfile    Profile
	hosts           map[string]*hostState
	globalInflight  int
	inflightChanged chan struct{}
	cache           map[string]cachedResponse
	now             func() time.Time
	sleep           func(context.Context, time.Duration) error
	random          func() float64
	retryAttempts   int
}

var (
	recordingProxiesMu sync.RWMutex
	recordingProxies   = map[string]struct{}{}
)
