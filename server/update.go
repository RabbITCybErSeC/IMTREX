package server

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/selfupdate"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

// The HTTP face of the one-click update from the UI. The real download/verify/swap logic all lives in the selfupdate package,
// and this only handles the authentication boundary, concurrency exclusion, progress broadcasting, and telling main "it is time to exit".
//
// The restart is not performed by this process: once the new version is staged, the process exits with selfupdate.ExitRestart
// and the supervisor script (start.sh, the ENTRYPOINT under Docker) starts it again.

// restartCh is closed once an upgrade is ready or a rollback is complete, and main then exits with ExitRestart.
var (
	restartOnce sync.Once
	restartCh   = make(chan struct{})
)

// RestartRequested returns a channel that is closed when "please exit and let the supervisor start me again".
func RestartRequested() <-chan struct{} { return restartCh }

func requestRestart() { restartOnce.Do(func() { close(restartCh) }) }

// bootState is the conclusion selfupdate.Bootstrap reached at this startup (the upgrade succeeded / it just rolled back /
// the staged file was discarded), injected by main so /api/update/check can tell the frontend truthfully how the last upgrade ended.
var (
	bootStateMu sync.Mutex
	bootState   selfupdate.State
)

// SetBootUpdateState is called once by main at startup.
func SetBootUpdateState(st selfupdate.State) {
	bootStateMu.Lock()
	defer bootStateMu.Unlock()
	bootState = st
}

func bootUpdateState() selfupdate.State {
	bootStateMu.Lock()
	defer bootStateMu.Unlock()
	return bootState
}

// releaseCache caches the result of the "latest version" query against GitHub.
//
// The top bar's "a new version is available" hint queries once on every full page load, and the unauthenticated GitHub API allows
// 60 requests per IP per hour -- without a cache, a few tabs or a few refreshes exhaust the quota,
// and then an actual update attempt cannot query at all. A user explicitly clicking "check for updates" can force past the cache.
type releaseCache struct {
	mu  sync.Mutex
	rel *selfupdate.Release
	err error
	at  time.Time
	// fetch is the fetching function, an injection point kept purely for tests; when nil it performs the real GitHub query.
	fetch func(context.Context, *http.Client) (*selfupdate.Release, error)
}

const (
	releaseTTL = 30 * time.Minute
	// A failed result is cached briefly too, or every page load would wait out a timeout while GitHub is unreachable;
	// but the TTL must be short so it recovers quickly once the network does.
	releaseErrTTL = 2 * time.Minute
	// The query timeout. NewClient's 30-minute timeout is for downloading a whole package; a version query must not wait that long.
	releaseTimeout = 20 * time.Second
)

var relCache = &releaseCache{}

// get returns the latest Release, without touching the network on a cache hit.
//
// The lock is held for the whole fetch: concurrent requests queue for the result of the same query rather than each hitting GitHub
// (several tabs querying at once just after a page load is exactly when rate limiting is most likely).
func (c *releaseCache) get(ctx context.Context, client *http.Client, force bool) (*selfupdate.Release, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !force {
		ttl := releaseTTL
		if c.err != nil {
			ttl = releaseErrTTL
		}
		if !c.at.IsZero() && time.Since(c.at) < ttl {
			return c.rel, c.err
		}
	}

	fetch := c.fetch
	if fetch == nil {
		fetch = selfupdate.FetchLatest
	}
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	rel, err := fetch(ctx, client)
	// A cancelled request (the user closed the tab) does not mean GitHub has a problem, so do not write it into the cache,
	// or the next visitor would receive a baffling "cancelled" error.
	if err != nil && ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return c.rel, err
	}
	c.rel, c.err, c.at = rel, err, time.Now()
	return rel, err
}

// updateProgress is one progress update pushed to the frontend.
type updateProgress = api.UpdateProgress

// updateHub holds one upgrade's progress and broadcasts it to SSE subscribers.
//
// running doubles as the mutex: a second POST /api/update/apply during an upgrade gets a plain 409,
// so two goroutines cannot write the same imtrex.new at once.
type updateHub struct {
	mu      sync.Mutex
	running bool
	cur     updateProgress
	subs    map[chan updateProgress]struct{}
}

var updHub = &updateHub{
	cur:  updateProgress{Phase: string(selfupdate.PhaseIdle), Percent: -1},
	subs: map[chan updateProgress]struct{}{},
}

// begin claims the upgrade slot, returning false when one is already in progress.
func (h *updateHub) begin(version string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running {
		return false
	}
	h.running = true
	h.cur = updateProgress{Phase: string(selfupdate.PhaseDownload), Percent: 0, Message: "Preparing...", Version: version}
	h.fanout(h.cur)
	return true
}

// finish ends an upgrade. A nil err means staging succeeded and it is waiting for a restart.
func (h *updateHub) finish(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.running = false
	if err != nil {
		h.cur = updateProgress{Phase: string(selfupdate.PhaseFailed), Percent: -1, Message: "Update failed", Error: err.Error(), Version: h.cur.Version}
	} else {
		h.cur = updateProgress{Phase: string(selfupdate.PhaseStaged), Percent: 100, Message: "The new version is ready, restarting...", Version: h.cur.Version}
	}
	h.fanout(h.cur)
}

func (h *updateHub) publish(ph selfupdate.Phase, pct int, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cur = updateProgress{Phase: string(ph), Percent: pct, Message: msg, Version: h.cur.Version}
	h.fanout(h.cur)
}

// fanout must be called while holding h.mu. Subscriber channels are buffered and a full one is dropped --
// progress is disposable, transient information and a stuck SSE connection must never block the upgrade itself.
func (h *updateHub) fanout(p updateProgress) {
	for ch := range h.subs {
		select {
		case ch <- p:
		default:
		}
	}
}

func (h *updateHub) snapshot() (updateProgress, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur, h.running
}

func (h *updateHub) subscribe() (<-chan updateProgress, func()) {
	ch := make(chan updateProgress, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, ch)
			h.mu.Unlock()
			close(ch)
		})
	}
}
