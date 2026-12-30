package server

import (
	"sync"
	"time"
)

const (
	// authRateLimit attempts per authRateWindow per client IP.
	authRateLimit   = 10
	authRateWindow  = time.Minute
	authRateMaxKeys = 10000
)

// authBlockBackoff is the per-IP block schedule once the attempt budget is spent.
// The last duration repeats for any further blocks.
var authBlockBackoff = []time.Duration{
	time.Minute,
	2 * time.Minute,
	4 * time.Minute,
	8 * time.Minute,
	15 * time.Minute,
}

// authBlock tracks the exponential block state for one client IP.
type authBlock struct {
	until time.Time
	level int
}

// authRateLimiter is a per-client-IP sliding-window limiter with exponential
// backoff (1m → 2m → 4m → 8m → 15m, capped) and bounded key storage (LRU-ish
// eviction of the oldest last attempt). Safe for concurrent use.
type authRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	blocks   map[string]authBlock
	limit    int
	window   time.Duration
	maxKeys  int
}

var (
	// shortcut: in-memory per-IP limiter resets on restart; keys come from the
	// trusted-proxy-aware client IP extraction in the API layer.
	defaultAuthLimiter = newAuthRateLimiter(authRateLimit, authRateWindow, authRateMaxKeys)
)

func newAuthRateLimiter(limit int, window time.Duration, maxKeys int) *authRateLimiter {
	return &authRateLimiter{
		attempts: make(map[string][]time.Time),
		blocks:   make(map[string]authBlock),
		limit:    limit,
		window:   window,
		maxKeys:  maxKeys,
	}
}

// allow records one attempt at now and reports whether it may proceed. When
// denied, retryAfter is the remaining block time (never less than one second).
func (limiter *authRateLimiter) allow(clientIP string, now time.Time) (bool, time.Duration) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	if block, ok := limiter.blocks[clientIP]; ok {
		if now.Before(block.until) {
			retryAfter := block.until.Sub(now)
			if retryAfter < time.Second {
				retryAfter = time.Second
			}
			return false, retryAfter
		}
		limiter.blocks[clientIP] = authBlock{level: block.level}
	}

	cutoff := now.Add(-limiter.window)
	active := pruneTimestamps(limiter.attempts[clientIP], cutoff)
	if len(active) >= limiter.limit {
		limiter.attempts[clientIP] = active
		block := limiter.blocks[clientIP]
		duration := authBlockBackoff[min(block.level, len(authBlockBackoff)-1)]
		block.level++
		block.until = now.Add(duration)
		limiter.blocks[clientIP] = block
		return false, duration
	}

	if len(active) == 0 && len(limiter.attempts) >= limiter.maxKeys {
		limiter.evictExpiredOrOldest(cutoff)
	}
	limiter.attempts[clientIP] = append(active, now)
	return true, 0
}

func (limiter *authRateLimiter) evictExpiredOrOldest(cutoff time.Time) {
	oldestKey := ""
	var oldestTime time.Time
	for key, timestamps := range limiter.attempts {
		active := pruneTimestamps(timestamps, cutoff)
		if len(active) == 0 {
			delete(limiter.attempts, key)
			delete(limiter.blocks, key)
			continue
		}
		limiter.attempts[key] = active
		lastSeen := active[len(active)-1]
		if oldestKey == "" || lastSeen.Before(oldestTime) {
			oldestKey = key
			oldestTime = lastSeen
		}
	}
	if len(limiter.attempts) >= limiter.maxKeys && oldestKey != "" {
		delete(limiter.attempts, oldestKey)
		delete(limiter.blocks, oldestKey)
	}
}

func (limiter *authRateLimiter) reset() {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	limiter.attempts = make(map[string][]time.Time)
	limiter.blocks = make(map[string]authBlock)
}

func pruneTimestamps(timestamps []time.Time, cutoff time.Time) []time.Time {
	kept := timestamps[:0]
	for _, timestamp := range timestamps {
		if timestamp.After(cutoff) {
			kept = append(kept, timestamp)
		}
	}
	return kept
}
