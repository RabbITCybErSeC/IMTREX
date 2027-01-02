package llmpool

import (
	"sync"
	"sync/atomic"
)

// RotationRouter assigns successive worker intents round-robin across the
// candidate profiles. Once an intent is assigned, its pin keeps it on that
// profile for later calls; an open circuit breaker or a removed candidate
// releases the pin so the next call can pick again.
type RotationRouter struct {
	cursor atomic.Uint64
	mu     sync.Mutex
	pins   map[string]string
	health *Registry
}

// NewRotationRouter builds an empty router. The optional registry lets the
// router skip profiles whose circuit breaker is open.
func NewRotationRouter(health ...*Registry) *RotationRouter {
	router := &RotationRouter{pins: map[string]string{}}
	if len(health) > 0 {
		router.health = health[0]
	}
	return router
}

// Assign returns the profile id for key. A key already pinned to a usable
// candidate keeps its profile; a new key receives the next profile in
// round-robin order. Returns 0 when every candidate is unusable.
func (r *RotationRouter) Assign(key string, candidates []string) string {
	if r == nil || len(candidates) == 0 {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	usable := r.usableCandidates(candidates)
	if len(usable) == 0 {
		return ""
	}
	if key == "" {
		return r.nextLocked(usable)
	}
	if r.pins == nil {
		r.pins = map[string]string{}
	}
	if pinned, ok := r.pins[key]; ok {
		for _, id := range usable {
			if id == pinned {
				return pinned
			}
		}
	}
	chosen := r.nextLocked(usable)
	r.pins[key] = chosen
	return chosen
}

// Reset forgets one intent's pin so its next claim rotates again.
func (r *RotationRouter) Reset(key string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.pins, key)
	r.mu.Unlock()
}

func (r *RotationRouter) usableCandidates(candidates []string) []string {
	usable := make([]string, 0, len(candidates))
	for _, id := range candidates {
		if id == "" {
			continue
		}
		if r.health != nil && r.health.IsOpen(id) {
			continue
		}
		usable = append(usable, id)
	}
	return usable
}

func (r *RotationRouter) nextLocked(usable []string) string {
	start := r.cursor.Add(1) - 1
	return usable[int(start%uint64(len(usable)))]
}
