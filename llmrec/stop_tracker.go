package llmrec

import (
	"context"
	"iter"
	"strings"
	"sync"

	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/llm"
)

type stopTrackerContextKey struct{}

// StopTracker records the latest provider stop reason for one agent run. It is
// a small per-run value with no global state: the worker creates one per Execute
// and threads it through the context and the stop-reason-tracking provider.
type StopTracker struct {
	mu         sync.Mutex
	stopReason string
}

// NewStopTracker returns an empty tracker for one run.
func NewStopTracker() *StopTracker {
	return &StopTracker{}
}

// WithStopTracker attaches tracker to ctx for a worker/agent run.
func WithStopTracker(ctx context.Context, tracker *StopTracker) context.Context {
	if tracker == nil {
		return ctx
	}
	return context.WithValue(ctx, stopTrackerContextKey{}, tracker)
}

// StopTrackerFrom returns the tracker attached to ctx, or nil when none is set.
func StopTrackerFrom(ctx context.Context) *StopTracker {
	if ctx == nil {
		return nil
	}
	tracker, _ := ctx.Value(stopTrackerContextKey{}).(*StopTracker)
	return tracker
}

// Observe records one provider stop reason.
func (t *StopTracker) Observe(stopReason string) {
	stopReason = strings.TrimSpace(stopReason)
	if t == nil || stopReason == "" {
		return
	}
	t.mu.Lock()
	t.stopReason = stopReason
	t.mu.Unlock()
}

// StopReason returns the latest observed stop reason.
func (t *StopTracker) StopReason() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.stopReason
}

// Refused reports whether the latest stop reason was a provider refusal.
func (t *StopTracker) Refused() bool {
	return IsRefusalStopReason(t.StopReason())
}

// IsRefusalStopReason reports whether a provider stop/finish reason is a
// content refusal (Anthropic's "refusal" or OpenAI's "content_filter").
func IsRefusalStopReason(stopReason string) bool {
	switch strings.ToLower(strings.TrimSpace(stopReason)) {
	case "refusal", "content_filter":
		return true
	}
	return false
}

// TrackStopReasons wraps inner so every stop reason it emits is observed by tracker.
func TrackStopReasons(inner llm.Provider, tracker *StopTracker) llm.Provider {
	if inner == nil || tracker == nil {
		return inner
	}
	return stopTrackingProvider{inner: inner, tracker: tracker}
}

type stopTrackingProvider struct {
	inner   llm.Provider
	tracker *StopTracker
}

func (p stopTrackingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for event, err := range p.inner.Stream(ctx, req) {
			if err == nil && event.Type == llm.SEMessageDelta && event.StopReason != "" {
				p.tracker.Observe(event.StopReason)
			}
			if !yield(event, err) {
				return
			}
			if err != nil {
				return
			}
		}
	}
}

func (p stopTrackingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stopReason, usage, err := p.inner.Complete(ctx, req)
	if err == nil {
		p.tracker.Observe(stopReason)
	}
	return msg, stopReason, usage, err
}
