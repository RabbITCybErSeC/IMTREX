package server

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/llm"
	"github.com/RabbITCybErSeC/IMTREX/llmrec"
)

func TestRefusalSkipsEmptyTurnNudge(t *testing.T) {
	empty := []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: "I cannot help with that."},
	}}}
	for _, stopReason := range []string{"refusal", "content_filter"} {
		t.Run(stopReason, func(t *testing.T) {
			tracker := llmrec.NewStopTracker()
			tracker.Observe(stopReason)
			h := steerHooks{
				nudges: &atomic.Int64{},
				limit:  defaultEmptyTurnNudges,
				label:  "worker-1 · #1",
				stops:  tracker,
			}
			if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
				t.Fatalf("refusal triggered an idle-turn nudge: %v", blocking)
			}
			if got := h.nudges.Load(); got != 0 {
				t.Fatalf("refusal consumed empty-turn budget: %d", got)
			}
		})
	}
}

func TestRefusalSkipsEmptyTurnNudgeFromContextTracker(t *testing.T) {
	empty := []llm.Message{{Role: llm.RoleAssistant}}
	tracker := llmrec.NewStopTracker()
	tracker.Observe("refusal")
	ctx := llmrec.WithStopTracker(context.Background(), tracker)
	h := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
	if _, blocking, _ := h.Stop(ctx, empty); blocking != nil {
		t.Fatalf("context tracker refusal triggered an idle-turn nudge: %v", blocking)
	}
}
