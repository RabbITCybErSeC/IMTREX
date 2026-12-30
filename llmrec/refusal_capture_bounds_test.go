package llmrec

import (
	"context"
	"io"
	"iter"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/llm"
)

func TestCaptureAttemptBodyIsBoundedToOneMiB(t *testing.T) {
	_, c := NewCapture(context.Background())
	const size = maxCaptureAttemptBytes + 512*1024
	payload := strings.Repeat("a", size)
	body := c.TeeResponse(200, io.NopCloser(strings.NewReader(payload)))
	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != size {
		t.Fatalf("tee delivered %d bytes, want %d", len(got), size)
	}
	if gotLen := len(c.RawResponse()); gotLen != maxCaptureAttemptBytes {
		t.Fatalf("captured response bytes = %d, want %d", gotLen, maxCaptureAttemptBytes)
	}
}

func TestCaptureAttemptCountIsBoundedToEight(t *testing.T) {
	_, c := NewCapture(context.Background())
	for i := range maxCaptureAttempts + 3 {
		rc := c.TeeResponse(429, io.NopCloser(strings.NewReader("attempt")))
		if _, err := io.ReadAll(rc); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	if got := len(c.Attempts()); got != maxCaptureAttempts {
		t.Fatalf("captured attempts = %d, want %d", got, maxCaptureAttempts)
	}
}

func TestRefusalStopReasonDetection(t *testing.T) {
	cases := []struct {
		reason string
		want   bool
	}{
		{"refusal", true},
		{"content_filter", true},
		{" content_filter ", true},
		{"end_turn", false},
		{"stop", false},
		{"tool_use", false},
		{"max_tokens", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsRefusalStopReason(c.reason); got != c.want {
			t.Errorf("IsRefusalStopReason(%q) = %v, want %v", c.reason, got, c.want)
		}
	}
}

type refusalStreamProvider struct {
	stopReason string
}

func (p refusalStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: p.stopReason}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p refusalStreamProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant}, p.stopReason, llm.Usage{}, nil
}

func TestRefusalStopTrackerObservesStreamAndComplete(t *testing.T) {
	for _, stopReason := range []string{"refusal", "content_filter"} {
		t.Run(stopReason, func(t *testing.T) {
			tracker := NewStopTracker()
			ctx := WithStopTracker(context.Background(), tracker)
			prov := TrackStopReasons(refusalStreamProvider{stopReason: stopReason}, tracker)
			for _, err := range prov.Stream(ctx, llm.CompletionRequest{}) {
				if err != nil {
					t.Fatalf("stream error: %v", err)
				}
			}
			if !tracker.Refused() || tracker.StopReason() != stopReason {
				t.Fatalf("after Stream: refused=%v reason=%q", tracker.Refused(), tracker.StopReason())
			}

			tracker2 := NewStopTracker()
			prov2 := TrackStopReasons(refusalStreamProvider{stopReason: stopReason}, tracker2)
			if _, _, _, err := prov2.Complete(ctx, llm.CompletionRequest{}); err != nil {
				t.Fatalf("complete error: %v", err)
			}
			if !tracker2.Refused() || tracker2.StopReason() != stopReason {
				t.Fatalf("after Complete: refused=%v reason=%q", tracker2.Refused(), tracker2.StopReason())
			}
		})
	}
}
