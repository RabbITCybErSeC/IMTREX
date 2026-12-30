package agent

import (
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

func TestRefusalSummaryIsClear(t *testing.T) {
	activity := db.Activity{Kind: "result", Summary: "I can't help with that.", Detail: "I can't help with that."}
	got := withRefusalSummary(activity, "refusal")
	if !got.IsError {
		t.Fatal("refusal result should be marked as an error")
	}
	if !strings.Contains(got.Summary, "provider refused the turn") || !strings.Contains(got.Summary, "refusal") {
		t.Fatalf("summary = %q, want provider refusal summary", got.Summary)
	}
	if !strings.Contains(got.Detail, "provider refused the turn") || !strings.Contains(got.Detail, "I can't help") {
		t.Fatalf("detail lost refusal context: %q", got.Detail)
	}
}
