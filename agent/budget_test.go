package agent

import (
	"context"
	"testing"
)

func TestBudgetPlannerGateAndWrapupReserve(t *testing.T) {
	limits := BudgetLimits{
		TokenBudget:         10000,
		TurnBudget:          20,
		WrapupReserveTokens: 1000,
		WrapupReserveTurns:  2,
	}
	if got := NewBudgetTracker(limits, BudgetSpend{}).HardTokenLimit(); got != 11000 {
		t.Fatalf("hard token limit = %d, want 11000", got)
	}
	tracker := NewBudgetTracker(limits, BudgetSpend{Tokens: 5000, Turns: 5})
	if !tracker.CanStartPlannerRound(2000, 3000) {
		t.Fatal("planner round should fit exactly in ordinary remaining budget")
	}
	if tracker.CanStartPlannerRound(2001, 3000) {
		t.Fatal("planner round must not dip into the wrap-up reserve")
	}
	if !tracker.CanStartWorker(5000) {
		t.Fatal("worker should fit in ordinary remaining budget")
	}
	if tracker.CanStartWorker(5001) {
		t.Fatal("worker must not dip into the wrap-up reserve")
	}
	if tracker.NormalExhausted() || tracker.HardExhausted() {
		t.Fatal("tracker reported exhausted before reaching a limit")
	}
	tracker.Record(5000, 0)
	if !tracker.NormalExhausted() {
		t.Fatal("spend at ordinary limits should mark normal exhausted")
	}
	if tracker.HardExhausted() {
		t.Fatal("wrap-up reserve should still allow wrap-up")
	}
	tracker.Record(1000, 0)
	if !tracker.HardExhausted() {
		t.Fatal("spend at hard limit should be hard exhausted")
	}
}

func TestBudgetRestoreLoaderAndTurnClamp(t *testing.T) {
	limits := BudgetLimits{TokenBudget: 8000, TurnBudget: 10, WrapupReserveTokens: 500, WrapupReserveTurns: 2}
	loaded := ""
	tracker, err := LoadBudgetTracker("task-7", limits, func(taskID string) (BudgetSpend, error) {
		loaded = taskID
		return BudgetSpend{Tokens: 7000, Turns: 6}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if loaded != "task-7" {
		t.Fatalf("loader got taskID=%q, want task-7", loaded)
	}
	if tracker.Spent() != (BudgetSpend{Tokens: 7000, Turns: 6}) {
		t.Fatalf("restored spend = %+v", tracker.Spent())
	}
	if got := tracker.RemainingTokens(); got != 1000 {
		t.Fatalf("remaining tokens = %d, want 1000", got)
	}
	if got := tracker.RemainingTurns(); got != 4 {
		t.Fatalf("remaining turns = %d, want 4", got)
	}
	if got := tracker.ClampMaxTurns(0); got != 6 {
		t.Fatalf("clamped unlimited turns = %d, want hard remaining 6", got)
	}
	if got := tracker.ClampMaxTurns(4); got != 4 {
		t.Fatalf("clamped turns = %d, want 4", got)
	}
}

func TestBudgetChildLimitsAndDefaults(t *testing.T) {
	parent := NewBudgetTracker(BudgetLimits{
		TokenBudget:         10000,
		TurnBudget:          20,
		WrapupReserveTokens: 1000,
		WrapupReserveTurns:  2,
	}, BudgetSpend{Tokens: 4000, Turns: 5})
	child := parent.ChildLimits(BudgetLimits{TokenBudget: 8000, TurnBudget: 9})
	if child.TokenBudget != 5000 || child.TurnBudget != 9 {
		t.Fatalf("child limits = %+v, want tokens=5000 turns=9", child)
	}
	unbounded := parent.ChildLimits(BudgetLimits{})
	if unbounded.TokenBudget != 5000 || unbounded.TurnBudget != 13 {
		t.Fatalf("unbounded child limits = %+v, want tokens=5000 turns=13", unbounded)
	}
	defaults := NewBudgetTracker(BudgetLimits{TokenBudget: 1000, TurnBudget: 5}, BudgetSpend{})
	got := defaults.Limits()
	if got.WrapupReserveTokens != 100 || got.WrapupReserveTurns != 1 {
		t.Fatalf("default reserve = %+v, want tokens=100 turns=1", got)
	}
}

func TestBudgetQuietModeContext(t *testing.T) {
	if RunModeFrom(context.Background()).Quiet {
		t.Fatal("quiet mode should default to off")
	}
	ctx := WithRunMode(context.Background(), RunMode{Quiet: true})
	if !RunModeFrom(ctx).Quiet {
		t.Fatal("quiet mode was not preserved in context")
	}
	tracker := NewBudgetTracker(BudgetLimits{}, BudgetSpend{})
	ctx = WithBudgetTracker(ctx, tracker)
	if got := BudgetTrackerFrom(ctx); got != tracker {
		t.Fatal("budget tracker was not preserved in context")
	}
}
