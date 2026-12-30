package agent

import (
	"context"
	"errors"
	"sync"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

// Default token estimates used by the engine when checking whether a planner
// round or worker run still fits in the ordinary budget.
var (
	DefaultPlannerEstimateTokens int64 = 2000
	DefaultWorkerEstimateTokens  int64 = 4000
)

const (
	defaultWrapupReserveTurnCount = 1
	defaultWrapupReservePercent   = 10
)

// BudgetLimits is one task's (or one intent's) hierarchical budget configuration.
// Zero means "no limit" for that dimension. WrapupReserve* is the extra headroom
// allowed only for wrap-up after the ordinary limit is reached.
type BudgetLimits struct {
	TokenBudget         int64
	TurnBudget          int
	IntentTokenBudget   int64
	IntentTurnBudget    int
	WrapupReserveTokens int64
	WrapupReserveTurns  int
}

// BudgetSpend is lifetime consumption restored from the llm_usage ledger.
type BudgetSpend struct {
	Tokens int64
	Turns  int
}

// BudgetTracker carries a task's live budget state through planner/worker runs.
// The engine reloads it from the durable ledger at each run boundary, so spend
// survives restarts and never depends on process memory.
type BudgetTracker struct {
	mu     sync.Mutex
	limits BudgetLimits
	spent  BudgetSpend
}

// NewBudgetTracker builds a tracker from explicit limits and spend.
func NewBudgetTracker(limits BudgetLimits, spent BudgetSpend) *BudgetTracker {
	return &BudgetTracker{limits: normalizeBudgetLimits(limits), spent: spent}
}

// LoadBudgetTracker builds a tracker by loading lifetime spend for taskID.
func LoadBudgetTracker(taskID string, limits BudgetLimits, load func(string) (BudgetSpend, error)) (*BudgetTracker, error) {
	if load == nil {
		return nil, errors.New("budget usage loader is required")
	}
	spent, err := load(taskID)
	if err != nil {
		return nil, err
	}
	return NewBudgetTracker(limits, spent), nil
}

// RestoreBudgetTracker restores task lifetime spend from PostgreSQL's llm_usage
// ledger and returns a tracker seeded with it.
func RestoreBudgetTracker(d *db.DB, taskID string, limits BudgetLimits) (*BudgetTracker, error) {
	if d == nil {
		return nil, errors.New("database is required to restore task budget")
	}
	usage, err := d.TaskBudgetUsage(taskID)
	if err != nil {
		return nil, err
	}
	return NewBudgetTracker(limits, BudgetSpend{Tokens: usage.Tokens, Turns: usage.Turns}), nil
}

func normalizeBudgetLimits(limits BudgetLimits) BudgetLimits {
	if limits.TokenBudget > 0 && limits.WrapupReserveTokens <= 0 {
		limits.WrapupReserveTokens = limits.TokenBudget * defaultWrapupReservePercent / 100
		if limits.WrapupReserveTokens < 1 {
			limits.WrapupReserveTokens = 1
		}
	}
	if limits.TurnBudget > 0 && limits.WrapupReserveTurns <= 0 {
		limits.WrapupReserveTurns = defaultWrapupReserveTurnCount
	}
	if limits.TokenBudget < 0 {
		limits.TokenBudget = 0
	}
	if limits.TurnBudget < 0 {
		limits.TurnBudget = 0
	}
	if limits.WrapupReserveTokens < 0 {
		limits.WrapupReserveTokens = 0
	}
	if limits.WrapupReserveTurns < 0 {
		limits.WrapupReserveTurns = 0
	}
	return limits
}

// Limits returns a copy of the tracker's configured limits.
func (b *BudgetTracker) Limits() BudgetLimits {
	if b == nil {
		return BudgetLimits{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limits
}

// Spent returns a snapshot of lifetime consumption.
func (b *BudgetTracker) Spent() BudgetSpend {
	if b == nil {
		return BudgetSpend{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spent
}

// AddSpend records additional token and turn consumption.
func (b *BudgetTracker) AddSpend(delta BudgetSpend) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.spent.Tokens += delta.Tokens
	b.spent.Turns += delta.Turns
	b.mu.Unlock()
}

// Record is a convenience alias for AddSpend.
func (b *BudgetTracker) Record(tokens int64, turns int) {
	b.AddSpend(BudgetSpend{Tokens: tokens, Turns: turns})
}

// NormalTokenLimit is the ordinary token ceiling (reserve excluded); 0 = unlimited.
func (b *BudgetTracker) NormalTokenLimit() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limits.TokenBudget
}

// HardTokenLimit is the token ceiling including the wrap-up reserve; 0 = unlimited.
func (b *BudgetTracker) HardTokenLimit() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return hardTokenLimitLocked(b.limits)
}

func hardTokenLimitLocked(limits BudgetLimits) int64 {
	if limits.TokenBudget <= 0 {
		return 0
	}
	return limits.TokenBudget + limits.WrapupReserveTokens
}

// NormalTurnLimit is the ordinary turn ceiling (reserve excluded); 0 = unlimited.
func (b *BudgetTracker) NormalTurnLimit() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limits.TurnBudget
}

// HardTurnLimit is the turn ceiling including the wrap-up reserve; 0 = unlimited.
func (b *BudgetTracker) HardTurnLimit() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return hardTurnLimitLocked(b.limits)
}

func hardTurnLimitLocked(limits BudgetLimits) int {
	if limits.TurnBudget <= 0 {
		return 0
	}
	return limits.TurnBudget + limits.WrapupReserveTurns
}

// RemainingTokens returns ordinary tokens left, or -1 when unlimited.
func (b *BudgetTracker) RemainingTokens() int64 {
	if b == nil {
		return -1
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limits.TokenBudget <= 0 {
		return -1
	}
	return b.limits.TokenBudget - b.spent.Tokens
}

// RemainingTurns returns ordinary turns left, or -1 when unlimited.
func (b *BudgetTracker) RemainingTurns() int {
	if b == nil {
		return -1
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limits.TurnBudget <= 0 {
		return -1
	}
	return b.limits.TurnBudget - b.spent.Turns
}

// NormalExhausted reports whether ordinary budget is used up (wrap-up reserve
// may still remain).
func (b *BudgetTracker) NormalExhausted() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limits.TokenBudget > 0 && b.spent.Tokens >= b.limits.TokenBudget {
		return true
	}
	if b.limits.TurnBudget > 0 && b.spent.Turns >= b.limits.TurnBudget {
		return true
	}
	return false
}

// HardExhausted reports whether even the wrap-up reserve is used up. Once true,
// no further planner round (including the final wrap-up round) may start.
func (b *BudgetTracker) HardExhausted() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limits.TokenBudget > 0 && b.spent.Tokens >= hardTokenLimitLocked(b.limits) {
		return true
	}
	if b.limits.TurnBudget > 0 && b.spent.Turns >= hardTurnLimitLocked(b.limits) {
		return true
	}
	return false
}

// CanStartPlannerRound admits a round only when ordinary remaining budget covers
// the planner estimate plus the next worker estimate (reserve stays untouched),
// and at least one ordinary turn remains.
func (b *BudgetTracker) CanStartPlannerRound(plannerEstimate, nextWorkerEstimate int64) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limits.TokenBudget > 0 {
		remaining := b.limits.TokenBudget - b.spent.Tokens
		if remaining < plannerEstimate+nextWorkerEstimate {
			return false
		}
	}
	if b.limits.TurnBudget > 0 {
		remaining := b.limits.TurnBudget - b.spent.Turns
		if remaining < 1+b.limits.WrapupReserveTurns {
			return false
		}
	}
	return true
}

// CanStartWorker admits a worker run only when ordinary remaining budget covers
// its estimate and keeps the wrap-up reserve intact.
func (b *BudgetTracker) CanStartWorker(workerEstimate int64) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limits.TokenBudget > 0 {
		remaining := b.limits.TokenBudget - b.spent.Tokens
		if remaining < workerEstimate {
			return false
		}
	}
	if b.limits.TurnBudget > 0 {
		remaining := b.limits.TurnBudget - b.spent.Turns
		if remaining < 1+b.limits.WrapupReserveTurns {
			return false
		}
	}
	return true
}

// ClampMaxTurns folds the tracker's remaining turn budget into an agent's own
// configured MaxTurns (0 = unlimited). Reserve turns remain available so the
// SDK's wrap-up can run before the hard limit is exceeded.
func (b *BudgetTracker) ClampMaxTurns(maxTurns int) int {
	if b == nil {
		return maxTurns
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limits.TurnBudget <= 0 {
		return maxTurns
	}
	remaining := hardTurnLimitLocked(b.limits) - b.spent.Turns
	if remaining < 1 {
		remaining = 1
	}
	if maxTurns <= 0 || remaining < maxTurns {
		return remaining
	}
	return maxTurns
}

// ChildLimits computes a per-intent limit from its own configured limit and the
// parent task's remaining budget minus the parent wrap-up reserve.
func (b *BudgetTracker) ChildLimits(own BudgetLimits) BudgetLimits {
	own = normalizeBudgetLimits(own)
	if b == nil {
		return own
	}
	b.mu.Lock()
	remainingTokens := int64(-1)
	if b.limits.TokenBudget > 0 {
		remainingTokens = b.limits.TokenBudget - b.spent.Tokens - b.limits.WrapupReserveTokens
		if remainingTokens < 0 {
			remainingTokens = 0
		}
	}
	remainingTurns := -1
	if b.limits.TurnBudget > 0 {
		remainingTurns = b.limits.TurnBudget - b.spent.Turns - b.limits.WrapupReserveTurns
		if remainingTurns < 0 {
			remainingTurns = 0
		}
	}
	b.mu.Unlock()
	if remainingTokens >= 0 && (own.TokenBudget <= 0 || remainingTokens < own.TokenBudget) {
		own.TokenBudget = remainingTokens
	}
	if remainingTurns >= 0 && (own.TurnBudget <= 0 || remainingTurns < own.TurnBudget) {
		own.TurnBudget = remainingTurns
	}
	return own
}

// EffectiveIntentLimits is the package-level form of BudgetTracker.ChildLimits.
func EffectiveIntentLimits(parent *BudgetTracker, own BudgetLimits) BudgetLimits {
	if parent == nil {
		return normalizeBudgetLimits(own)
	}
	return parent.ChildLimits(own)
}

type budgetContextKey struct{}
type runModeContextKey struct{}

// WithBudgetTracker attaches a task budget tracker to a run context.
func WithBudgetTracker(ctx context.Context, tracker *BudgetTracker) context.Context {
	if tracker == nil {
		return ctx
	}
	return context.WithValue(ctx, budgetContextKey{}, tracker)
}

// BudgetTrackerFrom reads the budget tracker attached to ctx (nil when absent).
func BudgetTrackerFrom(ctx context.Context) *BudgetTracker {
	if ctx == nil {
		return nil
	}
	if v, ok := ctx.Value(budgetContextKey{}).(*BudgetTracker); ok {
		return v
	}
	return nil
}

// BudgetFromContext is an alias for BudgetTrackerFrom.
func BudgetFromContext(ctx context.Context) *BudgetTracker {
	return BudgetTrackerFrom(ctx)
}

// RunMode carries per-task prompt behavior such as quiet mode.
type RunMode struct {
	Quiet bool
}

// WithRunMode attaches run-mode flags to a run context.
func WithRunMode(ctx context.Context, mode RunMode) context.Context {
	return context.WithValue(ctx, runModeContextKey{}, mode)
}

// RunModeFrom reads the run-mode flags attached to ctx.
func RunModeFrom(ctx context.Context) RunMode {
	if ctx == nil {
		return RunMode{}
	}
	if v, ok := ctx.Value(runModeContextKey{}).(RunMode); ok {
		return v
	}
	return RunMode{}
}
