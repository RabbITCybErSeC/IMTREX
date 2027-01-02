package db

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func setIntentLeaseExpiry(t *testing.T, exploration *ExplorationStore, id string, expiresAt time.Time) {
	t.Helper()
	err := exploration.store.withTransaction("test set intent lease expiry", func(txApp core.App) error {
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp}",
			dbxParams("id", id, "exp", exploration.explorationID),
		)
		if err != nil {
			return err
		}
		record.Set("claim_expires_at", formatPBTime(expiresAt))
		return txApp.Save(record)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func dbxParams(pairs ...string) dbx.Params {
	params := make(dbx.Params, len(pairs)/2)
	for index := 0; index+1 < len(pairs); index += 2 {
		params[pairs[index]] = pairs[index+1]
	}
	return params
}

func TestIntentLeaseClaimHeartbeatFencingAndExpiry(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("lease test", "durable fenced intent claims")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "probe endpoints")

	lease, claimed, err := exploration.ClaimIntentLease(intentID, "work#1")
	if err != nil || !claimed || lease == nil {
		t.Fatalf("claim lease: lease=%+v claimed=%v err=%v", lease, claimed, err)
	}
	if lease.Owner == "" {
		t.Fatal("claim lease has empty fencing owner")
	}
	if ttl := time.Until(lease.ExpiresAt); ttl < 80*time.Second || ttl > 95*time.Second {
		t.Fatalf("lease ttl=%v, want ~90s", ttl)
	}
	setIntentLeaseExpiry(t, exploration, intentID, time.Now().UTC().Add(time.Second))
	if updated, err := exploration.HeartbeatIntentLease(intentID, "wrong-owner"); err != nil || updated {
		t.Fatalf("heartbeat wrong owner: updated=%v err=%v", updated, err)
	}
	if updated, err := exploration.HeartbeatIntentLease(intentID, lease.Owner); err != nil || !updated {
		t.Fatalf("heartbeat owner: updated=%v err=%v", updated, err)
	}
	var storedOwner, expiresRaw string
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(claim_owner, ''), COALESCE(claim_expires_at, '') FROM exploration_nodes WHERE id = {:id}`,
	).Bind(dbx.Params{"id": intentID}).Row(&storedOwner, &expiresRaw); err != nil {
		t.Fatal(err)
	}
	if storedOwner != lease.Owner || time.Until(parsePBTime(expiresRaw)) < 80*time.Second {
		t.Fatalf("heartbeat did not extend lease: owner=%q expires=%q", storedOwner, expiresRaw)
	}
	if reopened, err := exploration.ResetRunningIntents(); err != nil || reopened != 0 {
		t.Fatalf("ResetRunningIntents active lease: reopened=%d err=%v", reopened, err)
	}
	if changed, err := exploration.CompareAndSetIntentStateFenced(intentID, "running", "done", "wrong-owner"); err != nil || changed {
		t.Fatalf("fenced write wrong owner: changed=%v err=%v", changed, err)
	}
	setIntentLeaseExpiry(t, exploration, intentID, time.Now().UTC().Add(-time.Second))
	reopened, err := exploration.ReopenExpiredIntentLeases()
	if err != nil || reopened != 1 {
		t.Fatalf("ReopenExpiredIntentLeases: reopened=%d err=%v", reopened, err)
	}
	var state, claimOwner string
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT state, COALESCE(claim_owner, '') FROM exploration_nodes WHERE id = {:id}`,
	).Bind(dbx.Params{"id": intentID}).Row(&state, &claimOwner); err != nil {
		t.Fatal(err)
	}
	if state != "open" || claimOwner != "" {
		t.Fatalf("expired lease reopened as state=%q claim_owner=%q", state, claimOwner)
	}
	fresh, claimed, err := exploration.ClaimIntentLease(intentID, "work#2")
	if err != nil || !claimed || fresh == nil {
		t.Fatalf("re-claim after expiry: lease=%+v claimed=%v err=%v", fresh, claimed, err)
	}
	if changed, err := exploration.CompareAndSetIntentStateFenced(intentID, "running", "done", lease.Owner); err != nil || changed {
		t.Fatalf("stale fenced write should fail: changed=%v err=%v", changed, err)
	}
	if changed, err := exploration.CompareAndSetIntentStateFenced(intentID, "running", "done", fresh.Owner); err != nil || !changed {
		t.Fatalf("current fenced write should win: changed=%v err=%v", changed, err)
	}
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT state, COALESCE(claim_owner, '') FROM exploration_nodes WHERE id = {:id}`,
	).Bind(dbx.Params{"id": intentID}).Row(&state, &claimOwner); err != nil {
		t.Fatal(err)
	}
	if state != "done" || claimOwner != "" {
		t.Fatalf("final fenced state=%q claim_owner=%q, want done/cleared", state, claimOwner)
	}
}

func TestIntentLeaseConcurrentClaimStress(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("lease stress", "20 workers race to claim one intent")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "contended work")

	const contenders = 20
	var winners atomic.Int32
	var waitGroup sync.WaitGroup
	start := make(chan struct{})
	errorsCh := make(chan error, contenders)
	ownerCh := make(chan string, contenders)
	for index := 0; index < contenders; index++ {
		workerName := fmt.Sprintf("work#%d", index)
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			<-start
			lease, claimed, err := exploration.ClaimIntentLease(intentID, workerName)
			if err != nil {
				errorsCh <- err
				return
			}
			if claimed && lease != nil {
				winners.Add(1)
				ownerCh <- lease.Owner
			}
		}()
	}
	close(start)
	waitGroup.Wait()
	close(errorsCh)
	close(ownerCh)
	for claimErr := range errorsCh {
		t.Errorf("claim error: %v", claimErr)
		if strings.Contains(strings.ToUpper(claimErr.Error()), "SQLITE_BUSY") ||
			strings.Contains(claimErr.Error(), "database is locked") {
			t.Errorf("unhandled busy error: %v", claimErr)
		}
	}
	if got := winners.Load(); got != 1 {
		t.Fatalf("double-claim detected: winners=%d, want 1", got)
	}
	var winner string
	for owner := range ownerCh {
		winner = owner
	}
	var state, owner, claimOwner string
	var runningCount int
	if err := store.NonconcurrentDB().NewQuery(`
SELECT COUNT(*), COALESCE(MAX(state), ''), COALESCE(MAX(owner), ''), COALESCE(MAX(claim_owner), '')
FROM exploration_nodes WHERE exploration_id = {:exp} AND kind = 'intent' AND state = 'running'`,
	).Bind(dbx.Params{"exp": expID}).Row(&runningCount, &state, &owner, &claimOwner); err != nil {
		t.Fatal(err)
	}
	if runningCount != 1 || state != "running" || claimOwner != winner || owner == "" {
		t.Fatalf("winner state mismatch: count=%d state=%q owner=%q claimOwner=%q winner=%q",
			runningCount, state, owner, claimOwner, winner)
	}
}

func TestIntentLeaseCompareAndSetSingleWinner(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("intent CAS", "only one controller wins")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "controlled")
	if claimed, err := exploration.ClaimIntent(intentID, "worker"); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	const contenders = 12
	var winners atomic.Int32
	var waitGroup sync.WaitGroup
	start := make(chan struct{})
	for index := 0; index < contenders; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			<-start
			changed, transitionErr := exploration.CompareAndSetIntentState(intentID, "running", "paused")
			if transitionErr != nil {
				t.Errorf("transition: %v", transitionErr)
				return
			}
			if changed {
				winners.Add(1)
			}
		}()
	}
	close(start)
	waitGroup.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("CAS winners=%d, want 1", got)
	}
	node, err := exploration.GetNode(intentID)
	if err != nil || node == nil || node.State != "paused" {
		t.Fatalf("node=%+v err=%v, want paused", node, err)
	}
}

func TestIntentLeaseReopenCounterLogging(t *testing.T) {
	store := OpenTest(t)
	var logMutex sync.Mutex
	var logs []string
	store.logger = func(format string, args ...any) {
		logMutex.Lock()
		defer logMutex.Unlock()
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	expID, err := store.CreateExploration("reopen log", "log reopen counters")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "expired")
	if _, claimed, err := exploration.ClaimIntentLease(intentID, "work#1"); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	setIntentLeaseExpiry(t, exploration, intentID, time.Now().UTC().Add(-time.Second))
	if reopened, err := exploration.ReopenExpiredIntentLeases(); err != nil || reopened != 1 {
		t.Fatalf("reopen: reopened=%d err=%v", reopened, err)
	}
	logMutex.Lock()
	joined := strings.Join(logs, "\n")
	logMutex.Unlock()
	if !strings.Contains(joined, "reopened expired intent leases") || !strings.Contains(joined, "count=1") {
		t.Fatalf("missing reopen counter log: %q", joined)
	}
}

func TestIntentLeaseDiscardOpenIntent(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("admission", "discard open intent")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "discard me")
	if _, err := exploration.AppendActivity(Activity{NodeID: &intentID, Worker: "planner", Kind: "text", Summary: "work"}); err != nil {
		t.Fatal(err)
	}
	if err := exploration.DiscardOpenIntent(intentID); err != nil {
		t.Fatal(err)
	}
	node, err := exploration.GetNode(intentID)
	if err != nil || node != nil {
		t.Fatalf("discarded intent still present: %+v err=%v", node, err)
	}
	var activityCount int
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM activity WHERE exploration_id = {:exp} AND node_id = {:node}`,
	).Bind(dbx.Params{"exp": expID, "node": intentID}).Row(&activityCount); err != nil {
		t.Fatal(err)
	}
	if activityCount != 0 {
		t.Fatalf("discarded intent kept %d activities", activityCount)
	}
	if err := exploration.DiscardOpenIntent(intentID); err == nil {
		t.Fatal("second discard unexpectedly succeeded")
	}
	taskID := createTestTask(t, store, "budget task", expID)
	updateTask := func(values map[string]any) {
		t.Helper()
		err := store.withTransaction("test update task", func(txApp core.App) error {
			record, err := txApp.FindRecordById("tasks", taskID)
			if err != nil {
				return err
			}
			for key, value := range values {
				record.Set(key, value)
			}
			return txApp.Save(record)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	updateTask(map[string]any{
		"token_budget": 10000, "turn_budget": 25, "intent_token_budget": 2000,
		"intent_turn_budget": 5, "wrapup_reserve_tokens": 1000, "wrapup_reserve_turns": 2,
	})
	for _, row := range []*LLMUsage{
		{TaskID: taskID, Worker: "planner", Model: "m", InputTokens: 100, OutputTokens: 20},
		{TaskID: taskID, Worker: "worker", Model: "m", InputTokens: 200, OutputTokens: 50},
		{TaskID: taskID, Worker: "judge", Model: "m", InputTokens: 10, OutputTokens: 2},
		{TaskID: taskID, Worker: "compactor", Model: "m", InputTokens: 30, OutputTokens: 4},
		{TaskID: taskID, Worker: "chat", Model: "m", InputTokens: 1000, OutputTokens: 1000},
	} {
		if err := store.InsertLLMUsage(row); err != nil {
			t.Fatal(err)
		}
	}
	if allowed, err := exploration.TaskAllowsAutomaticRevival(taskID); err != nil || !allowed {
		t.Fatalf("revival before limits = %v err=%v", allowed, err)
	}
	if err := store.InsertLLMUsage(&LLMUsage{TaskID: taskID, Worker: "worker", Model: "m", InputTokens: 10000}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertLLMUsage(&LLMUsage{TaskID: taskID, Worker: "worker", Model: "m", InputTokens: 600}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := exploration.TaskAllowsAutomaticRevival(taskID); err != nil || allowed {
		t.Fatalf("revival past token limit = %v err=%v", allowed, err)
	}
	updateTask(map[string]any{"status": "timeout"})
	if allowed, err := exploration.TaskAllowsAutomaticRevival(taskID); err != nil || allowed {
		t.Fatalf("revival of timed-out task = %v err=%v", allowed, err)
	}
}
