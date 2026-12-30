package db

import (
	"database/sql"
	"strconv"
	"testing"
	"time"
)

func TestLeaseClaimHeartbeatFencingAndExpiry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("lease test", "durable fenced intent claims")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "probe endpoints"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	lease, ok, err := store.ClaimIntentLease(intentID, "work#1")
	if err != nil || !ok || lease == nil {
		t.Fatalf("claim lease: lease=%+v ok=%v err=%v", lease, ok, err)
	}
	if lease.Owner == "" {
		t.Fatal("claim lease has empty fencing owner")
	}
	if ttl := time.Until(lease.ExpiresAt); ttl < 80*time.Second || ttl > 95*time.Second {
		t.Fatalf("lease ttl=%v, want ~90s", ttl)
	}

	if _, err := d.Exec(`UPDATE exploration_nodes SET claim_expires_at=now()+interval '1 second' WHERE id=$1`, intentID); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.HeartbeatIntentLease(intentID, "wrong-owner"); err != nil || ok {
		t.Fatalf("heartbeat with wrong owner: ok=%v err=%v", ok, err)
	}
	if ok, err := store.HeartbeatIntentLease(intentID, lease.Owner); err != nil || !ok {
		t.Fatalf("heartbeat with owner: ok=%v err=%v", ok, err)
	}
	var storedOwner string
	var expires time.Time
	if err := d.QueryRow(`SELECT COALESCE(claim_owner,''), claim_expires_at FROM exploration_nodes WHERE id=$1`, intentID).Scan(&storedOwner, &expires); err != nil {
		t.Fatal(err)
	}
	if storedOwner != lease.Owner || time.Until(expires) < 80*time.Second {
		t.Fatalf("heartbeat did not extend lease: owner=%q expires=%v", storedOwner, expires)
	}

	// Startup reset must not blindly reopen active, unexpired claims.
	reopened, err := store.ResetRunningIntents()
	if err != nil || reopened != 0 {
		t.Fatalf("ResetRunningIntents active lease: reopened=%d err=%v", reopened, err)
	}
	if changed, err := store.CompareAndSetIntentStateFenced(intentID, "running", "done", "wrong-owner"); err != nil || changed {
		t.Fatalf("fenced write with wrong owner: changed=%v err=%v", changed, err)
	}

	// Expire the lease -> it reopens -> old fence token cannot overwrite new claim.
	if _, err := d.Exec(`UPDATE exploration_nodes SET claim_expires_at=now()-interval '1 second' WHERE id=$1`, intentID); err != nil {
		t.Fatal(err)
	}
	reopened, err = store.ReopenExpiredIntentLeases()
	if err != nil || reopened != 1 {
		t.Fatalf("ReopenExpiredIntentLeases: reopened=%d err=%v", reopened, err)
	}
	var state string
	var claimOwner sql.NullString
	if err := d.QueryRow(`SELECT state, claim_owner FROM exploration_nodes WHERE id=$1`, intentID).Scan(&state, &claimOwner); err != nil {
		t.Fatal(err)
	}
	if state != "open" || claimOwner.Valid {
		t.Fatalf("expired lease reopened as state=%q claim_owner=%v", state, claimOwner)
	}
	fresh, ok, err := store.ClaimIntentLease(intentID, "work#2")
	if err != nil || !ok || fresh == nil {
		t.Fatalf("re-claim after expiry: lease=%+v ok=%v err=%v", fresh, ok, err)
	}
	if changed, err := store.CompareAndSetIntentStateFenced(intentID, "running", "done", lease.Owner); err != nil || changed {
		t.Fatalf("stale fenced write should fail: changed=%v err=%v", changed, err)
	}
	if changed, err := store.CompareAndSetIntentStateFenced(intentID, "running", "done", fresh.Owner); err != nil || !changed {
		t.Fatalf("current fenced write should win: changed=%v err=%v", changed, err)
	}
	if err := d.QueryRow(`SELECT state, claim_owner FROM exploration_nodes WHERE id=$1`, intentID).Scan(&state, &claimOwner); err != nil {
		t.Fatal(err)
	}
	if state != "done" || claimOwner.Valid {
		t.Fatalf("final fenced state=%q claim_owner=%v, want done/cleared", state, claimOwner)
	}
}

func TestPauseClockFreezesDeadlineAndCreditsOnResume(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("pause clock", "freeze the deadline while paused", nil, 120, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	if _, err := d.StampFirstRun(task.ID, 120); err != nil {
		t.Fatal(err)
	}
	before, err := d.GetTask(task.ID)
	if err != nil || before.DeadlineAt == nil {
		t.Fatalf("before pause deadline=%v err=%v", before, err)
	}
	if err := d.PauseTaskClock(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET paused_at=now()-interval '30 seconds' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	paused, err := d.GetTask(task.ID)
	if err != nil || paused.PausedAt == nil {
		t.Fatalf("paused task=%+v err=%v", paused, err)
	}
	if err := d.PauseTaskClock(task.ID); err != nil { // repeated pause keeps original timestamp
		t.Fatal(err)
	}
	again, err := d.GetTask(task.ID)
	if err != nil || again.PausedAt == nil || !again.PausedAt.Equal(*paused.PausedAt) {
		t.Fatalf("repeated pause moved paused_at: first=%v second=%v err=%v", paused.PausedAt, again.PausedAt, err)
	}

	credited, deadline, err := d.ResumeTaskClock(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if credited < 29*time.Second || credited > 35*time.Second {
		t.Fatalf("credited duration=%v, want ~30s", credited)
	}
	if deadline == nil {
		t.Fatal("resume did not return the credited deadline")
	}
	delta := deadline.Sub(*before.DeadlineAt)
	if delta < 29*time.Second || delta > 35*time.Second {
		t.Fatalf("deadline extended by %v, want ~30s", delta)
	}
	after, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.PausedAt != nil {
		t.Fatalf("paused_at not cleared after resume: %v", after.PausedAt)
	}
	if after.PausedTotalSeconds < 29 || after.PausedTotalSeconds > 35 {
		t.Fatalf("paused_total_seconds=%d, want ~30", after.PausedTotalSeconds)
	}
	if after.DeadlineAt == nil || !after.DeadlineAt.Equal(*deadline) {
		t.Fatalf("task deadline=%v, resume returned %v", after.DeadlineAt, deadline)
	}
}

func TestBudgetUsageRestoresFromLLMUsageAndSettings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("budget restore", "restore spend from llm_usage", TaskCreateOptions{
		TokenBudget: 10000, TurnBudget: 25, IntentTokenBudget: 2000, IntentTurnBudget: 5,
		WrapupReserveTokens: 1000, WrapupReserveTurns: 2, QuietMode: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)

	settings, err := d.TaskBudgetSettings(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if settings.TokenBudget != 10000 || settings.TurnBudget != 25 || settings.IntentTokenBudget != 2000 ||
		settings.IntentTurnBudget != 5 || settings.WrapupReserveTokens != 1000 || settings.WrapupReserveTurns != 2 || !settings.QuietMode {
		t.Fatalf("settings=%+v", settings)
	}
	for _, row := range []LLMUsage{
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "planner", Model: "m", InputTokens: 100, OutputTokens: 20, CacheRead: 5, CacheWrite: 3, Status: "ok"},
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "worker", Model: "m", InputTokens: 200, OutputTokens: 50, Status: "ok"},
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "judge", Model: "m", InputTokens: 10, OutputTokens: 2, Status: "error"},
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "compactor", Model: "m", InputTokens: 30, OutputTokens: 4, Status: "ok"},
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "chat", Model: "m", InputTokens: 1000, OutputTokens: 1000, Status: "ok"},
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "goals", Model: "m", InputTokens: 900, OutputTokens: 900, Status: "ok"},
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "btw", Model: "m", InputTokens: 800, OutputTokens: 800, Status: "ok"},
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "mainagent", Model: "m", InputTokens: 700, OutputTokens: 700, Status: "ok"},
	} {
		if err := d.InsertLLMUsage(&row); err != nil {
			t.Fatal(err)
		}
	}
	usage, err := d.TaskBudgetUsage(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.Tokens != 424 || usage.Turns != 4 {
		t.Fatalf("restored usage=%+v, want tokens=424 turns=4", usage)
	}
	store := d.Exploration(task.ExplorationID)
	if allowed, err := store.TaskAllowsAutomaticRevival(task.ID); err != nil || !allowed {
		t.Fatalf("revival before limits: allowed=%v err=%v", allowed, err)
	}
	for _, row := range []LLMUsage{
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "worker", Model: "m", InputTokens: 10000, Status: "ok"},
		{TaskID: taskID, ExplorationID: task.ExplorationID, Worker: "worker", Model: "m", InputTokens: 600, Status: "ok"},
	} {
		if err := d.InsertLLMUsage(&row); err != nil {
			t.Fatal(err)
		}
	}
	if allowed, err := store.TaskAllowsAutomaticRevival(task.ID); err != nil || allowed {
		t.Fatalf("revival past hard token limit: allowed=%v err=%v", allowed, err)
	}
	if _, err := d.Exec(`UPDATE tasks SET status='timeout' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if allowed, err := store.TaskAllowsAutomaticRevival(task.ID); err != nil || allowed {
		t.Fatalf("revival of timed-out task: allowed=%v err=%v", allowed, err)
	}
}
