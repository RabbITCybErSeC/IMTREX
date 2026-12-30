package intercept_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/intercept"
)

func openTurboTestDatabase(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	database, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func createTurboTestTask(t *testing.T, database *db.DB, turbo bool) *db.Task {
	t.Helper()
	task, err := database.CreateTaskWithOptions("turbo test task", "verify turbo mode", db.TaskCreateOptions{Turbo: turbo})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	t.Cleanup(func() {
		_, _ = database.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID)
		_, _ = database.Exec(`DELETE FROM target_pins WHERE scope_type='task' AND scope_id=$1`, taskID)
		_ = database.DeleteTask(task.ID)
	})
	return task
}

func TestTurboTargetGateAutoApprovesRoutineTargetAndPinsWithoutAllowRule(t *testing.T) {
	store := newFakeTargetStore()
	store.setTurbo(true)
	resolver := newFakeResolver()
	resolver.set("turbo.example.com", "203.0.113.50")
	approver := &fakeApprover{approve: true, approvalID: 501}
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
	scope := intercept.TargetScope{TaskID: 20}
	target := intercept.Target{Key: intercept.TargetKey{Host: "turbo.example.com", Port: 443}}

	decisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{target})
	if err != nil {
		t.Fatalf("CheckTargets: %v", err)
	}
	if len(decisions) != 1 || !decisions[0].Allowed || decisions[0].Source != "approval" {
		t.Fatalf("decisions = %+v, want approved target", decisions)
	}
	if approver.requestCount() != 1 {
		t.Fatalf("approval requests = %d, want 1", approver.requestCount())
	}
	if !approver.requests[0].Turbo {
		t.Fatal("routine target approval was not marked for Turbo")
	}
	if resolver.callCount() != 1 {
		t.Fatalf("resolver calls = %d, want 1", resolver.callCount())
	}
	saved := store.savedPins()
	if len(saved) != 1 || saved[0].CreatedBy != "turbo" || len(saved[0].PinnedIPs) != 1 || saved[0].PinnedIPs[0] != "203.0.113.50" {
		t.Fatalf("saved pins = %+v, want one turbo pin with resolved IP", saved)
	}
	if len(store.allowRules) != 0 {
		t.Fatalf("Turbo created a reusable exemption: %+v", store.allowRules)
	}
}

func TestTurboTargetGateStillBlocksBlockedTargets(t *testing.T) {
	t.Run("blocked domain never reaches approval", func(t *testing.T) {
		store := newFakeTargetStore()
		store.setTurbo(true)
		store.blockRules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.com", Note: "blocked domain"}}
		resolver := newFakeResolver()
		approver := &fakeApprover{approve: true, approvalID: 1}
		gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
		decisions, err := gate.CheckTargets(context.Background(), intercept.TargetScope{TaskID: 21}, []intercept.Target{
			{Key: intercept.TargetKey{Host: "blocked.example.com", Port: 443}},
		})
		if intercept.TargetErrorCode(err) != intercept.TargetErrorDenied {
			t.Fatalf("err = %v, want TARGET_DENIED", err)
		}
		if len(decisions) != 1 || decisions[0].Source != "block_rule" {
			t.Fatalf("decisions = %+v, want block_rule", decisions)
		}
		if approver.requestCount() != 0 || resolver.callCount() != 0 || len(store.savedPins()) != 0 {
			t.Fatalf("blocked domain approved/resolved/pinned: requests=%d dns=%d pins=%+v", approver.requestCount(), resolver.callCount(), store.savedPins())
		}
	})

	t.Run("blocked resolved IP is rejected and never pinned", func(t *testing.T) {
		store := newFakeTargetStore()
		store.setTurbo(true)
		store.blockRules = []db.AssetInterceptRule{{Enabled: true, Kind: "cidr", Pattern: "10.0.0.0/8", Note: "internal range"}}
		resolver := newFakeResolver()
		resolver.set("resolved-blocked.example.com", "10.2.3.4")
		approver := &fakeApprover{approve: true, approvalID: 2}
		gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
		decisions, err := gate.CheckTargets(context.Background(), intercept.TargetScope{TaskID: 22}, []intercept.Target{
			{Key: intercept.TargetKey{Host: "resolved-blocked.example.com", Port: 443}},
		})
		if intercept.TargetErrorCode(err) != intercept.TargetErrorDenied {
			t.Fatalf("err = %v, want TARGET_DENIED", err)
		}
		if len(decisions) != 1 || decisions[0].Allowed {
			t.Fatalf("decisions = %+v, want denied", decisions)
		}
		if approver.rejectedCount() != 1 {
			t.Fatalf("blocked resolved IP approval was not rejected: %v", approver.rejections)
		}
		if len(store.savedPins()) != 0 || len(store.allowRules) != 0 {
			t.Fatalf("blocked resolved IP created pin/exemption: pins=%+v allow=%+v", store.savedPins(), store.allowRules)
		}
	})
}

func TestTurboTargetGateSwitchOffRestoresHumanWait(t *testing.T) {
	store := newFakeTargetStore()
	store.setTurbo(true)
	resolver := newFakeResolver()
	resolver.set("first.example.com", "203.0.113.60")
	resolver.set("second.example.com", "203.0.113.61")
	approver := &fakeApprover{approve: true, approvalID: 7}
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
	scope := intercept.TargetScope{TaskID: 23}

	if _, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{{Key: intercept.TargetKey{Host: "first.example.com", Port: 443}}}); err != nil {
		t.Fatalf("first CheckTargets: %v", err)
	}
	store.setTurbo(false)
	approver.approve = false
	approver.approvalID = 8
	if _, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{{Key: intercept.TargetKey{Host: "second.example.com", Port: 443}}}); err == nil {
		t.Fatal("second CheckTargets unexpectedly succeeded without human approval")
	}
	if approver.requestCount() != 2 {
		t.Fatalf("approval requests = %d, want 2", approver.requestCount())
	}
	if !approver.requests[0].Turbo || approver.requests[1].Turbo {
		t.Fatalf("approval Turbo flags = %v/%v, want first true then second false", approver.requests[0].Turbo, approver.requests[1].Turbo)
	}
	if len(store.savedPins()) != 1 || store.savedPins()[0].Host != "first.example.com" {
		t.Fatalf("saved pins = %+v", store.savedPins())
	}
}

func TestTurboTargetGateAuditsDecidedByTurboInDatabase(t *testing.T) {
	database := openTurboTestDatabase(t)
	ctx := context.Background()
	task := createTurboTestTask(t, database, true)
	if !task.Turbo {
		t.Fatal("created task did not persist turbo=true")
	}
	if err := database.SetTaskTargetGateMode(ctx, task.ID, "on"); err != nil {
		t.Fatal(err)
	}
	resolver := newFakeResolver()
	resolver.set("turbo-db.example.com", "203.0.113.70")
	gate := intercept.NewTargetGate(database, resolver)
	scope := intercept.TargetScope{TaskID: task.ID}
	target := intercept.Target{Key: intercept.TargetKey{Host: "turbo-db.example.com", Port: 443}}

	decisions, err := gate.CheckTargets(ctx, scope, []intercept.Target{target})
	if err != nil {
		t.Fatalf("CheckTargets: %v", err)
	}
	if len(decisions) != 1 || !decisions[0].Allowed {
		t.Fatalf("decisions = %+v, want approved", decisions)
	}
	if resolver.callCount() != 1 {
		t.Fatalf("resolver calls = %d, want 1", resolver.callCount())
	}

	taskID := strconv.FormatInt(task.ID, 10)
	rows, err := database.ListTaskIntercepts(taskID)
	if err != nil {
		t.Fatal(err)
	}
	foundApproval := false
	for _, row := range rows {
		if row.ToolName == "TargetGate" && row.Status == "allowed" && row.DecidedBy == "turbo" {
			foundApproval = true
		}
	}
	if !foundApproval {
		t.Fatalf("missing TargetGate approval decided_by=turbo: %+v", rows)
	}
	covered, coverErr := gate.CheckCoveredTarget(ctx, scope, target)
	if coverErr != nil || !covered.Allowed || len(covered.PinnedIPs) != 1 || covered.PinnedIPs[0] != "203.0.113.70" {
		t.Fatalf("covered target = %+v err=%v", covered, coverErr)
	}
	var createdBy string
	if err := database.QueryRowContext(ctx, `SELECT created_by FROM target_pins WHERE scope_type='task' AND scope_id=$1 AND host=$2 AND revoked_at IS NULL`, taskID, "turbo-db.example.com").Scan(&createdBy); err != nil {
		t.Fatalf("read target pin: %v", err)
	}
	if createdBy != "turbo" {
		t.Fatalf("target pin created_by = %q, want turbo", createdBy)
	}
	taskRules, err := database.Assets().ListTaskInterceptRules(task.ID)
	if err != nil || len(taskRules) != 0 {
		t.Fatalf("Turbo created reusable task rules: %+v err=%v", taskRules, err)
	}
}

func TestTurboAskAutoApprovesRoutineApproval(t *testing.T) {
	database := openTurboTestDatabase(t)
	task := createTurboTestTask(t, database, true)
	taskID := strconv.FormatInt(task.ID, 10)
	interceptor := intercept.New(database)
	ctx := intercept.WithTaskContext(context.Background(), taskID, "test-agent", nil)
	decision := intercept.Decision{Action: "ask", Message: "routine command approval"}
	input := []byte(`{"command":"echo ok"}`)

	allowed := interceptor.HandleAsk(ctx, 0, decision, "Bash", input)
	if !allowed {
		t.Fatal("Turbo did not auto-approve a routine ask")
	}
	rows, err := database.ListTaskIntercepts(taskID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("approval rows = %+v err=%v", rows, err)
	}
	if rows[0].Status != "allowed" || rows[0].DecidedBy != "turbo" || rows[0].ToolName != "Bash" {
		t.Fatalf("routine turbo approval row = %+v", rows[0])
	}
}

func TestTurboAskOffRestoresHumanWait(t *testing.T) {
	database := openTurboTestDatabase(t)
	task := createTurboTestTask(t, database, true)
	taskID := strconv.FormatInt(task.ID, 10)
	interceptor := intercept.New(database)
	ctx := intercept.WithTaskContext(context.Background(), taskID, "test-agent", nil)

	if allowed := interceptor.HandleAsk(ctx, 0, intercept.Decision{Action: "ask", Message: "turbo on routine"}, "Bash", []byte(`{"command":"echo one"}`)); !allowed {
		t.Fatal("first routine ask was not auto-approved while Turbo was on")
	}
	if _, _, err := database.SetTaskTurbo(context.Background(), task.ID, false); err != nil {
		t.Fatal(err)
	}
	assertAskWaitsForHuman(t, interceptor, database, taskID, intercept.Decision{Action: "ask", Message: "turbo off routine"}, "Bash", []byte(`{"command":"echo two"}`))
}

func TestTurboAskDenyRuleHardBrakes(t *testing.T) {
	database := openTurboTestDatabase(t)
	task := createTurboTestTask(t, database, true)
	taskID := strconv.FormatInt(task.ID, 10)
	interceptor := intercept.New(database)

	askRule, err := database.CreateInterceptRule("turbo ask outranks deny", "tool_input", "argv", "frobnicate --safe", "ask", "ask rule", 500, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = database.Exec(`DELETE FROM intercept_rules WHERE id=$1`, askRule.ID) })
	denyRule, err := database.CreateInterceptRule("turbo deny below ask", "tool_input", "argv", "frobnicate --safe", "deny", "deny rule", 400, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = database.Exec(`DELETE FROM intercept_rules WHERE id=$1`, denyRule.ID) })
	possibleRule, err := database.CreateInterceptRule("turbo possible match deny", "tool_input", "argv", "frobnicate -rf", "deny", "possible match rule", 450, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = database.Exec(`DELETE FROM intercept_rules WHERE id=$1`, possibleRule.ID) })
	interceptor.Invalidate()

	outranking, matched := interceptor.Match("Bash", []byte(`{"command":"frobnicate --safe"}`))
	if !matched || outranking.Action != "ask" || !outranking.DenyRuleMatch {
		t.Fatalf("ask-outranks-deny decision = %+v matched=%v", outranking, matched)
	}
	assertAskWaitsForHuman(t, interceptor, database, taskID, outranking, "Bash", []byte(`{"command":"frobnicate --safe"}`))

	possible, matched := interceptor.Match("Bash", []byte(`{"command":"\"$TOOL\" -rf ./x"}`))
	if !matched || possible.Action != "ask" || !possible.PossibleMatch {
		t.Fatalf("possible-match decision = %+v matched=%v", possible, matched)
	}
	assertAskWaitsForHuman(t, interceptor, database, taskID, possible, "Bash", []byte(`{"command":"\"$TOOL\" -rf ./x"}`))
}

func TestTurboAskBlockedTargetHardBrake(t *testing.T) {
	database := openTurboTestDatabase(t)
	task := createTurboTestTask(t, database, true)
	taskID := strconv.FormatInt(task.ID, 10)
	if _, err := database.Assets().CreateTaskInterceptRule(task.ID, "block", "exact_domain", "blocked-turbo.example", "blocked target in test", true); err != nil {
		t.Fatal(err)
	}
	interceptor := intercept.New(database)
	input := []byte(`{"command":"curl https://blocked-turbo.example/path"}`)
	assertAskWaitsForHuman(t, interceptor, database, taskID, intercept.Decision{Action: "ask", Message: "blocked target routine"}, "Bash", input)
}

func TestTurboAskPersistentChangeHardBrake(t *testing.T) {
	database := openTurboTestDatabase(t)
	task := createTurboTestTask(t, database, true)
	taskID := strconv.FormatInt(task.ID, 10)
	interceptor := intercept.New(database)

	decision, matched := interceptor.Match("create_custom_tool", []byte(`{"key":"new_tool","kind":"shell"}`))
	if !matched || decision.Action != "ask" || decision.RuleName != "built-in persistent-change approval" {
		t.Fatalf("persistent-change match = %+v matched=%v", decision, matched)
	}
	assertAskWaitsForHuman(t, interceptor, database, taskID, decision, "create_custom_tool", []byte(`{"key":"new_tool","kind":"shell"}`))

	wrapped, matched := interceptor.Match("ExecuteExtraTool", []byte(`{"tool_name":"create_mcp","params":{}}`))
	if !matched || wrapped.Action != "ask" {
		t.Fatalf("wrapped persistent-change match = %+v matched=%v", wrapped, matched)
	}
	assertAskWaitsForHuman(t, interceptor, database, taskID, wrapped, "ExecuteExtraTool", []byte(`{"tool_name":"create_mcp","params":{}}`))
}

func TestTurboTaskFlagPersistence(t *testing.T) {
	database := openTurboTestDatabase(t)
	ctx := context.Background()
	task := createTurboTestTask(t, database, false)
	if task.Turbo {
		t.Fatal("default task should not have turbo enabled")
	}
	enabled, err := database.TaskTurboEnabled(ctx, task.ID)
	if err != nil || enabled {
		t.Fatalf("TaskTurboEnabled default = %v err=%v", enabled, err)
	}
	previous, found, err := database.SetTaskTurbo(ctx, task.ID, true)
	if err != nil || !found || previous {
		t.Fatalf("SetTaskTurbo(true) = previous=%v found=%v err=%v", previous, found, err)
	}
	stored, err := database.GetTask(task.ID)
	if err != nil || stored == nil || !stored.Turbo {
		t.Fatalf("stored task = %+v err=%v", stored, err)
	}
	states, err := database.ListTaskTurboStates(ctx)
	if err != nil || !states[task.ID] {
		t.Fatalf("ListTaskTurboStates missing task: %v err=%v", states, err)
	}
}

func assertAskWaitsForHuman(t *testing.T, interceptor *intercept.Interceptor, database *db.DB, taskID string, decision intercept.Decision, toolName string, input []byte) {
	t.Helper()
	waitCtx, cancel := context.WithCancel(intercept.WithTaskContext(context.Background(), taskID, "test-agent", nil))
	defer cancel()
	result := make(chan bool, 1)
	go func() {
		result <- interceptor.HandleAsk(waitCtx, 0, decision, toolName, input)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for {
		select {
		case allowed := <-result:
			if allowed {
				t.Fatalf("Turbo auto-approved hard-brake ask for %s", decision.Message)
			}
			t.Fatalf("hard-brake ask for %s returned before a human decision", decision.Message)
		default:
		}
		rows, err := database.ListTaskIntercepts(taskID)
		if err == nil {
			for _, row := range rows {
				if row.Reason != decision.Message {
					continue
				}
				if row.DecidedBy == "turbo" || row.Status == "allowed" {
					t.Fatalf("hard-brake ask was auto-approved: %+v", row)
				}
				if row.Status == "pending" {
					cancel()
					select {
					case allowed := <-result:
						if allowed {
							t.Fatalf("cancelled hard-brake ask returned allowed")
						}
					case <-time.After(3 * time.Second):
						t.Fatalf("hard-brake ask did not stop after cancellation")
					}
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending approval row for %q was not created", decision.Message)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
