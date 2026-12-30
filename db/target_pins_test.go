package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestPinPersistenceAndGateState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	suffix := time.Now().UnixNano()
	scopeID := fmt.Sprintf("pin-test-%d", suffix)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM target_pins WHERE scope_type='task' AND scope_id=$1`, scopeID)
	})

	pin := TargetPin{
		ScopeType: "task", ScopeID: scopeID, TargetKey: "example.com:443",
		Host: "example.com", Port: 443, PinnedIPs: []string{"203.0.113.10"},
		NameOnlyEffective: false, CreatedBy: "operator",
	}
	saved, err := d.SaveTargetPin(ctx, pin)
	if err != nil {
		t.Fatalf("SaveTargetPin: %v", err)
	}
	if saved.ID <= 0 || len(saved.PinnedIPs) != 1 || saved.PinnedIPs[0] != "203.0.113.10" {
		t.Fatalf("saved pin = %+v", saved)
	}
	active, err := d.ListActiveTargetPins(ctx, "task", scopeID, "example.com")
	if err != nil || len(active) != 1 || active[0].ID != saved.ID {
		t.Fatalf("active pins = %+v, err=%v", active, err)
	}
	if anyPort, err := d.ListActiveTargetPins(ctx, "task", scopeID, "example.com"); err != nil || len(anyPort) != 1 {
		t.Fatalf("host lookup across ports = %+v, err=%v", anyPort, err)
	}
	if otherHost, err := d.ListActiveTargetPins(ctx, "task", scopeID, "other.example.com"); err != nil || len(otherHost) != 0 {
		t.Fatalf("other host pins = %+v, err=%v", otherHost, err)
	}

	pin.PinnedIPs = []string{"203.0.113.11", "203.0.113.12"}
	updated, err := d.SaveTargetPin(ctx, pin)
	if err != nil {
		t.Fatalf("update pin: %v", err)
	}
	if updated.ID != saved.ID || len(updated.PinnedIPs) != 2 {
		t.Fatalf("updated pin = %+v, want same id with 2 IPs", updated)
	}
	active, _ = d.ListActiveTargetPins(ctx, "task", scopeID, "")
	if len(active) != 1 || len(active[0].PinnedIPs) != 2 {
		t.Fatalf("active pins after update = %+v", active)
	}

	revoked, err := d.RevokeTargetPin(ctx, "task", scopeID, saved.ID)
	if err != nil || !revoked {
		t.Fatalf("RevokeTargetPin = %v, %v", revoked, err)
	}
	active, _ = d.ListActiveTargetPins(ctx, "task", scopeID, "")
	if len(active) != 0 {
		t.Fatalf("active pins after revoke = %+v", active)
	}
	all, err := d.ListTargetPins(ctx, "task", scopeID, true)
	if err != nil || len(all) != 1 || all[0].RevokedAt == nil {
		t.Fatalf("all pins after revoke = %+v, err=%v", all, err)
	}
	pin.PinnedIPs = []string{"203.0.113.20"}
	recreated, err := d.SaveTargetPin(ctx, pin)
	if err != nil {
		t.Fatalf("recreate pin: %v", err)
	}
	if recreated.ID == saved.ID {
		t.Fatalf("recreated pin reused revoked id %d", recreated.ID)
	}

	task, err := d.CreateTaskWithOptions("pin gate state", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	state, err := d.TaskTargetGateState(ctx, task.ID)
	if err != nil || state.Effective || state.Configured != nil {
		t.Fatalf("initial gate state = %+v, err=%v", state, err)
	}
	if err := d.Assets().AddAutoScope(task.ID, "root_domain", "example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	enabled, err := d.TaskTargetGateEnabled(ctx, task.ID)
	if err != nil || !enabled {
		t.Fatalf("auto gate for scoped task = %v, %v; want true", enabled, err)
	}
	if grants, err := d.TaskScopeGrants(ctx, task.ID); err != nil || len(grants) != 0 {
		t.Fatalf("auto/agent scope must not grant egress: %+v err=%v", grants, err)
	}
	if _, err := d.Assets().AddAgentScope(task.ID, "root_domain", "manual.example", "operator scope", "manual"); err != nil {
		t.Fatal(err)
	}
	grants, err := d.TaskScopeGrants(ctx, task.ID)
	if err != nil || len(grants) != 1 || grants[0].Kind != "domain_suffix" || grants[0].Value != "manual.example" {
		t.Fatalf("manual scope grants = %+v, err=%v", grants, err)
	}
	if err := d.SetTaskTargetGateMode(ctx, task.ID, "off"); err != nil {
		t.Fatal(err)
	}
	state, _ = d.TaskTargetGateState(ctx, task.ID)
	if state.Effective || state.Configured == nil || *state.Configured {
		t.Fatalf("off gate state = %+v", state)
	}
	if err := d.SetTaskTargetGateMode(ctx, task.ID, "on"); err != nil {
		t.Fatal(err)
	}
	state, _ = d.TaskTargetGateState(ctx, task.ID)
	if !state.Effective || state.Configured == nil || !*state.Configured {
		t.Fatalf("on gate state = %+v", state)
	}
	if err := d.SetTaskTargetGateMode(ctx, task.ID, "auto"); err != nil {
		t.Fatal(err)
	}
	if enabled, _ := d.TaskTargetGateEnabled(ctx, task.ID); !enabled {
		t.Fatal("auto mode should remain enabled for a scoped task")
	}
	if err := d.SetTaskTargetGateMode(ctx, task.ID, "invalid"); err == nil {
		t.Fatal("invalid target gate mode was accepted")
	}

	conversation, err := d.CreateConversation("mainagent", "gate state", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(conversation.ID) })
	if enabled, err := d.ConversationTargetGateEnabled(ctx, conversation.ID); err != nil || enabled {
		t.Fatalf("conversation gate default = %v, %v; want false", enabled, err)
	}
	if _, err := d.Exec(`UPDATE conversations SET target_gate=true WHERE id=$1`, conversation.ID); err != nil {
		t.Fatal(err)
	}
	if enabled, err := d.ConversationTargetGateEnabled(ctx, conversation.ID); err != nil || !enabled {
		t.Fatalf("conversation gate = %v, %v; want true", enabled, err)
	}
}

func TestPinChildTaskInheritsParentGate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	parent, err := d.CreateTaskWithOptions("gate parent", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(parent.ID) })
	if err := d.SetTaskTargetGateMode(ctx, parent.ID, "on"); err != nil {
		t.Fatal(err)
	}
	child, err := d.CreateTaskWithOptions("gate child", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(child.ID) })
	if err := d.SetParentRef(child.ID, fmt.Sprint(parent.ID)); err != nil {
		t.Fatal(err)
	}
	state, err := d.TaskTargetGateState(ctx, child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Effective || state.Configured == nil || !*state.Configured {
		t.Fatalf("child gate state = %+v, want inherited true", state)
	}
	// The child inherits the gate switch, never the parent's pins.
	scopeID := fmt.Sprintf("task-%d", child.ID)
	if pins, err := d.ListActiveTargetPins(ctx, "task", scopeID, ""); err != nil || len(pins) != 0 {
		t.Fatalf("child unexpectedly inherited pins: %+v err=%v", pins, err)
	}
}
