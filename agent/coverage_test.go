package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	"github.com/RabbITCybErSeC/IMTREX/report"
)

func setupAgentCoverageTask(t *testing.T) (*db.DB, *ToolSet, *db.Task, int64, func()) {
	t.Helper()
	d := testDB(t)
	task, err := d.CreateTask("agent coverage", "verify record_coverage and coverage mode frontier gating", nil, 0, 0)
	if err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	domain := fmt.Sprintf("agent-coverage-%d.example.test", time.Now().UnixNano())
	if _, err := d.Assets().RegisterTaskAssetScopes(task.ID, []db.ScopeInput{{Kind: "domain", Value: domain}}); err != nil {
		_ = d.DeleteTask(task.ID)
		_ = d.Close()
		t.Fatal(err)
	}
	assets, err := d.Assets().QueryByTask(task.ID, "root_domain", 10, 0)
	if err != nil || len(assets) == 0 {
		_ = d.DeleteTask(task.ID)
		_ = d.Close()
		t.Fatalf("task asset lookup: assets=%+v err=%v", assets, err)
	}
	assetID := assets[0].ID
	toolSet := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	toolSet.SetTaskID(task.ID)
	toolSet.SetAssetStore(d.Assets(), d.Companies())
	cleanup := func() {
		_, _ = d.Assets().DeleteByIDs([]int64{assetID})
		_ = d.DeleteTask(task.ID)
		_ = d.Close()
	}
	return d, toolSet, task, assetID, cleanup
}

func callCoverageTool(t *testing.T, tool actool.CoreTool, payload any) (actool.Result, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	result, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("%s call: %v", tool.Name(), err)
	}
	if result.IsError {
		t.Fatalf("%s failed: %s", tool.Name(), result.Flatten())
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(result.Flatten()), &decoded); err != nil {
		t.Fatalf("decode %s result: %v (%s)", tool.Name(), err, result.Flatten())
	}
	return result, decoded
}

func TestToolSchemaRecordCoverageAnchored(t *testing.T) {
	toolSet := NewToolSet(nil, "worker")
	tool := toolSet.RecordCoverageTool()
	if tool.Name() != "record_coverage" {
		t.Fatalf("tool name = %q, want record_coverage", tool.Name())
	}
	schema := tool.InputSchema()
	single := json.RawMessage(`{"asset_id":7,"surface":"api.example.test","risk_class":"injection","status":"examined","notes":"tested"}`)
	if err := actool.ValidateInput(schema, single); err != nil {
		t.Fatalf("record_coverage schema rejects valid single input: %v", err)
	}
	batch := json.RawMessage(`{"entries":[{"surface":"api.example.test","risk_class":"ssrf","status":"open","notes":"untested"},{"asset_id":7,"surface":"web","risk_class":"authentication","status":"ruled_out"}]}`)
	if err := actool.ValidateInput(schema, batch); err != nil {
		t.Fatalf("record_coverage schema rejects valid batch input: %v", err)
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	foundPattern := false
	var walk func(value any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			if rawPattern, ok := typed["pattern"].(string); ok {
				foundPattern = true
				if !strings.HasPrefix(rawPattern, "^") || !strings.HasSuffix(rawPattern, "$") {
					t.Errorf("record_coverage pattern %q must be anchored with ^...$", rawPattern)
				}
			}
			for _, item := range typed {
				walk(item)
			}
		case []any:
			for _, item := range typed {
				walk(item)
			}
		}
	}
	walk(decoded)
	if !foundPattern {
		t.Fatal("record_coverage schema must carry anchored surface/risk_class patterns")
	}
}

func TestCoverageToolRecordsLedgerAndOverview(t *testing.T) {
	d, toolSet, task, assetID, cleanup := setupAgentCoverageTask(t)
	defer cleanup()
	tool := toolSet.RecordCoverageTool()

	_, single := callCoverageTool(t, tool, map[string]any{
		"asset_id": assetID, "surface": "api.example.test", "risk_class": "injection",
		"status": "examined", "notes": "harmless input reflected safely",
	})
	if int64(single["id"].(float64)) <= 0 || single["updated_by"] != "worker-1" {
		t.Fatalf("single record result = %+v", single)
	}
	_, batch := callCoverageTool(t, tool, map[string]any{
		"entries": []map[string]any{
			{"asset_id": assetID, "surface": "api.example.test", "risk_class": "ssrf", "status": "open", "notes": "still untested"},
			{"surface": "api.example.test", "risk_class": "authentication", "status": "ruled_out", "notes": "no login endpoint"},
		},
	})
	ids, _ := batch["ids"].([]any)
	if len(ids) != 2 {
		t.Fatalf("batch ids = %+v", batch)
	}
	entries, err := d.ListCoverageEntries(task.ID)
	if err != nil || len(entries) != 3 {
		t.Fatalf("ledger entries=%d err=%v", len(entries), err)
	}
	invalidRaw, _ := json.Marshal(map[string]any{"surface": "api.example.test", "risk_class": "injection", "status": "bogus"})
	invalid, err := tool.Call(context.Background(), invalidRaw, nil)
	if err != nil || !invalid.IsError {
		t.Fatalf("invalid status must be rejected: err=%v result=%+v", err, invalid)
	}
	entriesAfter, _ := d.ListCoverageEntries(task.ID)
	if len(entriesAfter) != 3 {
		t.Fatalf("invalid tool call persisted an entry: %d", len(entriesAfter))
	}

	overview := toolSet.graphOverviewData()
	coverage, ok := overview["coverage"].(map[string]any)
	if !ok {
		t.Fatalf("planner overview missing coverage summary: %#v", overview["coverage"])
	}
	if coverage["task_mode"] != db.TaskModeGoal {
		t.Fatalf("overview task_mode = %v", coverage["task_mode"])
	}
	gaps, ok := coverage["gaps"].([]db.CoverageEntry)
	if !ok || len(gaps) != 1 || gaps[0].RiskClass != "ssrf" {
		t.Fatalf("overview gaps = %#v", coverage["gaps"])
	}
	unexamined, ok := coverage["unexamined_classes"].([]string)
	if !ok || len(unexamined) == 0 {
		t.Fatalf("overview unexamined_classes = %#v", coverage["unexamined_classes"])
	}
	pct, ok := coverage["completeness_pct"].(float64)
	if !ok || pct <= 0 || pct >= 100 {
		t.Fatalf("overview completeness_pct = %#v", coverage["completeness_pct"])
	}
}

func TestCoverageModeRefusesProveGoalUntilFrontierComplete(t *testing.T) {
	d, toolSet, task, assetID, cleanup := setupAgentCoverageTask(t)
	defer cleanup()
	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "confirm the coverage target"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "idor", "severity": "high", "summary": "confirmed access-control gap",
	}, 5, "confirmed", "worker-1", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET task_mode='coverage' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	toolSet.ensureCoverageFrontier()
	blocked, err := store.CoverageCompletionBlocked(task.ID)
	if err != nil || !blocked {
		t.Fatalf("coverage frontier should block completion: blocked=%v err=%v", blocked, err)
	}
	prove := toolSet.proveGoal()
	refused, err := prove.Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"goal_id":%d,"evidence_id":%d,"reason":"confirmed"}`, goalID, findingID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !refused.IsError || !strings.Contains(refused.Flatten(), "coverage mode") || !strings.Contains(refused.Flatten(), "frontier") {
		t.Fatalf("prove_goal must refuse while frontier cells are open: %s", refused.Flatten())
	}
	goalNode, err := store.GetNode(goalID)
	if err != nil || goalNode == nil || goalNode.State != "open" {
		t.Fatalf("refused prove_goal changed goal state: %+v err=%v", goalNode, err)
	}
	if toolSet.GoalMet {
		t.Fatal("refused prove_goal must not mark GoalMet")
	}
	refusedMet, err := toolSet.goalMet().Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !refusedMet.IsError || !strings.Contains(refusedMet.Flatten(), "coverage mode") {
		t.Fatalf("goal_met must refuse while frontier cells are open: %s", refusedMet.Flatten())
	}

	entries := make([]map[string]any, 0, len(db.DefaultCoverageRiskClasses))
	for _, riskClass := range db.DefaultCoverageRiskClasses {
		entries = append(entries, map[string]any{
			"asset_id": assetID, "surface": "covered surface", "risk_class": riskClass,
			"status": "examined", "notes": "assessed by worker",
		})
	}
	raw, _ := json.Marshal(map[string]any{"entries": entries})
	recorded, err := toolSet.RecordCoverageTool().Call(context.Background(), raw, nil)
	if err != nil || recorded.IsError {
		t.Fatalf("record_coverage batch failed: err=%v result=%s", err, recorded.Flatten())
	}
	blocked, err = store.CoverageCompletionBlocked(task.ID)
	if err != nil || blocked {
		t.Fatalf("completed frontier should not block: blocked=%v err=%v", blocked, err)
	}
	accepted, err := prove.Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"goal_id":%d,"evidence_id":%d,"reason":"confirmed"}`, goalID, findingID)), nil)
	if err != nil || accepted.IsError {
		t.Fatalf("prove_goal should succeed after all cells complete: err=%v result=%s", err, accepted.Flatten())
	}
	if !toolSet.GoalMet {
		t.Fatal("last goal proven after coverage completion must mark GoalMet")
	}
}

func TestCoverageModeRefusesGoalMetUntilFrontierComplete(t *testing.T) {
	d, toolSet, task, _, cleanup := setupAgentCoverageTask(t)
	defer cleanup()
	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "finish coverage target"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetTaskMode(task.ID, db.TaskModeCoverage); err != nil {
		t.Fatal(err)
	}
	refused, err := toolSet.goalMet().Call(context.Background(), json.RawMessage(`{"reason":"all done"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !refused.IsError || !strings.Contains(refused.Flatten(), "coverage mode") {
		t.Fatalf("goal_met must refuse while frontier cells are open: %s", refused.Flatten())
	}
	if toolSet.GoalMet {
		t.Fatal("refused goal_met must not mark GoalMet")
	}
	cells, err := d.ListCoverageFrontier(task.ID)
	if err != nil || len(cells) == 0 {
		t.Fatalf("frontier cells=%d err=%v", len(cells), err)
	}
	terminal := []string{db.FrontierStatusVerified, db.FrontierStatusVulnerable, db.FrontierStatusOutOfScope, db.FrontierStatusWaived}
	for index, cell := range cells {
		if _, err := d.SetFrontierCellStatus(task.ID, cell.ID, terminal[index%len(terminal)]); err != nil {
			t.Fatal(err)
		}
	}
	accepted, err := toolSet.goalMet().Call(context.Background(), json.RawMessage(`{"reason":"all done"}`), nil)
	if err != nil || accepted.IsError {
		t.Fatalf("goal_met should succeed after all cells complete: err=%v result=%s", err, accepted.Flatten())
	}
	if !toolSet.GoalMet {
		t.Fatal("accepted goal_met must mark GoalMet")
	}
}

func TestCoverageReportMarkdownSection(t *testing.T) {
	assetID := int64(7)
	summary := &db.CoverageSummary{
		TaskMode:          db.TaskModeCoverage,
		Total:             2,
		Examined:          1,
		Open:              1,
		CompletenessPct:   50,
		UnexaminedClasses: []string{"authentication", "ssrf"},
		Gaps: []db.CoverageEntry{{
			AssetID: &assetID, Surface: "api.example.test", RiskClass: "injection",
			Status: db.CoverageStatusOpen, Notes: "still untested",
		}},
		FrontierTotal: 4, FrontierVerified: 2, FrontierOpen: 2,
	}
	markdown := report.Markdown(report.Input{
		Title: "Coverage task", Goal: "cover every risky surface",
		GeneratedAt: time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC),
		Coverage:    summary,
	})
	for _, want := range []string{
		"## Coverage Ledger", "**Task mode**: coverage", "**Completeness**: 50.0%",
		"**Unexamined risk classes**: authentication, ssrf", "### Coverage gaps (1)",
		"api.example.test", "injection", "still untested",
	} {
		if !strings.Contains(markdown, want) {
			t.Fatalf("report markdown missing %q:\n%s", want, markdown)
		}
	}
}
