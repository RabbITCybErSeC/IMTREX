package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func setupCoverageTask(t *testing.T, d *DB) (*Task, int64) {
	t.Helper()
	task, err := d.CreateTask("coverage test", "verify coverage ledger and frontier matrix", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("coverage-%d.example.test", time.Now().UnixNano())
	if _, err := d.Assets().RegisterTaskAssetScopes(task.ID, []ScopeInput{{Kind: "domain", Value: domain}}); err != nil {
		t.Fatal(err)
	}
	assets, err := d.Assets().QueryByTask(task.ID, "root_domain", 10, 0)
	if err != nil || len(assets) == 0 {
		t.Fatalf("task asset lookup: assets=%+v err=%v", assets, err)
	}
	return task, assets[0].ID
}

func cleanupCoverageTask(d *DB, task *Task, assetID int64) {
	_, _ = d.Assets().DeleteByIDs([]int64{assetID})
	_ = d.DeleteTask(task.ID)
}

func TestCoverageLedgerSummaryAndValidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, assetID := setupCoverageTask(t, d)
	defer cleanupCoverageTask(d, task, assetID)

	mode, err := d.TaskMode(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mode != TaskModeGoal {
		t.Fatalf("new task mode = %q, want %q", mode, TaskModeGoal)
	}
	initial, err := d.CoverageSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if initial.TaskMode != TaskModeGoal || len(initial.UnexaminedClasses) != len(DefaultCoverageRiskClasses) {
		t.Fatalf("initial summary = %+v", initial)
	}

	surface := fmt.Sprintf("surface-%d", time.Now().UnixNano())
	entries := []CoverageEntryInput{
		{TaskID: task.ID, AssetID: &assetID, Surface: surface, RiskClass: "injection", Status: CoverageStatusExamined, Notes: "tested with harmless input", UpdatedBy: "worker-1"},
		{TaskID: task.ID, AssetID: &assetID, Surface: surface, RiskClass: "authentication", Status: CoverageStatusRuledOut, Notes: "no login", UpdatedBy: "worker-1"},
		{TaskID: task.ID, AssetID: &assetID, Surface: surface, RiskClass: "ssrf", Status: CoverageStatusOpen, Notes: "not reached yet", UpdatedBy: "worker-1"},
		{TaskID: task.ID, AssetID: &assetID, Surface: surface, RiskClass: "authorization", Status: CoverageStatusVulnerable, Notes: "IDOR confirmed", UpdatedBy: "worker-1"},
		{TaskID: task.ID, AssetID: &assetID, Surface: surface, RiskClass: "file_upload", Status: CoverageStatusOutOfScope, Notes: "no upload endpoint", UpdatedBy: "worker-1"},
		{TaskID: task.ID, AssetID: &assetID, Surface: surface, RiskClass: "business_logic", Status: CoverageStatusWaived, Notes: "operator waiver", UpdatedBy: "worker-1"},
	}
	for _, input := range entries {
		entry, err := d.RecordCoverageEntry(input)
		if err != nil {
			t.Fatalf("record %s: %v", input.RiskClass, err)
		}
		if entry.ID <= 0 || entry.RiskClass != input.RiskClass || entry.UpdatedBy != "worker-1" {
			t.Fatalf("recorded entry = %+v", entry)
		}
	}
	summary, err := d.CoverageSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 6 || summary.Examined != 1 || summary.RuledOut != 1 || summary.Open != 1 ||
		summary.Vulnerable != 1 || summary.Waived != 1 || summary.OutOfScope != 1 {
		t.Fatalf("summary counts = %+v", summary)
	}
	if len(summary.Gaps) != 1 || summary.Gaps[0].RiskClass != "ssrf" || summary.Gaps[0].Surface != surface {
		t.Fatalf("summary gaps = %+v", summary.Gaps)
	}
	for _, examined := range []string{"injection", "authentication", "authorization", "file_upload", "business_logic"} {
		for _, missing := range summary.UnexaminedClasses {
			if missing == examined {
				t.Fatalf("examined class %q still reported unexamined: %v", examined, summary.UnexaminedClasses)
			}
		}
	}
	openSSRFStillUnexamined := false
	for _, missing := range summary.UnexaminedClasses {
		if missing == "ssrf" {
			openSSRFStillUnexamined = true
		}
	}
	if !openSSRFStillUnexamined || len(summary.UnexaminedClasses) == 0 {
		t.Fatalf("open ssrf entry must leave ssrf unexamined: %v", summary.UnexaminedClasses)
	}
	wantPct := float64(5) / float64(6) * 100
	if summary.CompletenessPct < wantPct-0.01 || summary.CompletenessPct > wantPct+0.01 {
		t.Fatalf("completeness pct = %v, want %v", summary.CompletenessPct, wantPct)
	}

	invalidStatus := CoverageEntryInput{TaskID: task.ID, Surface: surface, RiskClass: "injection", Status: "bogus"}
	if _, err := d.RecordCoverageEntry(invalidStatus); !errors.Is(err, ErrCoverageInvalid) {
		t.Fatalf("invalid status error = %v", err)
	}
	emptySurface := CoverageEntryInput{TaskID: task.ID, Surface: " ", RiskClass: "injection", Status: CoverageStatusOpen}
	if _, err := d.RecordCoverageEntry(emptySurface); !errors.Is(err, ErrCoverageInvalid) {
		t.Fatalf("empty surface error = %v", err)
	}
	if _, err := d.SetFrontierCellStatus(task.ID, 1, "bogus"); !errors.Is(err, ErrCoverageInvalid) {
		t.Fatalf("invalid frontier status error = %v", err)
	}
	if err := d.SetTaskMode(task.ID, "invalid"); !errors.Is(err, ErrCoverageInvalid) {
		t.Fatalf("invalid task mode error = %v", err)
	}
}

func TestFrontierMatrixMaterializationAndCompletionGate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, assetID := setupCoverageTask(t, d)
	defer cleanupCoverageTask(d, task, assetID)

	inserted, err := d.EnsureCoverageFrontier(task.ID)
	if err != nil || inserted != 0 {
		t.Fatalf("goal mode should not materialize frontier: inserted=%d err=%v", inserted, err)
	}
	blocked, err := d.CoverageCompletionBlocked(task.ID)
	if err != nil || blocked {
		t.Fatalf("goal mode should not be blocked: blocked=%v err=%v", blocked, err)
	}

	if err := d.SetTaskMode(task.ID, TaskModeCoverage); err != nil {
		t.Fatal(err)
	}
	wantCells := len(DefaultCoverageRiskClasses) * len(DefaultCoverageActors)
	summary, err := d.CoverageSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.TaskMode != TaskModeCoverage || summary.FrontierTotal != wantCells || summary.FrontierOpen != wantCells {
		t.Fatalf("materialized summary = %+v, want %d open cells", summary, wantCells)
	}
	if summary.CoverageComplete || summary.CompletenessPct != 0 {
		t.Fatalf("fresh frontier should be incomplete: %+v", summary)
	}
	again, err := d.MaterializeCoverageFrontier(task.ID)
	if err != nil || again != 0 {
		t.Fatalf("repeat materialization must be idempotent: inserted=%d err=%v", again, err)
	}
	blocked, err = d.CoverageCompletionBlocked(task.ID)
	if err != nil || !blocked {
		t.Fatalf("open frontier must block completion: blocked=%v err=%v", blocked, err)
	}

	cells, err := d.ListCoverageFrontier(task.ID)
	if err != nil || len(cells) != wantCells {
		t.Fatalf("frontier cells=%d err=%v", len(cells), err)
	}
	if ok, err := d.SetFrontierCellStatus(task.ID, cells[0].ID, FrontierStatusInProgress); err != nil || !ok {
		t.Fatalf("mark in progress: ok=%v err=%v", ok, err)
	}
	summary, err = d.CoverageSummary(task.ID)
	if err != nil || summary.FrontierInProgress != 1 {
		t.Fatalf("in_progress summary = %+v err=%v", summary, err)
	}
	if blocked, err = d.CoverageCompletionBlocked(task.ID); err != nil || !blocked {
		t.Fatalf("in_progress frontier must block completion: blocked=%v err=%v", blocked, err)
	}

	terminalStatuses := []string{FrontierStatusVerified, FrontierStatusVulnerable, FrontierStatusOutOfScope, FrontierStatusWaived}
	for index, cell := range cells {
		if _, err := d.SetFrontierCellStatus(task.ID, cell.ID, terminalStatuses[index%len(terminalStatuses)]); err != nil {
			t.Fatalf("complete cell %d: %v", cell.ID, err)
		}
	}
	summary, err = d.CoverageSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !summary.CoverageComplete || summary.FrontierOpen != 0 || summary.FrontierInProgress != 0 ||
		summary.CompletenessPct != 100 || summary.FrontierVerified+summary.FrontierVulnerable+summary.FrontierOutOfScope+summary.FrontierWaived != wantCells {
		t.Fatalf("completed frontier summary = %+v", summary)
	}
	if blocked, err = d.CoverageCompletionBlocked(task.ID); err != nil || blocked {
		t.Fatalf("completed frontier must allow completion: blocked=%v err=%v", blocked, err)
	}
}

func TestCoverageRecordAdvancesFrontierCells(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, assetID := setupCoverageTask(t, d)
	defer cleanupCoverageTask(d, task, assetID)

	if err := d.SetTaskMode(task.ID, TaskModeCoverage); err != nil {
		t.Fatal(err)
	}
	assets, err := d.Assets().GetByIDs([]int64{assetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("asset lookup: assets=%+v err=%v", assets, err)
	}
	surface := fmt.Sprintf("%s", assets[0].Domain)
	if surface == "" {
		surface = fmt.Sprintf("asset-%d", assetID)
	}
	statusesByClass := map[string]string{
		"injection":      CoverageStatusExamined,
		"authorization":  CoverageStatusVulnerable,
		"ssrf":           CoverageStatusOutOfScope,
		"business_logic": CoverageStatusWaived,
	}
	for riskClass, status := range statusesByClass {
		if _, err := d.RecordCoverageEntry(CoverageEntryInput{
			TaskID: task.ID, AssetID: &assetID, Surface: surface,
			RiskClass: riskClass, Status: status, Notes: "recorded by worker", UpdatedBy: "worker-1",
		}); err != nil {
			t.Fatalf("record %s: %v", riskClass, err)
		}
	}
	cells, err := d.ListCoverageFrontier(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	expectedFrontier := map[string]string{
		"injection":      FrontierStatusVerified,
		"authorization":  FrontierStatusVulnerable,
		"ssrf":           FrontierStatusOutOfScope,
		"business_logic": FrontierStatusWaived,
	}
	checked := 0
	for _, cell := range cells {
		want, tracked := expectedFrontier[cell.RiskArea]
		if !tracked {
			if cell.Status != FrontierStatusOpen {
				t.Fatalf("untracked cell %+v changed status", cell)
			}
			continue
		}
		if cell.Status != want {
			t.Fatalf("cell %+v status=%q want %q", cell, cell.Status, want)
		}
		checked++
	}
	if checked != len(expectedFrontier)*len(DefaultCoverageActors) {
		t.Fatalf("checked %d advanced cells, want %d", checked, len(expectedFrontier)*len(DefaultCoverageActors))
	}
	blocked, err := d.CoverageCompletionBlocked(task.ID)
	if err != nil || !blocked {
		t.Fatalf("remaining open cells should still block: blocked=%v err=%v", blocked, err)
	}
}

func TestCoverageMigrationObjects(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	var taskModeDefault string
	if err := d.QueryRow(`SELECT COALESCE(column_default,'') FROM information_schema.columns
WHERE table_name='tasks' AND column_name='task_mode'`).Scan(&taskModeDefault); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(taskModeDefault, "goal") {
		t.Fatalf("tasks.task_mode default = %q, want goal", taskModeDefault)
	}
	for _, table := range []string{"task_coverage", "coverage_frontier"} {
		var exists bool
		if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil || !exists {
			t.Fatalf("table %s missing: exists=%v err=%v", table, exists, err)
		}
	}
	for _, index := range []string{"uq_coverage_frontier_cell", "idx_coverage_frontier_asset", "idx_task_scope_icp"} {
		var definition string
		err := d.QueryRow(`SELECT COALESCE(indexdef,'') FROM pg_indexes WHERE indexname=$1`, index).Scan(&definition)
		if err != nil || definition == "" {
			t.Fatalf("index %s missing: definition=%q err=%v", index, definition, err)
		}
		if index == "idx_task_scope_icp" && !strings.Contains(strings.ToLower(definition), "where") {
			t.Fatalf("index %s is not partial: %s", index, definition)
		}
	}
}
