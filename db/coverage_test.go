package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func setupCoverageTask(t *testing.T, store *Store) (string, string) {
	t.Helper()
	expID, err := store.CreateExploration("coverage test", "verify coverage ledger and frontier matrix")
	if err != nil {
		t.Fatal(err)
	}
	taskID := createTestTask(t, store, "coverage test", expID)
	domain := fmt.Sprintf("coverage-%d.example.test", time.Now().UnixNano())
	if _, err := store.Assets().RegisterTaskAssetScopes(taskID, []ScopeInput{{Kind: "domain", Value: domain}}); err != nil {
		t.Fatal(err)
	}
	assets, err := store.Assets().QueryByTask(taskID, "root_domain", 10, 0)
	if err != nil || len(assets) == 0 {
		t.Fatalf("task asset lookup: assets=%+v err=%v", assets, err)
	}
	return taskID, assets[0].ID
}

func TestCoverageLedgerSummaryAndValidation(t *testing.T) {
	store := OpenTest(t)
	taskID, assetID := setupCoverageTask(t, store)
	mode, err := store.TaskMode(taskID)
	if err != nil || mode != TaskModeGoal {
		t.Fatalf("new task mode = %q err=%v, want goal", mode, err)
	}
	initial, err := store.CoverageSummary(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if initial.TaskMode != TaskModeGoal || len(initial.UnexaminedClasses) != len(DefaultCoverageRiskClasses) {
		t.Fatalf("initial summary = %+v", initial)
	}
	surface := fmt.Sprintf("surface-%d", time.Now().UnixNano())
	entries := []CoverageEntryInput{
		{TaskID: taskID, AssetID: &assetID, Surface: surface, RiskClass: "injection", Status: CoverageStatusExamined, Notes: "tested with harmless input", UpdatedBy: "worker-1"},
		{TaskID: taskID, AssetID: &assetID, Surface: surface, RiskClass: "authentication", Status: CoverageStatusRuledOut, Notes: "no login", UpdatedBy: "worker-1"},
		{TaskID: taskID, AssetID: &assetID, Surface: surface, RiskClass: "ssrf", Status: CoverageStatusOpen, Notes: "not reached yet", UpdatedBy: "worker-1"},
		{TaskID: taskID, AssetID: &assetID, Surface: surface, RiskClass: "authorization", Status: CoverageStatusVulnerable, Notes: "IDOR confirmed", UpdatedBy: "worker-1"},
		{TaskID: taskID, AssetID: &assetID, Surface: surface, RiskClass: "file_upload", Status: CoverageStatusOutOfScope, Notes: "no upload endpoint", UpdatedBy: "worker-1"},
		{TaskID: taskID, AssetID: &assetID, Surface: surface, RiskClass: "business_logic", Status: CoverageStatusWaived, Notes: "operator waiver", UpdatedBy: "worker-1"},
	}
	for _, input := range entries {
		entry, err := store.RecordCoverageEntry(input)
		if err != nil {
			t.Fatalf("record %s: %v", input.RiskClass, err)
		}
		if len(entry.ID) != 15 || entry.RiskClass != input.RiskClass || entry.UpdatedBy != "worker-1" {
			t.Fatalf("recorded entry = %+v", entry)
		}
	}
	summary, err := store.CoverageSummary(taskID)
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
	hasSSRF := false
	for _, missing := range summary.UnexaminedClasses {
		if missing == "ssrf" {
			hasSSRF = true
		}
		for _, examined := range []string{"injection", "authentication", "authorization", "file_upload", "business_logic"} {
			if missing == examined {
				t.Fatalf("examined class %q still unexamined", missing)
			}
		}
	}
	if !hasSSRF {
		t.Fatalf("open ssrf should remain unexamined: %v", summary.UnexaminedClasses)
	}
	wantPct := float64(5) / float64(6) * 100
	if summary.CompletenessPct < wantPct-0.01 || summary.CompletenessPct > wantPct+0.01 {
		t.Fatalf("completeness pct = %v, want %v", summary.CompletenessPct, wantPct)
	}
	if _, err := store.RecordCoverageEntry(CoverageEntryInput{TaskID: taskID, Surface: surface, RiskClass: "injection", Status: "bogus"}); !errors.Is(err, ErrCoverageInvalid) {
		t.Fatalf("invalid status error = %v", err)
	}
	if _, err := store.RecordCoverageEntry(CoverageEntryInput{TaskID: taskID, Surface: " ", RiskClass: "injection", Status: CoverageStatusOpen}); !errors.Is(err, ErrCoverageInvalid) {
		t.Fatalf("empty surface error = %v", err)
	}
	if _, err := store.SetFrontierCellStatus(taskID, "1", "bogus"); !errors.Is(err, ErrCoverageInvalid) {
		t.Fatalf("invalid frontier status error = %v", err)
	}
	if err := store.SetTaskMode(taskID, "invalid"); !errors.Is(err, ErrCoverageInvalid) {
		t.Fatalf("invalid task mode error = %v", err)
	}
}

func TestCoverageFrontierMaterializationAndCompletionGate(t *testing.T) {
	store := OpenTest(t)
	taskID, _ := setupCoverageTask(t, store)
	inserted, err := store.EnsureCoverageFrontier(taskID)
	if err != nil || inserted != 0 {
		t.Fatalf("goal mode materialized frontier: inserted=%d err=%v", inserted, err)
	}
	blocked, err := store.CoverageCompletionBlocked(taskID)
	if err != nil || blocked {
		t.Fatalf("goal mode blocked: blocked=%v err=%v", blocked, err)
	}
	if err := store.SetTaskMode(taskID, TaskModeCoverage); err != nil {
		t.Fatal(err)
	}
	wantCells := len(DefaultCoverageRiskClasses) * len(DefaultCoverageActors)
	summary, err := store.CoverageSummary(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.TaskMode != TaskModeCoverage || summary.FrontierTotal != wantCells || summary.FrontierOpen != wantCells {
		t.Fatalf("materialized summary = %+v, want %d open cells", summary, wantCells)
	}
	if summary.CoverageComplete || summary.CompletenessPct != 0 {
		t.Fatalf("fresh frontier incomplete: %+v", summary)
	}
	again, err := store.MaterializeCoverageFrontier(taskID)
	if err != nil || again != 0 {
		t.Fatalf("repeat materialization inserted=%d err=%v", again, err)
	}
	blocked, err = store.CoverageCompletionBlocked(taskID)
	if err != nil || !blocked {
		t.Fatalf("open frontier should block: blocked=%v err=%v", blocked, err)
	}
	cells, err := store.ListCoverageFrontier(taskID)
	if err != nil || len(cells) != wantCells {
		t.Fatalf("frontier cells=%d err=%v", len(cells), err)
	}
	if updated, err := store.SetFrontierCellStatus(taskID, cells[0].ID, FrontierStatusInProgress); err != nil || !updated {
		t.Fatalf("mark in progress: updated=%v err=%v", updated, err)
	}
	summary, err = store.CoverageSummary(taskID)
	if err != nil || summary.FrontierInProgress != 1 {
		t.Fatalf("in progress summary = %+v err=%v", summary, err)
	}
	if blocked, err = store.CoverageCompletionBlocked(taskID); err != nil || !blocked {
		t.Fatalf("in progress should block: blocked=%v err=%v", blocked, err)
	}
	terminalStatuses := []string{FrontierStatusVerified, FrontierStatusVulnerable, FrontierStatusOutOfScope, FrontierStatusWaived}
	for index, cell := range cells {
		if updated, err := store.SetFrontierCellStatus(taskID, cell.ID, terminalStatuses[index%len(terminalStatuses)]); err != nil || !updated {
			t.Fatalf("complete cell %s: updated=%v err=%v", cell.ID, updated, err)
		}
	}
	summary, err = store.CoverageSummary(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if !summary.CoverageComplete || summary.FrontierOpen != 0 || summary.FrontierInProgress != 0 ||
		summary.CompletenessPct != 100 ||
		summary.FrontierVerified+summary.FrontierVulnerable+summary.FrontierOutOfScope+summary.FrontierWaived != wantCells {
		t.Fatalf("completed frontier summary = %+v", summary)
	}
	if blocked, err = store.CoverageCompletionBlocked(taskID); err != nil || blocked {
		t.Fatalf("completed frontier blocked: blocked=%v err=%v", blocked, err)
	}
}

func TestCoverageRecordAdvancesFrontierCells(t *testing.T) {
	store := OpenTest(t)
	taskID, assetID := setupCoverageTask(t, store)
	if err := store.SetTaskMode(taskID, TaskModeCoverage); err != nil {
		t.Fatal(err)
	}
	assets, err := store.Assets().GetByIDs([]string{assetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("asset lookup: %+v err=%v", assets, err)
	}
	surface := assets[0].Domain
	if surface == "" {
		surface = "asset-" + assetID
	}
	statusesByClass := map[string]string{
		"injection":      CoverageStatusExamined,
		"authorization":  CoverageStatusVulnerable,
		"ssrf":           CoverageStatusOutOfScope,
		"business_logic": CoverageStatusWaived,
	}
	for riskClass, status := range statusesByClass {
		if _, err := store.RecordCoverageEntry(CoverageEntryInput{
			TaskID: taskID, AssetID: &assetID, Surface: surface,
			RiskClass: riskClass, Status: status, Notes: "recorded by worker", UpdatedBy: "worker-1",
		}); err != nil {
			t.Fatalf("record %s: %v", riskClass, err)
		}
	}
	cells, err := store.ListCoverageFrontier(taskID)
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
				t.Fatalf("untracked cell changed: %+v", cell)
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
	if blocked, err := store.CoverageCompletionBlocked(taskID); err != nil || !blocked {
		t.Fatalf("remaining open cells should block: blocked=%v err=%v", blocked, err)
	}
}
