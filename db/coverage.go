package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CoverageEntry is one row of the Coverage Ledger (task_coverage): a surface x
// risk class assessment recorded by a worker.
type CoverageEntry struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	AssetID   *int64    `json:"asset_id,omitempty"`
	Surface   string    `json:"surface"`
	RiskClass string    `json:"risk_class"`
	Status    string    `json:"status"`
	Notes     string    `json:"notes"`
	UpdatedBy string    `json:"updated_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// FrontierCell is one surface x risk area x actor cell of the Coverage Mode
// (Active SLAM) frontier matrix.
type FrontierCell struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	AssetID   int64     `json:"asset_id"`
	Surface   string    `json:"surface"`
	RiskArea  string    `json:"risk_area"`
	Actor     string    `json:"actor"`
	Status    string    `json:"status"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CoverageSummary aggregates the ledger, gaps, unexamined risk classes, and the
// Coverage Mode frontier matrix for one task.
type CoverageSummary struct {
	TaskID             int64           `json:"task_id"`
	TaskMode           string          `json:"task_mode"`
	Entries            []CoverageEntry `json:"entries"`
	Total              int             `json:"total"`
	Examined           int             `json:"examined"`
	RuledOut           int             `json:"ruled_out"`
	Open               int             `json:"open"`
	Vulnerable         int             `json:"vulnerable"`
	Waived             int             `json:"waived"`
	OutOfScope         int             `json:"out_of_scope"`
	Gaps               []CoverageEntry `json:"gaps"`
	UnexaminedClasses  []string        `json:"unexamined_classes"`
	CompletenessPct    float64         `json:"completeness_pct"`
	Frontier           []FrontierCell  `json:"frontier"`
	FrontierTotal      int             `json:"frontier_total"`
	FrontierOpen       int             `json:"frontier_open"`
	FrontierInProgress int             `json:"frontier_in_progress"`
	FrontierVerified   int             `json:"frontier_verified"`
	FrontierVulnerable int             `json:"frontier_vulnerable"`
	FrontierOutOfScope int             `json:"frontier_out_of_scope"`
	FrontierWaived     int             `json:"frontier_waived"`
	CoverageComplete   bool            `json:"coverage_complete"`
}

// CoverageEntryInput is one ledger record supplied to RecordCoverageEntry.
type CoverageEntryInput struct {
	TaskID    int64
	AssetID   *int64
	Surface   string
	RiskClass string
	Status    string
	Notes     string
	UpdatedBy string
}

// CoverageFrontierOptions overrides the default risk classes and actors used
// when materializing the Coverage Mode frontier matrix.
type CoverageFrontierOptions struct {
	RiskClasses []string
	Actors      []string
}

const (
	TaskModeGoal     = "goal"
	TaskModeCoverage = "coverage"

	CoverageStatusExamined   = "examined"
	CoverageStatusRuledOut   = "ruled_out"
	CoverageStatusOpen       = "open"
	CoverageStatusVulnerable = "vulnerable"
	CoverageStatusWaived     = "waived"
	CoverageStatusOutOfScope = "out_of_scope"

	FrontierStatusOpen       = "open"
	FrontierStatusInProgress = "in_progress"
	FrontierStatusVerified   = "verified"
	FrontierStatusVulnerable = "vulnerable"
	FrontierStatusOutOfScope = "out_of_scope"
	FrontierStatusWaived     = "waived"
)

var ErrCoverageInvalid = errors.New("invalid coverage entry")

// DefaultCoverageRiskClasses are the risk classes materialized across every
// in-scope asset and actor for a Coverage Mode task.
var DefaultCoverageRiskClasses = []string{
	"injection",
	"cross_site_scripting",
	"authentication",
	"authorization",
	"session_management",
	"input_validation",
	"file_upload",
	"ssrf",
	"deserialization",
	"business_logic",
	"information_disclosure",
}

// DefaultCoverageActors are the actor perspectives materialized for each
// surface x risk area cell.
var DefaultCoverageActors = []string{"unauthenticated", "authenticated", "admin"}

// TaskMode returns tasks.task_mode for a live task ("goal" when absent).
func (d *DB) TaskMode(taskID int64) (string, error) {
	if taskID <= 0 {
		return TaskModeGoal, nil
	}
	var mode string
	err := d.QueryRow(`SELECT COALESCE(task_mode,'goal') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskModeGoal, nil
	}
	if err != nil {
		return "", err
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != TaskModeCoverage {
		return TaskModeGoal, nil
	}
	return mode, nil
}

// SetTaskMode switches a task between goal mode and Coverage Mode. Entering
// coverage materializes the frontier matrix idempotently.
func (d *DB) SetTaskMode(taskID int64, mode string) error {
	if taskID <= 0 {
		return fmt.Errorf("%w: task id must be positive", ErrCoverageInvalid)
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = TaskModeGoal
	}
	if mode != TaskModeGoal && mode != TaskModeCoverage {
		return fmt.Errorf("%w: task_mode must be goal or coverage (got %q)", ErrCoverageInvalid, mode)
	}
	result, err := d.Exec(`UPDATE tasks SET task_mode=$2 WHERE id=$1 AND deleted_at IS NULL`, taskID, mode)
	if err != nil {
		return err
	}
	if rows, _ := result.RowsAffected(); rows == 0 {
		return fmt.Errorf("task %d not found", taskID)
	}
	if mode == TaskModeCoverage {
		_, err = d.EnsureCoverageFrontier(taskID)
		return err
	}
	return nil
}

// EnsureCoverageFrontier materializes coverage_frontier cells only for tasks in
// coverage mode. Goal mode tasks are untouched.
func (d *DB) EnsureCoverageFrontier(taskID int64, options ...CoverageFrontierOptions) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	mode, err := d.TaskMode(taskID)
	if err != nil {
		return 0, err
	}
	if mode != TaskModeCoverage {
		return 0, nil
	}
	return d.MaterializeCoverageFrontier(taskID, options...)
}

// MaterializeCoverageFrontier inserts the in-scope assets x risk classes x
// actors matrix idempotently. Existing cells keep their status.
func (d *DB) MaterializeCoverageFrontier(taskID int64, options ...CoverageFrontierOptions) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	riskClasses := DefaultCoverageRiskClasses
	actors := DefaultCoverageActors
	if len(options) > 0 {
		if len(options[0].RiskClasses) > 0 {
			riskClasses = options[0].RiskClasses
		}
		if len(options[0].Actors) > 0 {
			actors = options[0].Actors
		}
	}
	riskClasses = normalizeCoverageValues(riskClasses)
	actors = normalizeCoverageValues(actors)
	if len(riskClasses) == 0 || len(actors) == 0 {
		return 0, nil
	}
	result, err := d.Exec(`
WITH scoped_asset AS (
  SELECT DISTINCT asset.id,
         COALESCE(NULLIF(asset.url,''), NULLIF(asset.domain,''), NULLIF(asset.ip,''),
                  NULLIF(asset.app_name,''), NULLIF(asset.root_domain,''),
                  NULLIF(asset.service_name,''), 'asset-' || asset.id::text) AS surface
  FROM assets asset
  WHERE $1 = ANY(asset.task_ids)
     OR EXISTS (
       SELECT 1
       FROM task_scope scope
       WHERE scope.task_id=$1 AND (
              (scope.kind='company'     AND asset.company_id = scope.company_id)
           OR (scope.kind='root_domain' AND asset.root_domain = scope.domain)
           OR (scope.kind='subdomain'   AND asset.domain = scope.domain)
           OR (scope.kind IN ('ip','cidr') AND (
                 scope.net >>= try_inet(asset.ip) OR scope.net >>= try_inet(asset.domain)
              ))
           OR (scope.kind='icp' AND (
                 lower(regexp_replace(COALESCE(asset.icp,''), '[[:space:]]+', '', 'g')) = scope.value
              OR lower(regexp_replace(COALESCE(asset.app_icp,''), '[[:space:]]+', '', 'g')) = scope.value
              ))
       )
     )
),
risk_area AS (
  SELECT DISTINCT entry.risk_area FROM unnest($2::text[]) AS entry(risk_area)
),
actor_value AS (
  SELECT DISTINCT entry.actor FROM unnest($3::text[]) AS entry(actor)
)
INSERT INTO coverage_frontier(task_id, asset_id, surface, risk_area, actor)
SELECT $1, scoped_asset.id, scoped_asset.surface, risk_area.risk_area, actor_value.actor
FROM scoped_asset
CROSS JOIN risk_area
CROSS JOIN actor_value
ON CONFLICT (task_id, asset_id, risk_area, actor) DO NOTHING`, taskID, riskClasses, actors)
	if err != nil {
		return 0, err
	}
	inserted, _ := result.RowsAffected()
	return inserted, nil
}

func normalizeCoverageValues(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// RecordCoverageEntry appends one Coverage Ledger row and advances matching
// coverage_frontier cells to the equivalent frontier status.
func (d *DB) RecordCoverageEntry(input CoverageEntryInput) (*CoverageEntry, error) {
	if input.TaskID <= 0 {
		return nil, fmt.Errorf("%w: task_id must be positive", ErrCoverageInvalid)
	}
	surface := strings.TrimSpace(input.Surface)
	if surface == "" {
		return nil, fmt.Errorf("%w: surface is required", ErrCoverageInvalid)
	}
	riskClass := strings.ToLower(strings.TrimSpace(input.RiskClass))
	if riskClass == "" {
		return nil, fmt.Errorf("%w: risk_class is required", ErrCoverageInvalid)
	}
	status, err := normalizeCoverageStatus(input.Status)
	if err != nil {
		return nil, err
	}
	if input.AssetID != nil && *input.AssetID <= 0 {
		return nil, fmt.Errorf("%w: asset_id must be positive", ErrCoverageInvalid)
	}
	updatedBy := strings.TrimSpace(input.UpdatedBy)
	if updatedBy == "" {
		updatedBy = "worker"
	}
	if _, err := d.EnsureCoverageFrontier(input.TaskID); err != nil {
		return nil, err
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var entry CoverageEntry
	var assetID sql.NullInt64
	if err := tx.QueryRow(`
INSERT INTO task_coverage(task_id, asset_id, surface, risk_class, status, notes, updated_by)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, task_id, asset_id, surface, risk_class, status, notes, updated_by, created_at, updated_at`,
		input.TaskID, input.AssetID, surface, riskClass, status, strings.TrimSpace(input.Notes), updatedBy).
		Scan(&entry.ID, &entry.TaskID, &assetID, &entry.Surface, &entry.RiskClass, &entry.Status,
			&entry.Notes, &entry.UpdatedBy, &entry.CreatedAt, &entry.UpdatedAt); err != nil {
		return nil, err
	}
	if assetID.Valid {
		id := assetID.Int64
		entry.AssetID = &id
	}
	frontierStatus := frontierStatusForCoverage(status)
	var assetValue any
	if input.AssetID != nil {
		assetValue = *input.AssetID
	}
	if _, err := tx.Exec(`
UPDATE coverage_frontier
SET status=$5, updated_at=now()
WHERE task_id=$1 AND lower(risk_area)=lower($2)
  AND (($3::bigint IS NOT NULL AND asset_id=$3) OR ($3::bigint IS NULL AND surface=$4))
  AND status IN ('open','in_progress')`,
		input.TaskID, riskClass, assetValue, surface, frontierStatus); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &entry, nil
}

func normalizeCoverageStatus(raw string) (string, error) {
	status := strings.ToLower(strings.TrimSpace(raw))
	switch status {
	case CoverageStatusExamined, CoverageStatusRuledOut, CoverageStatusOpen,
		CoverageStatusVulnerable, CoverageStatusWaived, CoverageStatusOutOfScope:
		return status, nil
	}
	return "", fmt.Errorf("%w: status must be one of examined, ruled_out, open, vulnerable, waived, out_of_scope (got %q)", ErrCoverageInvalid, raw)
}

func normalizeFrontierStatus(raw string) (string, error) {
	status := strings.ToLower(strings.TrimSpace(raw))
	switch status {
	case FrontierStatusOpen, FrontierStatusInProgress, FrontierStatusVerified,
		FrontierStatusVulnerable, FrontierStatusOutOfScope, FrontierStatusWaived:
		return status, nil
	}
	return "", fmt.Errorf("%w: frontier status must be one of open, in_progress, verified, vulnerable, out_of_scope, waived (got %q)", ErrCoverageInvalid, raw)
}

func frontierStatusForCoverage(status string) string {
	switch status {
	case CoverageStatusVulnerable:
		return FrontierStatusVulnerable
	case CoverageStatusWaived:
		return FrontierStatusWaived
	case CoverageStatusOutOfScope:
		return FrontierStatusOutOfScope
	case CoverageStatusOpen:
		return FrontierStatusOpen
	default:
		return FrontierStatusVerified
	}
}

// SetFrontierCellStatus updates one cell of a task's frontier matrix.
func (d *DB) SetFrontierCellStatus(taskID, cellID int64, status string) (bool, error) {
	if taskID <= 0 || cellID <= 0 {
		return false, fmt.Errorf("%w: task id and cell id must be positive", ErrCoverageInvalid)
	}
	normalized, err := normalizeFrontierStatus(status)
	if err != nil {
		return false, err
	}
	result, err := d.Exec(`UPDATE coverage_frontier SET status=$3, updated_at=now() WHERE id=$2 AND task_id=$1`, taskID, cellID, normalized)
	if err != nil {
		return false, err
	}
	rows, _ := result.RowsAffected()
	return rows > 0, nil
}

// ListCoverageEntries returns one task's ledger entries newest first.
func (d *DB) ListCoverageEntries(taskID int64) ([]CoverageEntry, error) {
	rows, err := d.Query(`
SELECT id, task_id, asset_id, surface, risk_class, status, notes, updated_by, created_at, updated_at
FROM task_coverage WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []CoverageEntry{}
	for rows.Next() {
		var entry CoverageEntry
		var assetID sql.NullInt64
		if err := rows.Scan(&entry.ID, &entry.TaskID, &assetID, &entry.Surface, &entry.RiskClass,
			&entry.Status, &entry.Notes, &entry.UpdatedBy, &entry.CreatedAt, &entry.UpdatedAt); err != nil {
			return nil, err
		}
		if assetID.Valid {
			id := assetID.Int64
			entry.AssetID = &id
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// ListCoverageFrontier returns one task's frontier cells in stable matrix order.
func (d *DB) ListCoverageFrontier(taskID int64) ([]FrontierCell, error) {
	rows, err := d.Query(`
SELECT id, task_id, asset_id, surface, risk_area, actor, status, updated_at
FROM coverage_frontier WHERE task_id=$1
ORDER BY asset_id, risk_area, actor, id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cells := []FrontierCell{}
	for rows.Next() {
		var cell FrontierCell
		if err := rows.Scan(&cell.ID, &cell.TaskID, &cell.AssetID, &cell.Surface, &cell.RiskArea,
			&cell.Actor, &cell.Status, &cell.UpdatedAt); err != nil {
			return nil, err
		}
		cells = append(cells, cell)
	}
	return cells, rows.Err()
}

// CoverageSummary reads the ledger and frontier for one task in a fixed number
// of batched queries (no per-entry or per-asset round trips). In coverage mode
// it materializes missing cells first.
func (d *DB) CoverageSummary(taskID int64) (*CoverageSummary, error) {
	summary := &CoverageSummary{
		TaskID:            taskID,
		TaskMode:          TaskModeGoal,
		Entries:           []CoverageEntry{},
		Gaps:              []CoverageEntry{},
		UnexaminedClasses: []string{},
		Frontier:          []FrontierCell{},
	}
	if taskID <= 0 {
		return summary, nil
	}
	mode, err := d.TaskMode(taskID)
	if err != nil {
		return nil, err
	}
	summary.TaskMode = mode
	if mode == TaskModeCoverage {
		if _, err := d.EnsureCoverageFrontier(taskID); err != nil {
			return nil, err
		}
	}
	entries, err := d.ListCoverageEntries(taskID)
	if err != nil {
		return nil, err
	}
	summary.Entries = entries
	examinedClasses := map[string]bool{}
	for _, entry := range entries {
		switch entry.Status {
		case CoverageStatusExamined:
			summary.Examined++
		case CoverageStatusRuledOut:
			summary.RuledOut++
		case CoverageStatusOpen:
			summary.Open++
			summary.Gaps = append(summary.Gaps, entry)
			continue
		case CoverageStatusVulnerable:
			summary.Vulnerable++
		case CoverageStatusWaived:
			summary.Waived++
		case CoverageStatusOutOfScope:
			summary.OutOfScope++
		}
		examinedClasses[strings.ToLower(strings.TrimSpace(entry.RiskClass))] = true
	}
	summary.Total = len(entries)
	for _, riskClass := range DefaultCoverageRiskClasses {
		if !examinedClasses[strings.ToLower(riskClass)] {
			summary.UnexaminedClasses = append(summary.UnexaminedClasses, strings.ToLower(riskClass))
		}
	}
	cells, err := d.ListCoverageFrontier(taskID)
	if err != nil {
		return nil, err
	}
	summary.Frontier = cells
	summary.FrontierTotal = len(cells)
	for _, cell := range cells {
		switch cell.Status {
		case FrontierStatusOpen:
			summary.FrontierOpen++
		case FrontierStatusInProgress:
			summary.FrontierInProgress++
		case FrontierStatusVerified:
			summary.FrontierVerified++
		case FrontierStatusVulnerable:
			summary.FrontierVulnerable++
		case FrontierStatusOutOfScope:
			summary.FrontierOutOfScope++
		case FrontierStatusWaived:
			summary.FrontierWaived++
		}
	}
	summary.CoverageComplete = summary.FrontierOpen == 0 && summary.FrontierInProgress == 0
	if summary.FrontierTotal > 0 {
		complete := summary.FrontierVerified + summary.FrontierVulnerable + summary.FrontierOutOfScope + summary.FrontierWaived
		summary.CompletenessPct = float64(complete) / float64(summary.FrontierTotal) * 100
	} else if summary.Total > 0 {
		complete := summary.Total - summary.Open
		summary.CompletenessPct = float64(complete) / float64(summary.Total) * 100
	}
	return summary, nil
}

// CoverageCompletionBlocked reports whether a coverage-mode task still has
// open or in_progress frontier cells. Goal-mode tasks are never blocked.
func (d *DB) CoverageCompletionBlocked(taskID int64) (bool, error) {
	if taskID <= 0 {
		return false, nil
	}
	mode, err := d.TaskMode(taskID)
	if err != nil {
		return false, err
	}
	if mode != TaskModeCoverage {
		return false, nil
	}
	if _, err := d.EnsureCoverageFrontier(taskID); err != nil {
		return false, err
	}
	var open int
	if err := d.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1 AND status IN ('open','in_progress')`, taskID).Scan(&open); err != nil {
		return false, err
	}
	return open > 0, nil
}

func (s *ExplorationStore) TaskMode(taskID int64) (string, error) {
	return s.db.TaskMode(taskID)
}

func (s *ExplorationStore) CoverageSummary(taskID int64) (*CoverageSummary, error) {
	return s.db.CoverageSummary(taskID)
}

func (s *ExplorationStore) RecordCoverageEntry(input CoverageEntryInput) (*CoverageEntry, error) {
	return s.db.RecordCoverageEntry(input)
}

func (s *ExplorationStore) EnsureCoverageFrontier(taskID int64, options ...CoverageFrontierOptions) (int64, error) {
	return s.db.EnsureCoverageFrontier(taskID, options...)
}

func (s *ExplorationStore) CoverageCompletionBlocked(taskID int64) (bool, error) {
	return s.db.CoverageCompletionBlocked(taskID)
}

func (s *AssetStore) CoverageSummary(taskID int64) (*CoverageSummary, error) {
	return s.db.CoverageSummary(taskID)
}

func (s *AssetStore) MaterializeCoverageFrontier(taskID int64, options ...CoverageFrontierOptions) (int64, error) {
	return s.db.MaterializeCoverageFrontier(taskID, options...)
}

func (s *AssetStore) EnsureCoverageFrontier(taskID int64, options ...CoverageFrontierOptions) (int64, error) {
	return s.db.EnsureCoverageFrontier(taskID, options...)
}
