package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type scopedCoverageAsset struct {
	ID      string
	Surface string
}

func (store *Store) TaskMode(taskID string) (string, error) {
	if taskID == "" {
		return TaskModeGoal, nil
	}
	var mode string
	err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(task_mode, '') FROM tasks WHERE id = {:id} AND deleted_at = ''`,
	).Bind(dbx.Params{"id": taskID}).Row(&mode)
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

func (store *Store) SetTaskMode(taskID, mode string) error {
	if taskID == "" {
		return fmt.Errorf("%w: task id must be non-empty", ErrCoverageInvalid)
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = TaskModeGoal
	}
	if mode != TaskModeGoal && mode != TaskModeCoverage {
		return fmt.Errorf("%w: task_mode must be goal or coverage (got %q)", ErrCoverageInvalid, mode)
	}
	err := store.withTransaction("set task mode", func(txApp core.App) error {
		record, err := txApp.FindFirstRecordByFilter(
			"tasks",
			"id = {:id} && deleted_at = ''",
			dbx.Params{"id": taskID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task %s not found", taskID)
		}
		if err != nil {
			return err
		}
		record.Set("task_mode", mode)
		return txApp.Save(record)
	})
	if err != nil {
		return err
	}
	if mode == TaskModeCoverage {
		_, err = store.EnsureCoverageFrontier(taskID)
		return err
	}
	return nil
}

func (store *Store) EnsureCoverageFrontier(taskID string, options ...CoverageFrontierOptions) (int64, error) {
	if taskID == "" {
		return 0, nil
	}
	mode, err := store.TaskMode(taskID)
	if err != nil {
		return 0, err
	}
	if mode != TaskModeCoverage {
		return 0, nil
	}
	return store.MaterializeCoverageFrontier(taskID, options...)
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

func (store *Store) MaterializeCoverageFrontier(taskID string, options ...CoverageFrontierOptions) (int64, error) {
	if taskID == "" {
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
	var inserted int64
	err := store.withTransaction("materialize coverage frontier", func(txApp core.App) error {
		inserted = 0
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT DISTINCT asset.id,
       COALESCE(NULLIF(asset.url, ''), NULLIF(asset.domain, ''), NULLIF(asset.ip, ''),
                NULLIF(asset.app_name, ''), NULLIF(asset.root_domain, ''),
                NULLIF(asset.service_name, ''), 'asset-' || asset.id)
FROM assets asset
WHERE EXISTS (
        SELECT 1 FROM json_each(CASE WHEN json_valid(asset.task_ids) THEN asset.task_ids ELSE '[]' END)
        WHERE json_each.value = {:task}
      )
   OR EXISTS (
        SELECT 1 FROM task_scope scope
        WHERE scope.task_id = {:task} AND ` + taskScopeMatchSQL("asset", "scope") + `
      )
ORDER BY asset.id`).Bind(dbx.Params{"task": taskID}).Rows()
		if err != nil {
			return err
		}
		var scoped []scopedCoverageAsset
		for rows.Next() {
			var asset scopedCoverageAsset
			if err := rows.Scan(&asset.ID, &asset.Surface); err != nil {
				rows.Close()
				return err
			}
			scoped = append(scoped, asset)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		existing := map[string]bool{}
		cellRows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT asset_id, risk_area, actor FROM coverage_frontier WHERE task_id = {:task}`,
		).Bind(dbx.Params{"task": taskID}).Rows()
		if err != nil {
			return err
		}
		for cellRows.Next() {
			var assetID, riskArea, actor string
			if err := cellRows.Scan(&assetID, &riskArea, &actor); err != nil {
				cellRows.Close()
				return err
			}
			existing[assetID+"\x00"+riskArea+"\x00"+actor] = true
		}
		if err := cellRows.Err(); err != nil {
			cellRows.Close()
			return err
		}
		cellRows.Close()

		for _, asset := range scoped {
			for _, riskArea := range riskClasses {
				for _, actor := range actors {
					if existing[asset.ID+"\x00"+riskArea+"\x00"+actor] {
						continue
					}
					if _, err := createRecord(txApp, "coverage_frontier", map[string]any{
						"task_id":   taskID,
						"asset_id":  asset.ID,
						"surface":   asset.Surface,
						"risk_area": riskArea,
						"actor":     actor,
						"status":    FrontierStatusOpen,
					}); err != nil {
						return err
					}
					inserted++
				}
			}
		}
		return nil
	})
	return inserted, err
}

func (store *Store) RecordCoverageEntry(input CoverageEntryInput) (*CoverageEntry, error) {
	if input.TaskID == "" {
		return nil, fmt.Errorf("%w: task_id must be non-empty", ErrCoverageInvalid)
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
	if input.AssetID != nil && strings.TrimSpace(*input.AssetID) == "" {
		return nil, fmt.Errorf("%w: asset_id must be non-empty", ErrCoverageInvalid)
	}
	updatedBy := strings.TrimSpace(input.UpdatedBy)
	if updatedBy == "" {
		updatedBy = "worker"
	}
	if _, err := store.EnsureCoverageFrontier(input.TaskID); err != nil {
		return nil, err
	}
	assetID := ""
	if input.AssetID != nil {
		assetID = *input.AssetID
	}
	var entry CoverageEntry
	err = store.withTransaction("record coverage entry", func(txApp core.App) error {
		record, err := createRecord(txApp, "task_coverage", map[string]any{
			"task_id":    input.TaskID,
			"asset_id":   assetID,
			"surface":    surface,
			"risk_class": riskClass,
			"status":     status,
			"notes":      strings.TrimSpace(input.Notes),
			"updated_by": updatedBy,
		})
		if err != nil {
			return err
		}
		entry = CoverageEntry{
			ID:        record.Id,
			TaskID:    input.TaskID,
			Surface:   surface,
			RiskClass: riskClass,
			Status:    status,
			Notes:     strings.TrimSpace(input.Notes),
			UpdatedBy: updatedBy,
			CreatedAt: record.GetDateTime("created").Time(),
			UpdatedAt: record.GetDateTime("updated").Time(),
		}
		if assetID != "" {
			value := assetID
			entry.AssetID = &value
		}
		frontierStatus := frontierStatusForCoverage(status)
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM coverage_frontier
WHERE task_id = {:task} AND LOWER(risk_area) = LOWER({:risk})
  AND (({:asset} <> '' AND asset_id = {:asset}) OR ({:asset} = '' AND surface = {:surface}))
  AND status IN ('open','in_progress')`).Bind(dbx.Params{
			"task": input.TaskID, "risk": riskClass, "asset": assetID, "surface": surface,
		}).Rows()
		if err != nil {
			return err
		}
		var cellIDs []string
		for rows.Next() {
			var cellID string
			if err := rows.Scan(&cellID); err != nil {
				rows.Close()
				return err
			}
			cellIDs = append(cellIDs, cellID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, cellID := range cellIDs {
			cell, err := txApp.FindRecordById("coverage_frontier", cellID)
			if err != nil {
				return err
			}
			cell.Set("status", frontierStatus)
			if err := txApp.Save(cell); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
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

func (store *Store) SetFrontierCellStatus(taskID, cellID, status string) (bool, error) {
	if taskID == "" || cellID == "" {
		return false, fmt.Errorf("%w: task id and cell id must be non-empty", ErrCoverageInvalid)
	}
	normalized, err := normalizeFrontierStatus(status)
	if err != nil {
		return false, err
	}
	changed := false
	err = store.withTransaction("set frontier cell status", func(txApp core.App) error {
		changed = false
		record, err := txApp.FindFirstRecordByFilter(
			"coverage_frontier",
			"id = {:id} && task_id = {:task}",
			dbx.Params{"id": cellID, "task": taskID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("status", normalized)
		if err := txApp.Save(record); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed, err
}

func (store *Store) ListCoverageEntries(taskID string) ([]CoverageEntry, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, task_id, COALESCE(asset_id, ''), surface, risk_class, status,
       COALESCE(notes, ''), COALESCE(updated_by, ''), COALESCE(created, ''), COALESCE(updated, '')
FROM task_coverage WHERE task_id = {:task}
ORDER BY created DESC, rowid DESC`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CoverageEntry{}
	for rows.Next() {
		var entry CoverageEntry
		var assetID, createdAt, updatedAt string
		if err := rows.Scan(
			&entry.ID, &entry.TaskID, &assetID, &entry.Surface, &entry.RiskClass,
			&entry.Status, &entry.Notes, &entry.UpdatedBy, &createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		if assetID != "" {
			value := assetID
			entry.AssetID = &value
		}
		entry.CreatedAt = parsePBTime(createdAt)
		entry.UpdatedAt = parsePBTime(updatedAt)
		out = append(out, entry)
	}
	return out, rows.Err()
}

func (store *Store) ListCoverageFrontier(taskID string) ([]FrontierCell, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, task_id, COALESCE(asset_id, ''), surface, risk_area, actor, status, COALESCE(updated, '')
FROM coverage_frontier WHERE task_id = {:task}
ORDER BY asset_id, risk_area, actor, rowid`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FrontierCell{}
	for rows.Next() {
		var cell FrontierCell
		var updatedAt string
		if err := rows.Scan(
			&cell.ID, &cell.TaskID, &cell.AssetID, &cell.Surface, &cell.RiskArea,
			&cell.Actor, &cell.Status, &updatedAt,
		); err != nil {
			return nil, err
		}
		cell.UpdatedAt = parsePBTime(updatedAt)
		out = append(out, cell)
	}
	return out, rows.Err()
}

func (store *Store) CoverageSummary(taskID string) (*CoverageSummary, error) {
	summary := &CoverageSummary{
		TaskID:            taskID,
		TaskMode:          TaskModeGoal,
		Entries:           []CoverageEntry{},
		Gaps:              []CoverageEntry{},
		UnexaminedClasses: []string{},
		Frontier:          []FrontierCell{},
	}
	if taskID == "" {
		return summary, nil
	}
	mode, err := store.TaskMode(taskID)
	if err != nil {
		return nil, err
	}
	summary.TaskMode = mode
	if mode == TaskModeCoverage {
		if _, err := store.EnsureCoverageFrontier(taskID); err != nil {
			return nil, err
		}
	}
	entries, err := store.ListCoverageEntries(taskID)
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
	cells, err := store.ListCoverageFrontier(taskID)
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

func (store *Store) CoverageCompletionBlocked(taskID string) (bool, error) {
	if taskID == "" {
		return false, nil
	}
	mode, err := store.TaskMode(taskID)
	if err != nil {
		return false, err
	}
	if mode != TaskModeCoverage {
		return false, nil
	}
	if _, err := store.EnsureCoverageFrontier(taskID); err != nil {
		return false, err
	}
	var open int
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM coverage_frontier WHERE task_id = {:task} AND status IN ('open','in_progress')`,
	).Bind(dbx.Params{"task": taskID}).Row(&open); err != nil {
		return false, err
	}
	return open > 0, nil
}

func (exploration *ExplorationStore) TaskMode(taskID string) (string, error) {
	return exploration.store.TaskMode(taskID)
}

func (exploration *ExplorationStore) CoverageSummary(taskID string) (*CoverageSummary, error) {
	return exploration.store.CoverageSummary(taskID)
}

func (exploration *ExplorationStore) RecordCoverageEntry(input CoverageEntryInput) (*CoverageEntry, error) {
	return exploration.store.RecordCoverageEntry(input)
}

func (exploration *ExplorationStore) EnsureCoverageFrontier(taskID string, options ...CoverageFrontierOptions) (int64, error) {
	return exploration.store.EnsureCoverageFrontier(taskID, options...)
}

func (exploration *ExplorationStore) CoverageCompletionBlocked(taskID string) (bool, error) {
	return exploration.store.CoverageCompletionBlocked(taskID)
}

func (assets *AssetStore) CoverageSummary(taskID string) (*CoverageSummary, error) {
	return assets.store.CoverageSummary(taskID)
}

func (assets *AssetStore) MaterializeCoverageFrontier(taskID string, options ...CoverageFrontierOptions) (int64, error) {
	return assets.store.MaterializeCoverageFrontier(taskID, options...)
}

func (assets *AssetStore) EnsureCoverageFrontier(taskID string, options ...CoverageFrontierOptions) (int64, error) {
	return assets.store.EnsureCoverageFrontier(taskID, options...)
}
