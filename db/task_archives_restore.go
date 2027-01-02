package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var taskArchiveAllowedTables = map[string]bool{
	"tasks": true, "explorations": true, "exploration_nodes": true, "exploration_edges": true,
	"exploration_anchors": true, "task_constraints": true, "activity": true, "task_relations": true,
	"task_asset_links": true, "task_llm_profiles": true, "task_scope": true, "findings": true,
	"finding_traffic_bindings": true, "traffic_evidence_snapshots": true, "llm_records": true,
	"llm_usage": true, "skill_usage": true, "tool_usage": true, "intercept_pending": true,
	"side_question_sessions": true, "side_question_requests": true, "assets": true,
}

func (store *Store) CompleteTaskArchive(archiveID string, snapshot *TaskArchiveSnapshot, archivePath, sha256 string, originalSize, compressedSize int64) error {
	if snapshot == nil || snapshot.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	countsRaw, err := json.Marshal(snapshot.DataCounts)
	if err != nil {
		return err
	}
	statsRaw, err := json.Marshal(snapshot.AggregateStats)
	if err != nil {
		return err
	}
	return store.withTransaction("complete task archive", func(txApp core.App) error {
		archive, err := txApp.FindRecordById("task_archives", archiveID)
		if err != nil {
			return err
		}
		taskID := archive.GetString("task_id")
		task, err := txApp.FindRecordById("tasks", taskID)
		if err != nil {
			return err
		}
		explorationID := task.GetString("exploration_id")
		if archive.GetString("state") != Archiving || taskID != snapshot.TaskID || explorationID != snapshot.ExplorationID {
			return fmt.Errorf("%w: archive snapshot identity/state mismatch", ErrTaskArchiveState)
		}
		var dependent string
		err = txApp.NonconcurrentDB().NewQuery(`
SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id = relation.task_id AND COALESCE(child.deleted_at, '') = ''
WHERE relation.source_task_id = {:task}
LIMIT 1`).Bind(dbx.Params{"task": taskID}).Row(&dependent)
		if err == nil {
			return fmt.Errorf("%w: task %s", ErrTaskArchiveDependent, dependent)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		params := dbx.Params{"task": taskID, "exploration": explorationID}
		for _, statement := range []struct {
			collection string
			condition  string
		}{
			{"intercept_pending", "COALESCE(task_id, '') = {:task}"},
			{"llm_records", "COALESCE(task_id, '') = {:task}"},
			{"llm_usage", "COALESCE(task_id, '') = {:task} OR exploration_id = {:exploration}"},
			{"skill_usage", "task_id = {:task} OR exploration_id = {:exploration}"},
			{"tool_usage", "task_id = {:task} OR exploration_id = {:exploration}"},
			{"side_question_requests", "session_key IN (SELECT session_key FROM side_question_sessions WHERE task_id = {:task})"},
			{"side_question_sessions", "task_id = {:task}"},
			{"finding_retests", "finding_id IN (SELECT id FROM findings WHERE task_id = {:task})"},
			{"finding_traffic_bindings", "finding_id IN (SELECT id FROM findings WHERE task_id = {:task})"},
			{"findings", "task_id = {:task}"},
			{"task_relations", "task_id = {:task} OR source_task_id = {:task}"},
			{"task_asset_links", "task_id = {:task}"},
			{"task_llm_profiles", "task_id = {:task}"},
			{"task_scope", "task_id = {:task}"},
			{"task_constraints", "exploration_id = {:exploration}"},
			{"activity", "exploration_id = {:exploration}"},
			{"exploration_edges", "exploration_id = {:exploration}"},
			{"exploration_anchors", "node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id = {:exploration})"},
			{"exploration_nodes", "exploration_id = {:exploration}"},
		} {
			if err := deleteRecordsWhere(txApp, statement.collection, statement.condition, params); err != nil {
				return fmt.Errorf("compact %s: %w", statement.collection, err)
			}
		}
		if err := detachAndDeleteArchivedAssets(txApp, taskID, snapshot.ExclusiveAssetIDs); err != nil {
			return err
		}
		exploration, err := txApp.FindRecordById("explorations", explorationID)
		if err != nil {
			return err
		}
		exploration.Set("description", "")
		exploration.Set("goal", "")
		exploration.Set("status", "open")
		if err := txApp.Save(exploration); err != nil {
			return err
		}
		task.Set("name", "")
		task.Set("category_id", "")
		task.Set("description", "")
		task.Set("goal", "")
		task.Set("paused", true)
		task.Set("queued", false)
		task.Set("queued_at", "")
		task.Set("queue_mode", "")
		task.Set("llm_profile_id", "")
		task.Set("active_llm_profile_id", "")
		task.Set("llm_chain_revision", task.GetInt("llm_chain_revision")+1)
		task.Set("company_id", "")
		task.Set("parent_ref", "")
		task.Set("timeout_seconds", 0)
		task.Set("coverage_enabled", true)
		task.Set("pinned_at", "")
		task.Set("first_run_at", "")
		task.Set("deadline_at", "")
		task.Set("archived_at", pbNow())
		task.Set("deleted_at", pbNow())
		if err := txApp.Save(task); err != nil {
			return err
		}
		archive.Set("state", ArchiveReady)
		archive.Set("phase", "complete")
		archive.Set("progress", 100)
		archive.Set("error", "")
		archive.Set("archive_path", archivePath)
		archive.Set("sha256", sha256)
		archive.Set("original_size", originalSize)
		archive.Set("compressed_size", compressedSize)
		archive.Set("data_counts", string(countsRaw))
		archive.Set("aggregate_stats", string(statsRaw))
		archive.Set("format_version", snapshot.FormatVersion)
		archive.Set("archived_at", pbNow())
		archive.Set("warnings", "[]")
		return txApp.Save(archive)
	})
}

func detachAndDeleteArchivedAssets(txApp core.App, taskID string, exclusiveAssetIDs []string) error {
	exclusive := make(map[string]bool, len(exclusiveAssetIDs))
	for _, id := range exclusiveAssetIDs {
		exclusive[id] = true
	}
	rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM assets WHERE EXISTS (
  SELECT 1 FROM json_each(CASE WHEN json_valid(task_ids) THEN task_ids ELSE '[]' END)
  WHERE json_each.value = {:task}
)`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return err
	}
	var assetIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		assetIDs = append(assetIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, assetID := range assetIDs {
		record, err := txApp.FindRecordById("assets", assetID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		taskIDs := record.GetStringSlice("task_ids")
		remaining := make([]string, 0, len(taskIDs))
		for _, candidate := range taskIDs {
			if candidate != taskID {
				remaining = append(remaining, candidate)
			}
		}
		if exclusive[assetID] && record.GetString("company_id") == "" && !assetSharedWithOtherTask(txApp, assetID, taskID, taskIDs) {
			if err := txApp.Delete(record); err != nil {
				return err
			}
			continue
		}
		if len(remaining) == len(taskIDs) {
			continue
		}
		record.Set("task_ids", remaining)
		if err := txApp.Save(record); err != nil {
			return err
		}
	}
	return nil
}

func (store *Store) RestoreTaskArchive(archiveID string, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	return store.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, nil)
}

func (store *Store) RestoreTaskArchiveWithLLMRecords(archiveID string, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64, llmRecords io.Reader) ([]string, error) {
	if llmRecords == nil {
		return nil, errors.New("nil streamed LLM record reader")
	}
	readers := map[string]io.Reader{}
	if snapshot != nil && snapshot.StreamedTables["llm_records"] != "" {
		readers["llm_records"] = llmRecords
	}
	return store.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, readers)
}

func (store *Store) RestoreTaskArchiveWithStreams(archiveID string, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64, readers map[string]io.Reader) ([]string, error) {
	return store.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, readers)
}

func (store *Store) RestoreTaskArchiveFromDirectory(archiveID string, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64, extractedDir string) ([]string, error) {
	if err := validateTaskArchiveSnapshot(snapshot, nil, true); err != nil {
		return nil, err
	}
	readers := make(map[string]io.Reader, len(snapshot.StreamedTables))
	var files []*os.File
	defer func() {
		for _, file := range files {
			_ = file.Close()
		}
	}()
	for table, relative := range snapshot.StreamedTables {
		path := filepath.Join(extractedDir, filepath.FromSlash(relative))
		resolved, err := filepath.Rel(extractedDir, path)
		if err != nil || resolved == ".." || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("%w: unsafe streamed archive path %q", ErrTaskArchiveFormatMismatch, relative)
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("%w: open streamed %s: %v", ErrTaskArchiveFormatMismatch, table, err)
		}
		files = append(files, file)
		readers[table] = file
	}
	return store.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, readers)
}

func validateTaskArchiveSnapshot(snapshot *TaskArchiveSnapshot, readers map[string]io.Reader, allowDirectory bool) error {
	if snapshot == nil || snapshot.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	for table := range snapshot.StreamedTables {
		if !taskArchiveAllowedTables[table] {
			return fmt.Errorf("%w: unknown streamed table %q", ErrTaskArchiveFormatMismatch, table)
		}
		if snapshot.StreamedTables[table] != taskArchiveJSONLPath(table) {
			return fmt.Errorf("%w: unsupported streamed table metadata for %s", ErrTaskArchiveFormatMismatch, table)
		}
		if !allowDirectory && (readers == nil || readers[table] == nil) {
			return fmt.Errorf("%w: streamed %s data is missing", ErrTaskArchiveFormatMismatch, table)
		}
	}
	for table := range snapshot.Tables {
		if !taskArchiveAllowedTables[table] {
			return fmt.Errorf("%w: unknown archive table %q", ErrTaskArchiveFormatMismatch, table)
		}
	}
	return nil
}

func (store *Store) restoreTaskArchive(archiveID string, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64, readers map[string]io.Reader) ([]string, error) {
	if err := validateTaskArchiveSnapshot(snapshot, readers, false); err != nil {
		return nil, err
	}
	var warnings []string
	err := store.withTransaction("restore task archive", func(txApp core.App) error {
		warnings = []string{}
		archive, err := txApp.FindRecordById("task_archives", archiveID)
		if err != nil {
			return err
		}
		taskID := archive.GetString("task_id")
		task, err := txApp.FindRecordById("tasks", taskID)
		if err != nil {
			return err
		}
		explorationID := task.GetString("exploration_id")
		if archive.GetString("state") != Restoring || taskID != snapshot.TaskID || explorationID != snapshot.ExplorationID {
			return fmt.Errorf("%w: restore snapshot identity/state mismatch", ErrTaskArchiveState)
		}
		tables := make(map[string][]map[string]any, len(taskArchiveTables))
		for _, table := range taskArchiveTables {
			if table == "llm_records" {
				continue
			}
			rows, err := readTaskArchiveTable(snapshot, table, readers)
			if err != nil {
				return err
			}
			tables[table] = rows
		}
		assetMap, assetWarnings, err := restoreArchiveAssets(txApp, taskID, tables["assets"])
		if err != nil {
			return err
		}
		warnings = append(warnings, assetWarnings...)
		taskRows := tables["tasks"]
		if len(taskRows) != 1 {
			return fmt.Errorf("restore task row: expected one row")
		}
		if err := restoreExplorationStub(txApp, explorationID, tables["explorations"]); err != nil {
			return err
		}
		if err := restoreTaskStub(txApp, taskID, taskRows[0], remainingTimeoutSeconds, &warnings); err != nil {
			return err
		}
		if err := remapArchiveAssetReferences(tables, assetMap); err != nil {
			return err
		}
		normalizeArchivedFindingVersions(tables["findings"])
		for _, table := range []string{"exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity"} {
			if err := insertArchiveRows(txApp, table, tables[table]); err != nil {
				return fmt.Errorf("restore %s: %w", table, err)
			}
		}
		relationWarnings, err := restoreTaskRelations(txApp, taskID, tables["task_relations"])
		if err != nil {
			return err
		}
		warnings = append(warnings, relationWarnings...)
		for _, table := range []string{"side_question_sessions", "side_question_requests"} {
			if err := insertArchiveRows(txApp, table, tables[table]); err != nil {
				return fmt.Errorf("restore %s: %w", table, err)
			}
		}
		scopeWarnings, err := restoreTaskScopes(txApp, taskID, tables["task_scope"])
		if err != nil {
			return err
		}
		warnings = append(warnings, scopeWarnings...)
		profileWarnings, err := restoreTaskLLMProfiles(txApp, taskID, tables["task_llm_profiles"])
		if err != nil {
			return err
		}
		warnings = append(warnings, profileWarnings...)
		for _, table := range []string{"task_asset_links", "findings"} {
			if err := insertArchiveRows(txApp, table, tables[table]); err != nil {
				return fmt.Errorf("restore %s: %w", table, err)
			}
		}
		if err := restoreFindingTrafficTx(txApp, snapshot, tables["traffic_evidence_snapshots"], tables["finding_traffic_bindings"]); err != nil {
			return fmt.Errorf("restore finding traffic: %w", err)
		}
		if err := restoreLLMRecords(txApp, snapshot, readers); err != nil {
			return fmt.Errorf("restore llm_records: %w", err)
		}
		for _, table := range []string{"llm_usage", "skill_usage", "tool_usage"} {
			if err := insertArchiveRows(txApp, table, tables[table]); err != nil {
				return fmt.Errorf("restore %s: %w", table, err)
			}
		}
		if err := restoreInterceptRows(txApp, tables["intercept_pending"]); err != nil {
			return err
		}
		warningsRaw, _ := json.Marshal(warnings)
		archive.Set("warnings", string(warningsRaw))
		archive.Set("phase", "database_restored")
		archive.Set("progress", 85)
		archive.Set("error", "")
		return txApp.Save(archive)
	})
	if err != nil {
		return nil, err
	}
	return warnings, nil
}

func restoreLLMRecords(txApp core.App, snapshot *TaskArchiveSnapshot, readers map[string]io.Reader) error {
	var count int64
	if snapshot.StreamedTables["llm_records"] != "" {
		decoder := json.NewDecoder(readers["llm_records"])
		for {
			var row map[string]any
			if err := decoder.Decode(&row); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return err
			}
			if row == nil {
				return errors.New("streamed archive row must be a JSON object")
			}
			if err := insertArchiveRecord(txApp, "llm_records", row, true, false); err != nil {
				return err
			}
			count++
		}
	} else {
		rows, err := readTaskArchiveTable(snapshot, "llm_records", readers)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err := insertArchiveRecord(txApp, "llm_records", row, true, false); err != nil {
				return err
			}
			count++
		}
	}
	if expected, ok := snapshot.DataCounts["llm_records"]; ok && count != expected {
		return fmt.Errorf("row count %d does not match manifest %d", count, expected)
	}
	return nil
}

func readTaskArchiveTable(snapshot *TaskArchiveSnapshot, table string, readers map[string]io.Reader) ([]map[string]any, error) {
	if relative, ok := snapshot.StreamedTables[table]; ok && relative != "" {
		reader := readers[table]
		if reader == nil {
			return nil, fmt.Errorf("%w: streamed %s data is missing", ErrTaskArchiveFormatMismatch, table)
		}
		rows, err := decodeJSONLArchiveRows(reader)
		if err != nil {
			return nil, err
		}
		if expected, ok := snapshot.DataCounts[table]; ok && int64(len(rows)) != expected {
			return nil, fmt.Errorf("restore %s: row count %d does not match manifest %d", table, len(rows), expected)
		}
		return rows, nil
	}
	raw := snapshot.Tables[table]
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "[]" {
		return nil, nil
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("decode archived %s: %w", table, err)
	}
	return rows, nil
}

func decodeJSONLArchiveRows(reader io.Reader) ([]map[string]any, error) {
	decoder := json.NewDecoder(reader)
	var rows []map[string]any
	for {
		var row map[string]any
		if err := decoder.Decode(&row); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		if row == nil {
			return nil, errors.New("streamed archive row must be a JSON object")
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func archiveRowString(row map[string]any, key string) string {
	value, exists := row[key]
	if !exists || value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}

func archiveRowInt64(row map[string]any, key string) int64 {
	value, exists := row[key]
	if !exists || value == nil {
		return 0
	}
	switch typed := value.(type) {
	case float64:
		return int64(typed)
	case int64:
		return typed
	case int:
		return int64(typed)
	case json.Number:
		parsed, _ := typed.Int64()
		return parsed
	case string:
		var parsed int64
		_, _ = fmt.Sscan(typed, &parsed)
		return parsed
	default:
		return 0
	}
}

func archiveRowStrings(row map[string]any, key string) []string {
	value, exists := row[key]
	if !exists || value == nil {
		return nil
	}
	switch typed := value.(type) {
	case []string:
		return typed
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok && text != "" {
				out = append(out, text)
			}
		}
		return out
	case string:
		return decodeStringArray(typed)
	default:
		return nil
	}
}

func archiveRecordID(id string) bool {
	if len(id) != core.DefaultIdLength {
		return false
	}
	for _, character := range id {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func archiveRecordExists(app core.App, collectionName, id string) bool {
	if id == "" {
		return false
	}
	record, err := app.FindRecordById(collectionName, id)
	return err == nil && record != nil
}

func insertArchiveRecord(txApp core.App, collectionName string, row map[string]any, preserveID, skipExisting bool) error {
	id := archiveRowString(row, "id")
	if preserveID {
		if !archiveRecordID(id) {
			return fmt.Errorf("archived %s record has invalid id %q", collectionName, id)
		}
		if archiveRecordExists(txApp, collectionName, id) {
			if skipExisting {
				return nil
			}
			return fmt.Errorf("restore %s: record %s already exists", collectionName, id)
		}
	}
	collection, err := txApp.FindCachedCollectionByNameOrId(collectionName)
	if err != nil {
		return err
	}
	record := core.NewRecord(collection)
	if preserveID {
		record.Id = id
	}
	if err := applyArchiveRecordFields(record, row); err != nil {
		return fmt.Errorf("restore %s: %w", collectionName, err)
	}
	if err := txApp.SaveNoValidate(record); err != nil {
		if skipExisting && isArchiveUniqueConflict(err) {
			return nil
		}
		return fmt.Errorf("restore %s: %w", collectionName, err)
	}
	if !preserveID {
		row["id"] = record.Id
	}
	return nil
}

func isArchiveUniqueConflict(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToUpper(err.Error())
	return strings.Contains(message, "UNIQUE CONSTRAINT FAILED")
}

func applyArchiveRecordFields(record *core.Record, row map[string]any) error {
	collection := record.Collection()
	for key, value := range row {
		if key == "id" {
			continue
		}
		field := collection.Fields.GetByName(key)
		if field != nil {
			if _, isAutodate := field.(*core.AutodateField); isAutodate {
				prepared, err := field.PrepareValue(record, value)
				if err != nil {
					return err
				}
				record.SetRaw(key, prepared)
				continue
			}
		}
		record.Set(key, value)
	}
	return nil
}

func insertArchiveRows(txApp core.App, table string, rows []map[string]any) error {
	allowed := map[string]bool{
		"exploration_nodes": true, "exploration_edges": true, "exploration_anchors": true,
		"task_constraints": true, "activity": true, "task_asset_links": true, "findings": true,
		"llm_records": true, "llm_usage": true, "skill_usage": true, "tool_usage": true,
		"side_question_sessions": true, "side_question_requests": true,
	}
	if !allowed[table] {
		return fmt.Errorf("archive restore table %q is not allowed", table)
	}
	for _, row := range rows {
		if len(row) == 0 {
			continue
		}
		if err := insertArchiveRecord(txApp, table, row, true, false); err != nil {
			return err
		}
	}
	return nil
}

func restoreExplorationStub(txApp core.App, explorationID string, rows []map[string]any) error {
	if len(rows) != 1 {
		return fmt.Errorf("restore exploration row: expected one row")
	}
	row := rows[0]
	record, err := txApp.FindRecordById("explorations", explorationID)
	if err != nil {
		return err
	}
	for _, field := range []string{"description", "goal", "status", "round_no", "created", "updated"} {
		if value, ok := row[field]; ok {
			if err := applyArchiveRecordFields(record, map[string]any{field: value}); err != nil {
				return err
			}
		}
	}
	return txApp.Save(record)
}

func restoreTaskStub(txApp core.App, taskID string, row map[string]any, remaining int64, warnings *[]string) error {
	categoryID := archiveRowString(row, "category_id")
	if categoryID != "" && !archiveRecordExists(txApp, "task_categories", categoryID) {
		row["category_id"] = ""
		*warnings = append(*warnings, fmt.Sprintf("task category %s was deleted, so it was restored as uncategorized", categoryID))
	}
	companyID := archiveRowString(row, "company_id")
	if companyID != "" && !archiveRecordExists(txApp, "companies", companyID) {
		row["company_id"] = ""
		*warnings = append(*warnings, fmt.Sprintf("task company %s was deleted, so the company link was skipped", companyID))
	}
	for _, key := range []string{"llm_profile_id", "active_llm_profile_id"} {
		profileID := archiveRowString(row, key)
		if profileID != "" && !archiveRecordExists(txApp, "llm_profiles", profileID) {
			row[key] = ""
			*warnings = append(*warnings, fmt.Sprintf("LLM configuration %s was deleted, so it was removed from the task configuration", profileID))
		}
	}
	record, err := txApp.FindRecordById("tasks", taskID)
	if err != nil {
		return err
	}
	if err := applyArchiveRecordFields(record, row); err != nil {
		return err
	}
	record.Set("queued", false)
	record.Set("queued_at", "")
	record.Set("queue_mode", "")
	record.Set("deleted_at", "")
	record.Set("archived_at", "")
	if record.GetBool("paused") && remaining > 0 {
		record.Set("deadline_at", formatPBTime(time.Now().UTC().Add(time.Duration(remaining)*time.Second)))
	}
	return txApp.Save(record)
}

func restoreArchiveAssets(txApp core.App, taskID string, rows []map[string]any) (map[string]string, []string, error) {
	mapping := make(map[string]string, len(rows))
	warnings := []string{}
	for _, row := range rows {
		oldID := archiveRowString(row, "id")
		if !archiveRecordID(oldID) {
			return nil, nil, errors.New("archived asset has invalid id")
		}
		companyID := archiveRowString(row, "company_id")
		if companyID != "" && !archiveRecordExists(txApp, "companies", companyID) {
			row["company_id"] = ""
			row["company_source"] = "explicit"
			warnings = append(warnings, fmt.Sprintf("company %s of asset %s was deleted, so it was restored as unattributed", companyID, oldID))
		}
		if existing, found, err := findArchiveAssetNaturalID(txApp, row); err != nil {
			return nil, nil, err
		} else if found {
			mapping[oldID] = existing
			if err := attachTaskToAsset(txApp, existing, taskID); err != nil {
				return nil, nil, err
			}
			continue
		}
		candidate := oldID
		preserveID := true
		if archiveRecordExists(txApp, "assets", oldID) {
			candidate = ""
			preserveID = false
		}
		row["task_ids"] = mergeArchiveTaskID(row["task_ids"], taskID)
		collection, err := txApp.FindCachedCollectionByNameOrId("assets")
		if err != nil {
			return nil, nil, err
		}
		record := core.NewRecord(collection)
		if preserveID {
			record.Id = candidate
		}
		if err := applyArchiveRecordFields(record, row); err != nil {
			return nil, nil, err
		}
		if err := txApp.SaveNoValidate(record); err != nil {
			existing, found, findErr := findArchiveAssetNaturalID(txApp, row)
			if findErr == nil && found {
				mapping[oldID] = existing
				if attachErr := attachTaskToAsset(txApp, existing, taskID); attachErr != nil {
					return nil, nil, attachErr
				}
				continue
			}
			return nil, nil, errors.Join(err, findErr)
		}
		if !preserveID {
			warnings = append(warnings, fmt.Sprintf("asset ID %s is already taken, restored as %s", oldID, record.Id))
		}
		mapping[oldID] = record.Id
	}
	return mapping, warnings, nil
}

func attachTaskToAsset(txApp core.App, assetID, taskID string) error {
	record, err := txApp.FindRecordById("assets", assetID)
	if err != nil {
		return err
	}
	taskIDs := record.GetStringSlice("task_ids")
	for _, candidate := range taskIDs {
		if candidate == taskID {
			return nil
		}
	}
	taskIDs = append(taskIDs, taskID)
	record.Set("task_ids", taskIDs)
	return txApp.SaveNoValidate(record)
}

func mergeArchiveTaskID(value any, taskID string) []string {
	out := []string{}
	seen := map[string]bool{}
	switch typed := value.(type) {
	case []string:
		for _, id := range typed {
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	case []any:
		for _, item := range typed {
			if id, ok := item.(string); ok && id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	case string:
		for _, id := range decodeStringArray(typed) {
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	if !seen[taskID] {
		out = append(out, taskID)
	}
	return out
}

func findArchiveAssetNaturalID(txApp core.App, row map[string]any) (string, bool, error) {
	typeName := archiveRowString(row, "type")
	var query string
	var params dbx.Params
	switch typeName {
	case "root_domain":
		query = `SELECT id FROM assets WHERE type = 'root_domain' AND domain = {:domain}`
		params = dbx.Params{"domain": archiveRowString(row, "domain")}
	case "ip":
		query = `SELECT id FROM assets WHERE type = 'ip' AND ip = {:ip}`
		params = dbx.Params{"ip": archiveRowString(row, "ip")}
	case "subdomain":
		query = `SELECT id FROM assets WHERE type = 'subdomain' AND domain = {:domain} AND COALESCE(record_type, '') = {:record_type}`
		params = dbx.Params{"domain": archiveRowString(row, "domain"), "record_type": archiveRowString(row, "record_type")}
	case "app":
		if bundle := archiveRowString(row, "bundle_id"); bundle != "" {
			query = `SELECT id FROM assets WHERE type = 'app' AND bundle_id = {:bundle}`
			params = dbx.Params{"bundle": bundle}
		} else {
			query = `SELECT id FROM assets WHERE type = 'app' AND COALESCE(bundle_id, '') = '' AND app_name = {:app_name}`
			params = dbx.Params{"app_name": archiveRowString(row, "app_name")}
		}
	case "service":
		if archiveRowString(row, "service_type") == "http" {
			query = `SELECT id FROM assets WHERE type = 'service' AND service_type = 'http' AND url = {:url}`
			params = dbx.Params{"url": archiveRowString(row, "url")}
		} else {
			query = `SELECT id FROM assets WHERE type = 'service' AND service_type = 'other' AND COALESCE(domain, '') = {:domain} AND COALESCE(ip, '') = {:ip} AND port = {:port} AND service_name = {:service_name}`
			params = dbx.Params{
				"domain": archiveRowString(row, "domain"), "ip": archiveRowString(row, "ip"),
				"port": archiveRowInt64(row, "port"), "service_name": archiveRowString(row, "service_name"),
			}
		}
	case "endpoint":
		query = `SELECT id FROM assets WHERE type = 'endpoint' AND url = {:url} AND method = {:method}`
		params = dbx.Params{"url": archiveRowString(row, "url"), "method": archiveRowString(row, "method")}
	default:
		return "", false, fmt.Errorf("unsupported archived asset type %q", typeName)
	}
	var id string
	err := txApp.NonconcurrentDB().NewQuery(query).Bind(params).Row(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return id, id != "", nil
}

func remapArchiveAssetReferences(tables map[string][]map[string]any, mapping map[string]string) error {
	replace := func(value any) any {
		if old, ok := value.(string); ok {
			if replacement, exists := mapping[old]; exists {
				return replacement
			}
		}
		return value
	}
	for _, table := range []string{"exploration_anchors", "task_asset_links"} {
		for _, row := range tables[table] {
			if value, ok := row["asset_id"]; ok {
				row["asset_id"] = replace(value)
			}
		}
	}
	for _, row := range tables["exploration_nodes"] {
		payload, ok := row["payload"].(map[string]any)
		if !ok {
			continue
		}
		values, ok := payload["asset_ids"].([]any)
		if !ok {
			continue
		}
		for index, value := range values {
			values[index] = replace(value)
		}
		payload["asset_ids"] = values
	}
	for _, row := range tables["findings"] {
		values, ok := row["asset_ids"].([]any)
		if !ok {
			continue
		}
		for index, value := range values {
			values[index] = replace(value)
		}
		row["asset_ids"] = values
	}
	return nil
}

func restoreTaskRelations(txApp core.App, taskID string, rows []map[string]any) ([]string, error) {
	warnings := []string{}
	for _, row := range rows {
		sourceID := archiveRowString(row, "source_task_id")
		if sourceID == "" || !liveTaskExistsPB(txApp, sourceID) {
			warnings = append(warnings, fmt.Sprintf("source task %s is unavailable, so the inheritance link was skipped", sourceID))
			continue
		}
		exists, err := txApp.FindFirstRecordByFilter("task_relations",
			"task_id = {:task} && source_task_id = {:source}",
			dbx.Params{"task": taskID, "source": sourceID})
		if err == nil && exists != nil {
			continue
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		row["task_id"] = taskID
		row["source_task_id"] = sourceID
		preserveID := archiveRecordID(archiveRowString(row, "id"))
		if preserveID && archiveRecordExists(txApp, "task_relations", archiveRowString(row, "id")) {
			preserveID = false
		}
		if err := insertArchiveRecord(txApp, "task_relations", row, preserveID, true); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func restoreTaskScopes(txApp core.App, taskID string, rows []map[string]any) ([]string, error) {
	warnings := []string{}
	for _, row := range rows {
		companyID := archiveRowString(row, "company_id")
		if companyID != "" && !archiveRecordExists(txApp, "companies", companyID) {
			warnings = append(warnings, fmt.Sprintf("company %s was deleted, so the linked scope was skipped", companyID))
			continue
		}
		row["task_id"] = taskID
		preserveID := archiveRecordID(archiveRowString(row, "id"))
		if preserveID && archiveRecordExists(txApp, "task_scope", archiveRowString(row, "id")) {
			preserveID = false
		}
		if err := insertArchiveRecord(txApp, "task_scope", row, preserveID, true); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func restoreTaskLLMProfiles(txApp core.App, taskID string, rows []map[string]any) ([]string, error) {
	warnings := []string{}
	position := 0
	for _, row := range rows {
		profileID := archiveRowString(row, "profile_id")
		if profileID == "" || !archiveRecordExists(txApp, "llm_profiles", profileID) {
			warnings = append(warnings, fmt.Sprintf("LLM configuration %s was deleted, so the configuration chain entry was skipped", profileID))
			continue
		}
		existing, err := txApp.FindFirstRecordByFilter("task_llm_profiles",
			"task_id = {:task} && profile_id = {:profile}",
			dbx.Params{"task": taskID, "profile": profileID})
		if err == nil && existing != nil {
			continue
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		row["task_id"] = taskID
		row["profile_id"] = profileID
		row["position"] = position
		preserveID := archiveRecordID(archiveRowString(row, "id"))
		if preserveID && archiveRecordExists(txApp, "task_llm_profiles", archiveRowString(row, "id")) {
			preserveID = false
		}
		if err := insertArchiveRecord(txApp, "task_llm_profiles", row, preserveID, true); err != nil {
			return nil, err
		}
		position++
	}
	return warnings, nil
}

func restoreInterceptRows(txApp core.App, rows []map[string]any) error {
	for _, row := range rows {
		if archiveRowString(row, "decision_source") == "" {
			source := "unknown"
			if archiveRowString(row, "rule_id") != "" {
				source = "rule"
			} else if strings.HasPrefix(archiveRowString(row, "reason"), "[model]") {
				source = "model"
			}
			row["decision_source"] = source
		}
		if archiveRowString(row, "status") == "pending" {
			row["status"] = "timeout"
			row["reason"] = "the approval timed out while the task was being archived"
			row["decided_at"] = pbNow()
			if audit, ok := row["audit"].(map[string]any); ok {
				audit["effective_action"] = "deny"
				audit["decision_reason"] = "the approval timed out while the task was being archived"
				audit["execution_status"] = "not_executed"
			}
		} else if audit, ok := row["audit"].(map[string]any); ok && audit["execution_status"] == "awaiting_result" {
			audit["execution_status"] = "unknown"
		}
		if err := insertArchiveRecord(txApp, "intercept_pending", row, true, false); err != nil {
			return err
		}
	}
	return nil
}

func liveTaskExistsPB(txApp core.App, id string) bool {
	if id == "" {
		return false
	}
	var exists int
	_ = txApp.NonconcurrentDB().NewQuery(
		`SELECT EXISTS(SELECT 1 FROM tasks WHERE id = {:id} AND COALESCE(deleted_at, '') = '')`,
	).Bind(dbx.Params{"id": id}).Row(&exists)
	return exists != 0
}

func normalizeArchivedFindingVersions(rows []map[string]any) {
	for _, row := range rows {
		for _, key := range []string{"evidence_version", "report_evidence_version"} {
			if row[key] == nil {
				row[key] = 0
			}
		}
	}
}

func (store *Store) DeleteTaskArchiveStub(archiveID string) error {
	return store.withTransaction("delete task archive stub", func(txApp core.App) error {
		archive, err := txApp.FindRecordById("task_archives", archiveID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if archive.GetString("state") != Deleting {
			return ErrTaskArchiveState
		}
		taskID := archive.GetString("task_id")
		var dependent string
		err = txApp.NonconcurrentDB().NewQuery(`
SELECT archive.task_id FROM task_archives archive
WHERE archive.id != {:id}
  AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(archive.source_task_ids) THEN archive.source_task_ids ELSE '[]' END)
              WHERE json_each.value = {:task})
LIMIT 1`).Bind(dbx.Params{"id": archiveID, "task": taskID}).Row(&dependent)
		if err == nil {
			return fmt.Errorf("%w: task %s", ErrTaskArchiveDeleteBlocked, dependent)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		task, err := txApp.FindRecordById("tasks", taskID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskArchiveState
		}
		if err != nil {
			return err
		}
		explorationID := task.GetString("exploration_id")
		if err := txApp.Delete(task); err != nil {
			return err
		}
		if explorationID != "" {
			exploration, err := txApp.FindRecordById("explorations", explorationID)
			if err == nil {
				if err := txApp.Delete(exploration); err != nil {
					return err
				}
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		return nil
	})
}
