package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	TaskArchiveFormatVersion       = 4
	TaskArchiveLegacyFormatVersion = 1
	TaskArchiveLLMRecordsPath      = "database/llm_records.ndjson"
)

var taskArchiveTables = []string{
	"tasks",
	"explorations",
	"exploration_nodes",
	"exploration_edges",
	"exploration_anchors",
	"task_constraints",
	"activity",
	"task_relations",
	"task_asset_links",
	"task_llm_profiles",
	"task_scope",
	"findings",
	"finding_traffic_bindings",
	"traffic_evidence_snapshots",
	"llm_records",
	"llm_usage",
	"skill_usage",
	"tool_usage",
	"intercept_pending",
	"side_question_sessions",
	"side_question_requests",
	"assets",
}

func IsTaskArchiveFormatSupported(version int) bool {
	return version == TaskArchiveFormatVersion
}

func taskArchiveJSONLPath(table string) string {
	if table == "llm_records" {
		return TaskArchiveLLMRecordsPath
	}
	return "database/" + table + ".ndjson"
}

const (
	ArchiveQueued = "archive_queued"
	Archiving     = "archiving"
	ArchiveFailed = "archive_failed"
	ArchiveReady  = "ready"
	RestoreQueued = "restore_queued"
	Restoring     = "restoring"
	RestoreFailed = "restore_failed"
	DeleteQueued  = "delete_queued"
	Deleting      = "deleting"
	DeleteFailed  = "delete_failed"
)

var (
	ErrTaskArchiveNotFound       = errors.New("task archive not found")
	ErrTaskArchiveIneligible     = errors.New("task must be paused or terminal before archiving")
	ErrTaskArchiveQueued         = errors.New("queued task must be paused before archiving")
	ErrTaskArchiveDependent      = errors.New("task is inherited by a live task")
	ErrTaskArchiveState          = errors.New("task archive state does not allow this operation")
	ErrTaskArchiveDeleteBlocked  = errors.New("task archive is required by another archive")
	ErrTaskArchiveFormatMismatch = errors.New("task archive format is not supported")
)

type TaskArchive struct {
	ID                      string          `json:"id"`
	TaskID                  string          `json:"task_id"`
	State                   string          `json:"state"`
	Phase                   string          `json:"phase"`
	Progress                int             `json:"progress"`
	Error                   string          `json:"error,omitempty"`
	Warnings                json.RawMessage `json:"warnings"`
	FormatVersion           int             `json:"format_version"`
	ArchivePath             string          `json:"-"`
	SHA256                  string          `json:"sha256,omitempty"`
	OriginalSize            int64           `json:"original_size"`
	CompressedSize          int64           `json:"compressed_size"`
	TaskName                string          `json:"task_name"`
	TaskDescription         string          `json:"task_description"`
	TaskGoal                string          `json:"task_goal"`
	OriginalStatus          string          `json:"original_status"`
	CategoryIDSnapshot      *string         `json:"category_id,omitempty"`
	CategoryNameSnapshot    string          `json:"category_name,omitempty"`
	SourceTaskIDs           []string        `json:"source_task_ids"`
	RemainingTimeoutSeconds int64           `json:"remaining_timeout_seconds"`
	DataCounts              json.RawMessage `json:"data_counts"`
	AggregateStats          json.RawMessage `json:"aggregate_stats"`
	ArchivedAt              *time.Time      `json:"archived_at,omitempty"`
	RequestedAt             time.Time       `json:"requested_at"`
	CreatedAt               time.Time       `json:"created_at"`
	UpdatedAt               time.Time       `json:"updated_at"`
}

type TaskArchivePage struct {
	Items []TaskArchive `json:"items"`
	Total int           `json:"total"`
	Page  int           `json:"page"`
	Size  int           `json:"size"`
}

type TaskArchiveSnapshot struct {
	FormatVersion     int                        `json:"format_version"`
	CreatedAt         time.Time                  `json:"created_at"`
	TaskID            string                     `json:"task_id"`
	ExplorationID     string                     `json:"exploration_id"`
	SourceTaskIDs     []string                   `json:"source_task_ids"`
	Hosts             []string                   `json:"hosts"`
	ExclusiveHosts    []string                   `json:"exclusive_hosts"`
	ExclusiveAssetIDs []string                   `json:"exclusive_asset_ids"`
	Tables            map[string]json.RawMessage `json:"tables"`
	StreamedTables    map[string]string          `json:"streamed_tables,omitempty"`
	DataCounts        map[string]int64           `json:"data_counts"`
	AggregateStats    map[string]any             `json:"aggregate_stats"`
}

const taskArchiveColumns = `id, COALESCE(task_id, ''), COALESCE(state, ''), COALESCE(phase, ''),
	COALESCE(progress, 0), COALESCE(error, ''), COALESCE(warnings, '[]'), COALESCE(format_version, 0),
	COALESCE(archive_path, ''), COALESCE(sha256, ''), COALESCE(original_size, 0),
	COALESCE(compressed_size, 0), COALESCE(task_name, ''), COALESCE(task_description, ''),
	COALESCE(task_goal, ''), COALESCE(original_status, ''), COALESCE(category_id_snapshot, ''),
	COALESCE(category_name_snapshot, ''), COALESCE(source_task_ids, '[]'),
	COALESCE(remaining_timeout_seconds, 0), COALESCE(data_counts, '{}'),
	COALESCE(aggregate_stats, '{}'), COALESCE(archived_at, ''), COALESCE(requested_at, ''),
	COALESCE(created, ''), COALESCE(updated, '')`

func scanTaskArchive(row interface{ Scan(...any) error }) (*TaskArchive, error) {
	item := &TaskArchive{}
	var warnings, sourceIDs, dataCounts, aggregateStats, categoryID, archivedAt, requestedAt, created, updated string
	if err := row.Scan(&item.ID, &item.TaskID, &item.State, &item.Phase, &item.Progress, &item.Error,
		&warnings, &item.FormatVersion, &item.ArchivePath, &item.SHA256, &item.OriginalSize,
		&item.CompressedSize, &item.TaskName, &item.TaskDescription, &item.TaskGoal,
		&item.OriginalStatus, &categoryID, &item.CategoryNameSnapshot, &sourceIDs,
		&item.RemainingTimeoutSeconds, &dataCounts, &aggregateStats, &archivedAt, &requestedAt,
		&created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if categoryID != "" {
		item.CategoryIDSnapshot = &categoryID
	}
	item.SourceTaskIDs = decodeStringArray(sourceIDs)
	if len(warnings) == 0 {
		warnings = "[]"
	}
	if len(dataCounts) == 0 {
		dataCounts = "{}"
	}
	if len(aggregateStats) == 0 {
		aggregateStats = "{}"
	}
	item.Warnings = json.RawMessage(warnings)
	item.DataCounts = json.RawMessage(dataCounts)
	item.AggregateStats = json.RawMessage(aggregateStats)
	item.ArchivedAt = optionalPBTime(archivedAt)
	item.RequestedAt = parsePBTime(requestedAt)
	item.CreatedAt = parsePBTime(created)
	item.UpdatedAt = parsePBTime(updated)
	return item, nil
}

func (store *Store) GetTaskArchive(id string) (*TaskArchive, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + taskArchiveColumns + ` FROM task_archives WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	return scanTaskArchive(rows)
}

func (store *Store) GetTaskArchiveByTask(taskID string) (*TaskArchive, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + taskArchiveColumns + ` FROM task_archives WHERE task_id = {:task}`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	return scanTaskArchive(rows)
}

func (store *Store) ListTaskArchives(search, state string, page, size int) (TaskArchivePage, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 || size > 100 {
		size = 20
	}
	search = strings.TrimSpace(search)
	state = strings.TrimSpace(state)
	conditions := []string{"1 = 1"}
	params := dbx.Params{}
	if state != "" {
		params["state"] = state
		conditions = append(conditions, "state = {:state}")
	}
	if search != "" {
		params["search"] = "%" + search + "%"
		conditions = append(conditions, "(LOWER(COALESCE(task_id, '') || ' ' || COALESCE(task_name, '') || ' ' || COALESCE(task_description, '') || ' ' || COALESCE(task_goal, '')) LIKE LOWER({:search}))")
	}
	where := " WHERE " + strings.Join(conditions, " AND ")
	var total int
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM task_archives` + where).Bind(params).Row(&total); err != nil {
		return TaskArchivePage{}, err
	}
	params["limit"] = size
	params["offset"] = (page - 1) * size
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + taskArchiveColumns + ` FROM task_archives` + where + ` ORDER BY COALESCE(archived_at, '') DESC, rowid DESC LIMIT {:limit} OFFSET {:offset}`,
	).Bind(params).Rows()
	if err != nil {
		return TaskArchivePage{}, err
	}
	defer rows.Close()
	items := []TaskArchive{}
	for rows.Next() {
		item, err := scanTaskArchive(rows)
		if err != nil {
			return TaskArchivePage{}, err
		}
		if item != nil {
			items = append(items, *item)
		}
	}
	return TaskArchivePage{Items: items, Total: total, Page: page, Size: size}, rows.Err()
}

func taskArchiveBlockersFrom(app core.App, taskID string) (map[string]string, error) {
	rows, err := app.NonconcurrentDB().NewQuery(`
SELECT relation.source_task_id, MIN(child.id)
FROM task_relations relation
JOIN tasks child ON child.id = relation.task_id AND COALESCE(child.deleted_at, '') = ''
LEFT JOIN task_archives pending ON pending.task_id = child.id
WHERE pending.id IS NULL OR pending.state NOT IN ('archive_queued', 'archiving')
GROUP BY relation.source_task_id`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	blockers := map[string]string{}
	for rows.Next() {
		var sourceID, dependentID string
		if err := rows.Scan(&sourceID, &dependentID); err != nil {
			return nil, err
		}
		blockers[sourceID] = dependentID
	}
	return blockers, rows.Err()
}

func (store *Store) TaskArchiveBlockers() (map[string]string, error) {
	return taskArchiveBlockersFrom(store, "")
}

func (store *Store) QueueTaskArchive(taskID string) (*TaskArchive, error) {
	var archive *TaskArchive
	err := store.withTransaction("queue task archive", func(txApp core.App) error {
		archive = nil
		task, err := txApp.FindRecordById("tasks", taskID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskArchiveNotFound
		}
		if err != nil {
			return err
		}
		if task.GetString("deleted_at") != "" {
			return ErrTaskArchiveNotFound
		}
		if task.GetBool("queued") {
			return ErrTaskArchiveQueued
		}
		if !task.GetBool("paused") && !IsTerminal(task.GetString("status")) {
			return ErrTaskArchiveIneligible
		}
		existing, err := findByField(txApp, "task_archives", "task_id", taskID)
		if err != nil {
			return err
		}
		if existing != nil {
			state := existing.GetString("state")
			switch state {
			case ArchiveQueued, Archiving:
				archive, err = store.scanTaskArchiveRecord(existing)
				return err
			case ArchiveFailed:
			default:
				return fmt.Errorf("%w: current state %s", ErrTaskArchiveState, state)
			}
		}
		blockers, err := taskArchiveBlockersFrom(txApp, taskID)
		if err != nil {
			return err
		}
		if dependent := blockers[taskID]; dependent != "" {
			return fmt.Errorf("%w: task %s", ErrTaskArchiveDependent, dependent)
		}
		sources, err := taskArchiveSourceIDsFrom(txApp, taskID)
		if err != nil {
			return err
		}
		sourcesRaw, err := json.Marshal(sources)
		if err != nil {
			return err
		}
		categoryID := task.GetString("category_id")
		categoryName := ""
		if categoryID != "" {
			category, err := txApp.FindRecordById("task_categories", categoryID)
			if errors.Is(err, sql.ErrNoRows) {
				categoryID = ""
			} else if err != nil {
				return err
			} else {
				categoryName = category.GetString("name")
			}
		}
		remaining := int64(0)
		if task.GetBool("paused") {
			if deadline := optionalPBTime(task.GetString("deadline_at")); deadline != nil {
				if seconds := int64(time.Until(*deadline).Seconds()); seconds > 0 {
					remaining = seconds
				}
			}
		}
		fields := map[string]any{
			"task_id": taskID, "state": ArchiveQueued, "phase": "queued", "progress": 0, "error": "",
			"warnings": "[]", "format_version": TaskArchiveFormatVersion,
			"task_name": task.GetString("name"), "task_description": task.GetString("description"),
			"task_goal": task.GetString("goal"), "original_status": task.GetString("status"),
			"category_id_snapshot": categoryID, "category_name_snapshot": categoryName,
			"source_task_ids": string(sourcesRaw), "remaining_timeout_seconds": remaining,
			"data_counts": "{}", "aggregate_stats": "{}", "requested_at": pbNow(),
		}
		if blocker := existing; blocker != nil {
			for _, name := range []string{"state", "phase", "progress", "error", "warnings", "format_version",
				"task_name", "task_description", "task_goal", "original_status", "category_id_snapshot",
				"category_name_snapshot", "source_task_ids", "remaining_timeout_seconds",
				"data_counts", "aggregate_stats", "requested_at"} {
				blocker.Set(name, fields[name])
			}
			if err := txApp.Save(blocker); err != nil {
				return err
			}
			archive, err = store.scanTaskArchiveRecord(blocker)
			return err
		}
		record, err := createRecord(txApp, "task_archives", fields)
		if err != nil {
			return err
		}
		archive, err = store.scanTaskArchiveRecord(record)
		return err
	})
	return archive, err
}

func taskArchiveSourceIDsFrom(app core.App, taskID string) ([]string, error) {
	rows, err := app.NonconcurrentDB().NewQuery(
		`SELECT source_task_id FROM task_relations WHERE task_id = {:task} ORDER BY created, source_task_id`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sources := []string{}
	for rows.Next() {
		var sourceID string
		if err := rows.Scan(&sourceID); err != nil {
			return nil, err
		}
		if sourceID != "" {
			sources = append(sources, sourceID)
		}
	}
	return sources, rows.Err()
}

func (store *Store) scanTaskArchiveRecord(record *core.Record) (*TaskArchive, error) {
	archive := &TaskArchive{
		ID: record.Id, TaskID: record.GetString("task_id"), State: record.GetString("state"),
		Phase: record.GetString("phase"), Progress: record.GetInt("progress"), Error: record.GetString("error"),
		Warnings: json.RawMessage(record.GetString("warnings")), FormatVersion: record.GetInt("format_version"),
		ArchivePath: record.GetString("archive_path"), SHA256: record.GetString("sha256"),
		OriginalSize: int64(record.GetInt("original_size")), CompressedSize: int64(record.GetInt("compressed_size")),
		TaskName: record.GetString("task_name"), TaskDescription: record.GetString("task_description"),
		TaskGoal: record.GetString("task_goal"), OriginalStatus: record.GetString("original_status"),
		CategoryNameSnapshot:    record.GetString("category_name_snapshot"),
		RemainingTimeoutSeconds: int64(record.GetInt("remaining_timeout_seconds")),
		DataCounts:              json.RawMessage(record.GetString("data_counts")),
		AggregateStats:          json.RawMessage(record.GetString("aggregate_stats")),
		ArchivedAt:              optionalPBTime(record.GetString("archived_at")),
		RequestedAt:             parsePBTime(record.GetString("requested_at")),
		CreatedAt:               parsePBTime(record.GetString("created")),
		UpdatedAt:               parsePBTime(record.GetString("updated")),
	}
	if category := record.GetString("category_id_snapshot"); category != "" {
		archive.CategoryIDSnapshot = &category
	}
	archive.SourceTaskIDs = decodeStringArray(record.GetString("source_task_ids"))
	if len(archive.Warnings) == 0 {
		archive.Warnings = json.RawMessage("[]")
	}
	if len(archive.DataCounts) == 0 {
		archive.DataCounts = json.RawMessage("{}")
	}
	if len(archive.AggregateStats) == 0 {
		archive.AggregateStats = json.RawMessage("{}")
	}
	return archive, nil
}

func (store *Store) QueueTaskArchiveRestore(id string) (*TaskArchive, error) {
	if err := store.withTransaction("queue task archive restore", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_archives", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskArchiveNotFound
		}
		if err != nil {
			return err
		}
		state := record.GetString("state")
		if state != ArchiveReady && state != RestoreFailed {
			return fmt.Errorf("%w: current state %s", ErrTaskArchiveState, state)
		}
		record.Set("state", RestoreQueued)
		record.Set("phase", "queued")
		record.Set("progress", 0)
		record.Set("error", "")
		record.Set("requested_at", pbNow())
		return txApp.Save(record)
	}); err != nil {
		return nil, err
	}
	return store.GetTaskArchive(id)
}

func (store *Store) QueueTaskArchiveDelete(id string) (*TaskArchive, error) {
	if err := store.withTransaction("queue task archive delete", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_archives", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskArchiveNotFound
		}
		if err != nil {
			return err
		}
		state := record.GetString("state")
		if state != ArchiveReady && state != DeleteFailed {
			return fmt.Errorf("%w: current state %s", ErrTaskArchiveState, state)
		}
		taskID := record.GetString("task_id")
		var dependent string
		err = txApp.NonconcurrentDB().NewQuery(`
SELECT archive.task_id FROM task_archives archive
WHERE archive.id != {:id}
  AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(archive.source_task_ids) THEN archive.source_task_ids ELSE '[]' END)
              WHERE json_each.value = {:task})
  AND archive.state NOT IN ('delete_queued', 'deleting')
LIMIT 1`).Bind(dbx.Params{"id": id, "task": taskID}).Row(&dependent)
		if err == nil {
			return fmt.Errorf("%w: task %s", ErrTaskArchiveDeleteBlocked, dependent)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		record.Set("state", DeleteQueued)
		record.Set("phase", "queued")
		record.Set("progress", 0)
		record.Set("error", "")
		record.Set("requested_at", pbNow())
		return txApp.Save(record)
	}); err != nil {
		return nil, err
	}
	return store.GetTaskArchive(id)
}

func (store *Store) RecoverTaskArchiveJobs() error {
	return store.withTransaction("recover task archive jobs", func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id, state FROM task_archives WHERE state IN ('archiving', 'restoring', 'deleting')`,
		).Rows()
		if err != nil {
			return err
		}
		type jobState struct {
			id    string
			state string
		}
		var jobs []jobState
		for rows.Next() {
			var job jobState
			if err := rows.Scan(&job.id, &job.state); err != nil {
				rows.Close()
				return err
			}
			jobs = append(jobs, job)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, job := range jobs {
			record, err := txApp.FindRecordById("task_archives", job.id)
			if err != nil {
				return err
			}
			record.Set("phase", "interrupted")
			switch job.state {
			case Archiving:
				record.Set("state", ArchiveFailed)
				record.Set("error", "the previous archive process exited abnormally, please retry manually")
			case Restoring:
				record.Set("state", RestoreQueued)
				record.Set("error", "")
			case Deleting:
				record.Set("state", DeleteQueued)
				record.Set("error", "")
			}
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) ClaimTaskArchiveJob(ctx context.Context) (*TaskArchive, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var claimed *TaskArchive
	err := store.withTransaction("claim task archive job", func(txApp core.App) error {
		claimed = nil
		var id string
		err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM task_archives
WHERE state IN ('archive_queued', 'restore_queued', 'delete_queued')
ORDER BY requested_at, id
LIMIT 1`).Row(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record, err := txApp.FindRecordById("task_archives", id)
		if err != nil {
			return err
		}
		active := Archiving
		switch record.GetString("state") {
		case RestoreQueued:
			active = Restoring
		case DeleteQueued:
			active = Deleting
		}
		record.Set("state", active)
		record.Set("phase", "starting")
		record.Set("progress", 1)
		record.Set("error", "")
		if err := txApp.Save(record); err != nil {
			return err
		}
		claimed, err = store.scanTaskArchiveRecord(record)
		return err
	})
	return claimed, err
}

func (store *Store) UpdateTaskArchiveProgress(id string, phase string, progress int) error {
	if progress < 0 {
		progress = 0
	}
	if progress > 100 {
		progress = 100
	}
	return store.withTransaction("update task archive progress", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_archives", id)
		if err != nil {
			return err
		}
		record.Set("phase", phase)
		record.Set("progress", progress)
		return txApp.Save(record)
	})
}

func (store *Store) AppendTaskArchiveWarning(id string, warning string) error {
	if strings.TrimSpace(warning) == "" {
		return nil
	}
	return store.withTransaction("append task archive warning", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_archives", id)
		if err != nil {
			return err
		}
		warnings := decodeStringArray(record.GetString("warnings"))
		warnings = append(warnings, warning)
		encoded, err := json.Marshal(warnings)
		if err != nil {
			return err
		}
		record.Set("warnings", string(encoded))
		return txApp.Save(record)
	})
}

func (store *Store) IsTaskArchiveRestored(id string) (bool, error) {
	archive, err := store.FindRecordById("task_archives", id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrTaskArchiveNotFound
	}
	if err != nil {
		return false, err
	}
	task, err := store.FindRecordById("tasks", archive.GetString("task_id"))
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrTaskArchiveNotFound
	}
	if err != nil {
		return false, err
	}
	return task.GetString("deleted_at") == "" && task.GetString("archived_at") == "", nil
}

func (store *Store) FailTaskArchiveJob(id string, activeState string, cause error) error {
	failed := map[string]string{Archiving: ArchiveFailed, Restoring: RestoreFailed, Deleting: DeleteFailed}[activeState]
	if failed == "" {
		return fmt.Errorf("unknown active archive state %q", activeState)
	}
	message := "unknown archive failure"
	if cause != nil {
		message = cause.Error()
	}
	return store.withTransaction("fail task archive job", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_archives", id)
		if err != nil {
			return err
		}
		record.Set("state", failed)
		record.Set("phase", "failed")
		record.Set("error", message)
		return txApp.Save(record)
	})
}

type archiveRowSource interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}

type taskArchiveRecordRows struct {
	app        core.App
	collection string
	ids        []string
	next       int
	current    *core.Record
	err        error
}

func (rows *taskArchiveRecordRows) Next() bool {
	if rows.err != nil || rows.next >= len(rows.ids) {
		return false
	}
	record, err := rows.app.FindRecordById(rows.collection, rows.ids[rows.next])
	rows.next++
	if err != nil {
		rows.err = fmt.Errorf("load %s %s: %w", rows.collection, rows.ids[rows.next-1], err)
		return false
	}
	rows.current = record
	return true
}

func (rows *taskArchiveRecordRows) Scan(dest ...any) error {
	if len(dest) != 1 || rows.current == nil {
		return fmt.Errorf("invalid archive row scan")
	}
	target, ok := dest[0].(*[]byte)
	if !ok {
		return fmt.Errorf("archive row destination is %T", dest[0])
	}
	encoded, err := encodeTaskArchiveRecord(rows.current)
	if err != nil {
		return err
	}
	*target = append((*target)[:0], encoded...)
	return nil
}

func (rows *taskArchiveRecordRows) Err() error {
	return rows.err
}

func encodeTaskArchiveRecord(record *core.Record) ([]byte, error) {
	data := record.FieldsData()
	data["id"] = record.Id
	return json.Marshal(data)
}

func encodeArchiveRows(rows archiveRowSource) (json.RawMessage, int64, error) {
	var output bytes.Buffer
	output.WriteByte('[')
	var count int64
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, 0, err
		}
		if count > 0 {
			output.WriteByte(',')
		}
		output.Write(raw)
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	output.WriteByte(']')
	return json.RawMessage(output.Bytes()), count, nil
}

func writeArchiveRows(rows archiveRowSource, writer io.Writer) (int64, error) {
	var count int64
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return 0, err
		}
		if written, err := writer.Write(raw); err != nil {
			return 0, err
		} else if written != len(raw) {
			return 0, io.ErrShortWrite
		}
		if written, err := io.WriteString(writer, "\n"); err != nil {
			return 0, err
		} else if written != 1 {
			return 0, io.ErrShortWrite
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return count, nil
}

func rawRowCount(raw json.RawMessage) int64 {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil {
		return 0
	}
	return int64(len(rows))
}

func archiveAssetIDsQuery() string {
	return `SELECT id FROM assets WHERE EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(task_ids) THEN task_ids ELSE '[]' END) WHERE json_each.value = {:task})
UNION SELECT link.asset_id FROM task_asset_links link WHERE link.task_id = {:task} AND COALESCE(link.asset_id, '') != ''
UNION SELECT anchor.asset_id FROM exploration_anchors anchor
      JOIN exploration_nodes node ON node.id = anchor.node_id
      WHERE node.exploration_id = {:exploration} AND COALESCE(anchor.asset_id, '') != ''
UNION SELECT value FROM findings finding, json_each(CASE WHEN json_valid(finding.asset_ids) THEN finding.asset_ids ELSE '[]' END) value
      WHERE finding.task_id = {:task} AND typeof(value.value) = 'text' AND length(value.value) = 15`
}

func queryArchiveRecordIDs(app core.App, query string, params dbx.Params) ([]string, error) {
	rows, err := app.NonconcurrentDB().NewQuery(query).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if id != "" {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

func (store *Store) SnapshotTaskArchive(taskID string) (*TaskArchiveSnapshot, error) {
	return store.snapshotTaskArchive(taskID, nil)
}

func (store *Store) SnapshotTaskArchiveWithLLMRecords(taskID string, llmRecords io.Writer) (*TaskArchiveSnapshot, error) {
	if llmRecords == nil {
		return nil, errors.New("nil LLM record archive writer")
	}
	return store.snapshotTaskArchive(taskID, map[string]io.Writer{"llm_records": llmRecords})
}

func (store *Store) SnapshotTaskArchiveToDirectory(taskID, payloadDir string) (*TaskArchiveSnapshot, error) {
	databaseDir := filepath.Join(payloadDir, "database")
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		return nil, err
	}
	writers := make(map[string]io.Writer, len(taskArchiveTables))
	files := make([]*os.File, 0, len(taskArchiveTables))
	closeFiles := func() error {
		var errs []error
		for _, file := range files {
			if err := file.Sync(); err != nil {
				errs = append(errs, err)
			}
			if err := file.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	for _, table := range taskArchiveTables {
		path := filepath.Join(payloadDir, filepath.FromSlash(taskArchiveJSONLPath(table)))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			_ = closeFiles()
			return nil, err
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			_ = closeFiles()
			return nil, err
		}
		files = append(files, file)
		writers[table] = file
	}
	snapshot, err := store.snapshotTaskArchive(taskID, writers)
	closeErr := closeFiles()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return snapshot, nil
}

func (store *Store) snapshotTaskArchive(taskID string, writers map[string]io.Writer) (*TaskArchiveSnapshot, error) {
	app := core.App(store)
	task, err := app.FindRecordById("tasks", taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskArchiveNotFound
	}
	if err != nil {
		return nil, err
	}
	if task.GetString("deleted_at") != "" {
		return nil, ErrTaskArchiveNotFound
	}
	explorationID := task.GetString("exploration_id")
	tables := make(map[string]json.RawMessage, len(taskArchiveTables))
	counts := make(map[string]int64, len(taskArchiveTables))
	streamed := map[string]string{}
	specs := []struct {
		name  string
		query string
		args  dbx.Params
	}{
		{"tasks", `SELECT id FROM tasks WHERE id = {:task}`, dbx.Params{"task": taskID}},
		{"explorations", `SELECT id FROM explorations WHERE id = {:exploration}`, dbx.Params{"exploration": explorationID}},
		{"exploration_nodes", `SELECT id FROM exploration_nodes WHERE exploration_id = {:exploration} ORDER BY id`, dbx.Params{"exploration": explorationID}},
		{"exploration_edges", `SELECT id FROM exploration_edges WHERE exploration_id = {:exploration} ORDER BY src_id, dst_id, id`, dbx.Params{"exploration": explorationID}},
		{"exploration_anchors", `SELECT anchor.id FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id = anchor.node_id WHERE node.exploration_id = {:exploration} ORDER BY anchor.node_id, anchor.asset_id`, dbx.Params{"exploration": explorationID}},
		{"task_constraints", `SELECT id FROM task_constraints WHERE exploration_id = {:exploration} ORDER BY id`, dbx.Params{"exploration": explorationID}},
		{"activity", `SELECT id FROM activity WHERE exploration_id = {:exploration} ORDER BY id`, dbx.Params{"exploration": explorationID}},
		{"task_relations", `SELECT id FROM task_relations WHERE task_id = {:task} ORDER BY created, source_task_id`, dbx.Params{"task": taskID}},
		{"task_asset_links", `SELECT id FROM task_asset_links WHERE task_id = {:task} ORDER BY asset_id`, dbx.Params{"task": taskID}},
		{"task_llm_profiles", `SELECT id FROM task_llm_profiles WHERE task_id = {:task} ORDER BY position`, dbx.Params{"task": taskID}},
		{"task_scope", `SELECT id FROM task_scope WHERE task_id = {:task} ORDER BY id`, dbx.Params{"task": taskID}},
		{"findings", `SELECT id FROM findings WHERE task_id = {:task} ORDER BY id`, dbx.Params{"task": taskID}},
		{"finding_traffic_bindings", `SELECT b.id FROM finding_traffic_bindings b JOIN findings f ON f.id = b.finding_id WHERE f.task_id = {:task} ORDER BY b.finding_id, b.position, b.id`, dbx.Params{"task": taskID}},
		{"traffic_evidence_snapshots", `SELECT s.id FROM traffic_evidence_snapshots s WHERE EXISTS (SELECT 1 FROM finding_traffic_bindings b JOIN findings f ON f.id = b.finding_id WHERE b.snapshot_id = s.id AND f.task_id = {:task}) ORDER BY s.id`, dbx.Params{"task": taskID}},
		{"llm_records", `SELECT id FROM llm_records WHERE COALESCE(task_id, '') = {:task} ORDER BY seq, id`, dbx.Params{"task": taskID}},
		{"llm_usage", `SELECT id FROM llm_usage WHERE COALESCE(task_id, '') = {:task} OR exploration_id = {:exploration} ORDER BY seq, id`, dbx.Params{"task": taskID, "exploration": explorationID}},
		{"skill_usage", `SELECT id FROM skill_usage WHERE task_id = {:task} OR exploration_id = {:exploration} ORDER BY seq, id`, dbx.Params{"task": taskID, "exploration": explorationID}},
		{"tool_usage", `SELECT id FROM tool_usage WHERE task_id = {:task} OR exploration_id = {:exploration} ORDER BY seq, id`, dbx.Params{"task": taskID, "exploration": explorationID}},
		{"intercept_pending", `SELECT id FROM intercept_pending WHERE COALESCE(task_id, '') = {:task} ORDER BY id`, dbx.Params{"task": taskID}},
		{"side_question_sessions", `SELECT id FROM side_question_sessions WHERE task_id = {:task} ORDER BY session_key`, dbx.Params{"task": taskID}},
		{"side_question_requests", `SELECT r.id FROM side_question_requests r JOIN side_question_sessions s ON s.session_key = r.session_key WHERE s.task_id = {:task} ORDER BY r.ordinal`, dbx.Params{"task": taskID}},
		{"assets", `SELECT id FROM (` + archiveAssetIDsQuery() + `) ORDER BY id`, dbx.Params{"task": taskID, "exploration": explorationID}},
	}
	for _, spec := range specs {
		ids, err := queryArchiveRecordIDs(app, spec.query, spec.args)
		if err != nil {
			return nil, fmt.Errorf("snapshot %s: %w", spec.name, err)
		}
		rows := &taskArchiveRecordRows{app: app, collection: spec.name, ids: ids}
		if writer := writers[spec.name]; writer != nil {
			count, err := writeArchiveRows(rows, writer)
			if err != nil {
				return nil, fmt.Errorf("snapshot %s: %w", spec.name, err)
			}
			tables[spec.name] = json.RawMessage("[]")
			counts[spec.name] = count
			streamed[spec.name] = taskArchiveJSONLPath(spec.name)
			continue
		}
		raw, count, err := encodeArchiveRows(rows)
		if err != nil {
			return nil, fmt.Errorf("snapshot %s: %w", spec.name, err)
		}
		tables[spec.name] = raw
		counts[spec.name] = count
	}
	hosts, exclusiveAssetIDs, err := archiveAssetMetadata(app, taskID, explorationID)
	if err != nil {
		return nil, err
	}
	exclusiveHosts, err := store.Assets().HostsForTaskDeletion(taskID, explorationID)
	if err != nil {
		return nil, err
	}
	sources, err := taskArchiveSourceIDsFrom(app, taskID)
	if err != nil {
		return nil, err
	}
	stats, err := taskArchiveAggregates(app, taskID, explorationID)
	if err != nil {
		return nil, err
	}
	return &TaskArchiveSnapshot{
		FormatVersion: TaskArchiveFormatVersion, CreatedAt: time.Now().UTC(), TaskID: taskID,
		ExplorationID: explorationID, SourceTaskIDs: sources, Hosts: hosts,
		ExclusiveHosts: exclusiveHosts, ExclusiveAssetIDs: exclusiveAssetIDs,
		Tables: tables, StreamedTables: streamed, DataCounts: counts, AggregateStats: stats,
	}, nil
}

func archiveAssetMetadata(app core.App, taskID, explorationID string) ([]string, []string, error) {
	rows, err := app.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(domain, ''), COALESCE(ip, ''), COALESCE(url, '')
FROM assets WHERE id IN (` + archiveAssetIDsQuery() + `) ORDER BY id`,
	).Bind(dbx.Params{"task": taskID, "exploration": explorationID}).Rows()
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	allHosts := map[string]struct{}{}
	for rows.Next() {
		var id, domain, ip, rawURL string
		if err := rows.Scan(&id, &domain, &ip, &rawURL); err != nil {
			return nil, nil, err
		}
		for _, value := range []string{domain, ip} {
			if host := strings.ToLower(strings.TrimSpace(value)); host != "" {
				allHosts[host] = struct{}{}
			}
		}
		if rawURL != "" {
			if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
				allHosts[strings.ToLower(parsed.Hostname())] = struct{}{}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	idRows, err := app.NonconcurrentDB().NewQuery(`
WITH candidate AS (` + archiveAssetIDsQuery() + `)
SELECT asset.id FROM assets asset JOIN candidate ON candidate.id = asset.id
WHERE COALESCE(asset.company_id, '') = ''
AND NOT EXISTS (SELECT 1 FROM tasks task, json_each(CASE WHEN json_valid(asset.task_ids) THEN asset.task_ids ELSE '[]' END) task_id
  WHERE task.id != {:task} AND COALESCE(task.deleted_at, '') = '' AND task.id = task_id.value)
AND NOT EXISTS (
  SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id = anchor.node_id
  JOIN tasks task ON task.exploration_id = node.exploration_id
  WHERE anchor.asset_id = asset.id AND task.id != {:task} AND COALESCE(task.deleted_at, '') = ''
) ORDER BY asset.id`).Bind(dbx.Params{"task": taskID, "exploration": explorationID}).Rows()
	if err != nil {
		return nil, nil, err
	}
	defer idRows.Close()
	var exclusiveIDs []string
	for idRows.Next() {
		var id string
		if err := idRows.Scan(&id); err != nil {
			return nil, nil, err
		}
		exclusiveIDs = append(exclusiveIDs, id)
	}
	if err := idRows.Err(); err != nil {
		return nil, nil, err
	}
	hosts := make([]string, 0, len(allHosts))
	for host := range allHosts {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return hosts, exclusiveIDs, nil
}

func (store *Store) CompleteTaskArchiveRestore(archiveID string) error {
	return store.withTransaction("complete task archive restore", func(txApp core.App) error {
		archive, err := txApp.FindRecordById("task_archives", archiveID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskArchiveState
		}
		if err != nil {
			return err
		}
		task, err := txApp.FindRecordById("tasks", archive.GetString("task_id"))
		if err != nil {
			return ErrTaskArchiveState
		}
		if task.GetString("deleted_at") != "" || task.GetString("archived_at") != "" {
			return ErrTaskArchiveState
		}
		return txApp.Delete(archive)
	})
}

func (store *Store) ArchivedAggregateStats() ([]json.RawMessage, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(archive.aggregate_stats, '{}')
FROM task_archives archive
JOIN tasks task ON task.id = archive.task_id
WHERE COALESCE(task.archived_at, '') != ''
  AND COALESCE(archive.aggregate_stats, '{}') NOT IN ('{}', '', 'null')
ORDER BY archive.id`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(raw))
	}
	return out, rows.Err()
}
