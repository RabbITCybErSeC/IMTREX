package db

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (store *Store) EnsureLLMUsageTable() error {
	_, err := store.FindCollectionByNameOrId("llm_usage")
	return err
}

func (store *Store) EnsureLLMRecordsTable() error {
	_, err := store.FindCollectionByNameOrId("llm_records")
	return err
}

func (store *Store) InsertLLMUsage(usage *LLMUsage) error {
	if usage == nil {
		return nil
	}
	return store.withTransaction("insert llm usage", func(txApp core.App) error {
		_, err := createRecord(txApp, "llm_usage", map[string]any{
			"ts":             pbNow(),
			"task_id":        usage.TaskID,
			"exploration_id": usage.ExplorationID,
			"worker":         usage.Worker,
			"model":          usage.Model,
			"profile_name":   usage.ProfileName,
			"latency_ms":     usage.LatencyMs,
			"input_tokens":   usage.InputTokens,
			"output_tokens":  usage.OutputTokens,
			"cache_read":     usage.CacheRead,
			"cache_write":    usage.CacheWrite,
			"status":         usage.Status,
		})
		return err
	})
}

func (store *Store) TokenByModel(taskID string) ([]ModelTokenStat, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(NULLIF(model, ''), '(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read), 0), COALESCE(SUM(cache_write), 0)
FROM llm_usage
WHERE COALESCE(task_id, '') = {:task}
GROUP BY model
ORDER BY COALESCE(SUM(input_tokens), 0) + COALESCE(SUM(output_tokens), 0) DESC, model`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ModelTokenStat{}
	for rows.Next() {
		var stat ModelTokenStat
		if err := rows.Scan(&stat.Model, &stat.Calls, &stat.InputTokens, &stat.OutputTokens, &stat.CacheReadTokens, &stat.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, stat)
	}
	return out, rows.Err()
}

func (store *Store) UsageByProfile() ([]ProfileUsage, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(profile_name, '') AS profile_name, COUNT(*) AS calls,
       COUNT(DISTINCT CASE WHEN COALESCE(task_id, '') <> '' THEN task_id END) AS tasks,
       COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read), 0), COALESCE(SUM(cache_write), 0)
FROM llm_usage
GROUP BY profile_name
ORDER BY COALESCE(SUM(input_tokens), 0) + COALESCE(SUM(output_tokens), 0) DESC`).Rows()
	if err != nil {
		return nil, err
	}
	out := []ProfileUsage{}
	for rows.Next() {
		var usage ProfileUsage
		if err := rows.Scan(&usage.ProfileName, &usage.Calls, &usage.Tasks,
			&usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens, &usage.CacheWriteTokens); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, usage)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	archived, err := store.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	byName := make(map[string]ProfileUsage, len(out))
	for _, current := range out {
		byName[current.ProfileName] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenProfiles {
			current := byName[cold.ProfileName]
			current.ProfileName = cold.ProfileName
			current.Calls += cold.Calls
			current.Tasks += cold.Tasks
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			current.CacheWriteTokens += cold.CacheWriteTokens
			byName[cold.ProfileName] = current
		}
	}
	out = out[:0]
	for _, current := range byName {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		left := out[i].InputTokens + out[i].OutputTokens
		right := out[j].InputTokens + out[j].OutputTokens
		if left != right {
			return left > right
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

func (store *Store) UsageDaily(days int) ([]ProfileDayUsage, error) {
	if days <= 0 {
		days = 365
	}
	now := time.Now().UTC()
	cutoffDate := now.AddDate(0, 0, -days).Format("2006-01-02")
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(profile_name, '') AS profile_name,
       substr(ts, 1, 10) AS day,
       COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cache_read), 0)
FROM llm_usage
WHERE ts >= {:cutoff}
GROUP BY profile_name, day
ORDER BY day`).Bind(dbx.Params{"cutoff": formatPBTime(now.AddDate(0, 0, -days))}).Rows()
	if err != nil {
		return nil, err
	}
	out := []ProfileDayUsage{}
	for rows.Next() {
		var usage ProfileDayUsage
		if err := rows.Scan(&usage.ProfileName, &usage.Date, &usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, usage)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	archived, err := store.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	byKey := make(map[string]ProfileDayUsage, len(out))
	for _, current := range out {
		byKey[current.ProfileName+"\x00"+current.Date] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenDaily {
			if cold.Date < cutoffDate {
				continue
			}
			key := cold.ProfileName + "\x00" + cold.Date
			current := byKey[key]
			current.ProfileName = cold.ProfileName
			current.Date = cold.Date
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			byKey[key] = current
		}
	}
	out = out[:0]
	for _, current := range byKey {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

func (store *Store) JudgeUsageStats(days int) (JudgeUsage, error) {
	if days <= 0 {
		days = 30
	}
	var usage JudgeUsage
	err := store.NonconcurrentDB().NewQuery(`
SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read), 0), COALESCE(SUM(cache_write), 0)
FROM llm_usage WHERE worker = 'judge'`).Row(
		&usage.Calls, &usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens, &usage.CacheWriteTokens,
	)
	if err != nil {
		return JudgeUsage{}, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT substr(ts, 1, 10) AS day,
       COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0)
FROM llm_usage
WHERE worker = 'judge' AND ts >= {:cutoff}
GROUP BY day
ORDER BY day`).Bind(dbx.Params{
		"cutoff": formatPBTime(time.Now().UTC().AddDate(0, 0, -days)),
	}).Rows()
	if err != nil {
		return JudgeUsage{}, err
	}
	defer rows.Close()
	usage.Daily = []JudgeDayUsage{}
	for rows.Next() {
		var day JudgeDayUsage
		if err := rows.Scan(&day.Date, &day.Calls, &day.InputTokens, &day.OutputTokens); err != nil {
			return JudgeUsage{}, err
		}
		usage.Daily = append(usage.Daily, day)
	}
	if err := rows.Err(); err != nil {
		return JudgeUsage{}, err
	}
	return usage, nil
}

func ParseExpID(value string) string {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) != core.DefaultIdLength {
		return ""
	}
	for _, character := range trimmed {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') {
			return ""
		}
	}
	return trimmed
}

func (store *Store) InsertLLMRecord(record *LLMRecord) error {
	if record == nil {
		return nil
	}
	return store.withTransaction("insert llm record", func(txApp core.App) error {
		_, err := createRecord(txApp, "llm_records", map[string]any{
			"ts":            pbNow(),
			"model":         record.Model,
			"profile_name":  record.ProfileName,
			"session_id":    record.SessionID,
			"task_id":       record.TaskID,
			"worker":        record.Worker,
			"latency_ms":    record.LatencyMs,
			"input_tokens":  record.InputTokens,
			"output_tokens": record.OutputTokens,
			"cache_read":    record.CacheRead,
			"cache_write":   record.CacheWrite,
			"status":        record.Status,
			"error":         record.Error,
			"request_body":  record.RequestBody,
			"response_body": record.ResponseBody,
			"raw_request":   record.RawRequest,
			"raw_response":  record.RawResponse,
		})
		return err
	})
}

func (store *Store) ListLLMRecords(model, session, task string, page, size int) ([]LLMRecord, int, error) {
	if size <= 0 {
		size = 50
	}
	if page < 0 {
		page = 0
	}
	offset := page * size
	params := dbx.Params{}
	conditions := []string{"1 = 1"}
	if model != "" {
		params["model"] = model
		conditions = append(conditions, "model = {:model}")
	}
	if session != "" {
		params["session"] = "%" + strings.ToLower(session) + "%"
		conditions = append(conditions, "LOWER(COALESCE(session_id, '')) LIKE {:session}")
	}
	if task != "" {
		params["task"] = task
		conditions = append(conditions, "COALESCE(task_id, '') = {:task}")
	}
	where := " WHERE " + strings.Join(conditions, " AND ")
	var total int
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM llm_records` + where).Bind(params).Row(&total); err != nil {
		return nil, 0, err
	}
	params["limit"] = size
	params["offset"] = offset
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(ts, ''), COALESCE(model, ''), COALESCE(profile_name, ''), COALESCE(session_id, ''),
       COALESCE(task_id, ''), COALESCE(worker, ''), latency_ms, input_tokens, output_tokens,
       cache_read, cache_write, COALESCE(status, ''), COALESCE(error, '')
FROM llm_records` + where + ` ORDER BY seq DESC LIMIT {:limit} OFFSET {:offset}`).Bind(params).Rows()
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []LLMRecord{}
	for rows.Next() {
		var record LLMRecord
		var ts string
		if err := rows.Scan(
			&record.ID, &ts, &record.Model, &record.ProfileName, &record.SessionID,
			&record.TaskID, &record.Worker, &record.LatencyMs, &record.InputTokens,
			&record.OutputTokens, &record.CacheRead, &record.CacheWrite, &record.Status, &record.Error,
		); err != nil {
			return nil, 0, err
		}
		record.Ts = parsePBTime(ts)
		out = append(out, record)
	}
	return out, total, rows.Err()
}

func (store *Store) LLMTasks() ([]LLMTask, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT task_id, COUNT(*) FROM llm_records
WHERE COALESCE(task_id, '') <> '' GROUP BY task_id ORDER BY MAX(seq) DESC`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LLMTask{}
	for rows.Next() {
		var task LLMTask
		if err := rows.Scan(&task.TaskID, &task.Count); err != nil {
			return nil, err
		}
		out = append(out, task)
	}
	return out, rows.Err()
}

func (store *Store) DeleteLLMRecords(task string) (int64, error) {
	var deleted int64
	err := store.withTransaction("delete llm records", func(txApp core.App) error {
		deleted = 0
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM llm_records WHERE COALESCE(task_id, '') = {:task}`,
		).Bind(dbx.Params{"task": task}).Rows()
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range ids {
			record, err := txApp.FindRecordById("llm_records", id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if err := txApp.Delete(record); err != nil {
				return err
			}
			deleted++
		}
		return nil
	})
	return deleted, err
}

func (store *Store) GetLLMRecord(id string) (*LLMRecord, error) {
	var record LLMRecord
	var ts string
	err := store.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(ts, ''), COALESCE(model, ''), COALESCE(profile_name, ''), COALESCE(session_id, ''),
       COALESCE(task_id, ''), COALESCE(worker, ''), latency_ms, input_tokens, output_tokens,
       cache_read, cache_write, COALESCE(status, ''), COALESCE(error, ''),
       COALESCE(request_body, ''), COALESCE(response_body, ''), COALESCE(raw_request, ''), COALESCE(raw_response, '')
FROM llm_records WHERE id = {:id}`).Bind(dbx.Params{"id": id}).Row(
		&record.ID, &ts, &record.Model, &record.ProfileName, &record.SessionID,
		&record.TaskID, &record.Worker, &record.LatencyMs, &record.InputTokens,
		&record.OutputTokens, &record.CacheRead, &record.CacheWrite, &record.Status, &record.Error,
		&record.RequestBody, &record.ResponseBody, &record.RawRequest, &record.RawResponse,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("llm record %s not found: %w", id, err)
		}
		return nil, err
	}
	record.Ts = parsePBTime(ts)
	return &record, nil
}

type LLMContextRecord struct {
	ID                 string
	TaskID             string
	Role               string
	Model              string
	SystemStaticBytes  int
	SystemDynamicBytes int
	ToolsBytes         int
	MessagesBytes      int
	ToolResultBytes    int
	LastMessageBytes   int
	ToolCount          int
	MessageCount       int
	InputTokens        int
	CacheReadTokens    int
	CreatedAt          time.Time
}

func (store *Store) InsertLLMContext(record LLMContextRecord) error {
	return store.withTransaction("insert llm context", func(txApp core.App) error {
		_, err := createRecord(txApp, "llm_context", map[string]any{
			"task_id": record.TaskID, "role": record.Role, "model": record.Model,
			"system_static_bytes": record.SystemStaticBytes, "system_dynamic_bytes": record.SystemDynamicBytes,
			"tools_bytes": record.ToolsBytes, "messages_bytes": record.MessagesBytes,
			"tool_result_bytes": record.ToolResultBytes, "last_message_bytes": record.LastMessageBytes,
			"tool_count": record.ToolCount, "message_count": record.MessageCount,
			"input_tokens": record.InputTokens, "cache_read_tokens": record.CacheReadTokens,
		})
		return err
	})
}

func (store *Store) ListLLMContextRecords() ([]LLMContextRecord, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(task_id, ''), COALESCE(role, ''), COALESCE(model, ''),
       system_static_bytes, system_dynamic_bytes, tools_bytes, messages_bytes,
       tool_result_bytes, last_message_bytes, tool_count, message_count,
       input_tokens, cache_read_tokens, COALESCE(created, '')
FROM llm_context ORDER BY rowid`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LLMContextRecord
	for rows.Next() {
		record := LLMContextRecord{}
		var createdAt string
		if err := rows.Scan(&record.ID, &record.TaskID, &record.Role, &record.Model,
			&record.SystemStaticBytes, &record.SystemDynamicBytes, &record.ToolsBytes,
			&record.MessagesBytes, &record.ToolResultBytes, &record.LastMessageBytes,
			&record.ToolCount, &record.MessageCount, &record.InputTokens,
			&record.CacheReadTokens, &createdAt); err != nil {
			return nil, err
		}
		record.CreatedAt = parsePBTime(createdAt)
		out = append(out, record)
	}
	return out, rows.Err()
}
