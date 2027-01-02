package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const lessonColumns = `lesson.id, COALESCE(lesson.company_id, ''), COALESCE(lesson.task_id, ''),
       COALESCE(lesson.finding_id, ''), COALESCE(lesson.cue, ''), COALESCE(lesson.summary, ''),
       lesson.promoted, lesson.untrusted, COALESCE(lesson.created, ''), COALESCE(lesson.updated, '')`

func truncateRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func scanLessonRow(row interface{ Scan(...any) error }) (*Lesson, error) {
	lesson := &Lesson{}
	var promoted, untrusted int
	var createdAt, updatedAt string
	if err := row.Scan(
		&lesson.ID, &lesson.CompanyID, &lesson.TaskID, &lesson.FindingID,
		&lesson.Cue, &lesson.Summary, &promoted, &untrusted, &createdAt, &updatedAt,
	); err != nil {
		return nil, err
	}
	lesson.Promoted = promoted != 0
	lesson.Untrusted = untrusted != 0
	lesson.CreatedAt = parsePBTime(createdAt)
	lesson.UpdatedAt = parsePBTime(updatedAt)
	return lesson, nil
}

func (store *Store) StoreShadowLesson(ctx context.Context, input ShadowLessonInput) (*Lesson, error) {
	if strings.TrimSpace(input.TaskID) == "" {
		return nil, fmt.Errorf("shadow lesson task id must be non-empty")
	}
	if strings.TrimSpace(input.FindingID) == "" {
		return nil, fmt.Errorf("shadow lesson finding id must be non-empty")
	}
	summary := strings.TrimSpace(input.Summary)
	if summary == "" {
		return nil, fmt.Errorf("shadow lesson summary must not be empty")
	}
	cue := truncateRunes(strings.TrimSpace(input.Cue), maxShadowLessonCueRunes)
	summary = truncateRunes(summary, maxShadowLessonSummaryRunes)

	var lesson *Lesson
	err := store.withTransaction("store shadow lesson", func(txApp core.App) error {
		lesson = nil
		existingRows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT ` + lessonColumns + `
FROM lesson_evidence evidence
JOIN lessons lesson ON lesson.id = evidence.lesson_id
WHERE evidence.finding_id = {:finding}
ORDER BY lesson.created, lesson.rowid
LIMIT 1`).Bind(dbx.Params{"finding": input.FindingID}).Rows()
		if err != nil {
			return err
		}
		if existingRows.Next() {
			existing, scanErr := scanLessonRow(existingRows)
			existingRows.Close()
			if scanErr != nil {
				return scanErr
			}
			lesson = existing
			return nil
		}
		if rowsErr := existingRows.Err(); rowsErr != nil {
			existingRows.Close()
			return rowsErr
		}
		existingRows.Close()
		record, err := createRecord(txApp, "lessons", map[string]any{
			"company_id": input.CompanyID,
			"task_id":    input.TaskID,
			"finding_id": input.FindingID,
			"cue":        cue,
			"summary":    summary,
			"promoted":   false,
			"untrusted":  true,
		})
		if err != nil {
			return err
		}
		if _, err := createRecord(txApp, "lesson_evidence", map[string]any{
			"lesson_id":        record.Id,
			"finding_id":       input.FindingID,
			"withdrawn_at":     "",
			"withdrawn_reason": "",
		}); err != nil {
			return err
		}
		lesson = &Lesson{
			ID:        record.Id,
			CompanyID: input.CompanyID,
			TaskID:    input.TaskID,
			FindingID: input.FindingID,
			Cue:       cue,
			Summary:   summary,
			Promoted:  false,
			Untrusted: true,
			CreatedAt: record.GetDateTime("created").Time(),
			UpdatedAt: record.GetDateTime("updated").Time(),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return lesson, nil
}

func (store *Store) WithdrawLessonEvidenceForFinding(ctx context.Context, findingID, reason string) (int64, error) {
	if strings.TrimSpace(findingID) == "" {
		return 0, nil
	}
	var withdrawn int64
	err := store.withTransaction("withdraw lesson evidence", func(txApp core.App) error {
		withdrawn = 0
		records, err := txApp.FindRecordsByFilter(
			"lesson_evidence",
			"finding_id = {:finding} && withdrawn_at = ''",
			"", 0, 0,
			dbx.Params{"finding": findingID},
		)
		if err != nil {
			return err
		}
		for _, record := range records {
			record.Set("withdrawn_at", pbNow())
			record.Set("withdrawn_reason", strings.TrimSpace(reason))
			if err := txApp.Save(record); err != nil {
				return err
			}
			withdrawn++
		}
		return nil
	})
	return withdrawn, err
}

func (store *Store) ListShadowLessonsForTask(ctx context.Context, taskID string, limit int) ([]Lesson, error) {
	if strings.TrimSpace(taskID) == "" {
		return []Lesson{}, nil
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	var exists int
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM tasks WHERE id = {:task} AND deleted_at = ''`,
	).Bind(dbx.Params{"task": taskID}).Row(&exists); err != nil {
		return nil, err
	}
	if exists == 0 {
		return []Lesson{}, nil
	}
	companyRows, err := store.NonconcurrentDB().NewQuery(`
SELECT DISTINCT company_id FROM task_scope
WHERE task_id = {:task} AND kind = 'company' AND COALESCE(company_id, '') <> ''
ORDER BY company_id LIMIT 2`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	var companyIDs []string
	for companyRows.Next() {
		var companyID string
		if err := companyRows.Scan(&companyID); err != nil {
			companyRows.Close()
			return nil, err
		}
		companyIDs = append(companyIDs, companyID)
	}
	if err := companyRows.Err(); err != nil {
		companyRows.Close()
		return nil, err
	}
	companyRows.Close()
	if len(companyIDs) > 1 {
		return []Lesson{}, nil
	}
	query := `
SELECT ` + lessonColumns + `
FROM lessons lesson
WHERE COALESCE(lesson.company_id, '') = ''
  AND EXISTS (SELECT 1 FROM lesson_evidence evidence WHERE evidence.lesson_id = lesson.id AND evidence.withdrawn_at = '')
ORDER BY lesson.created DESC, lesson.rowid DESC
LIMIT {:limit}`
	params := dbx.Params{"limit": limit}
	if len(companyIDs) == 1 {
		query = `
SELECT ` + lessonColumns + `
FROM lessons lesson
WHERE lesson.company_id = {:company}
  AND EXISTS (SELECT 1 FROM lesson_evidence evidence WHERE evidence.lesson_id = lesson.id AND evidence.withdrawn_at = '')
ORDER BY lesson.created DESC, lesson.rowid DESC
LIMIT {:limit}`
		params["company"] = companyIDs[0]
	}
	rows, err := store.NonconcurrentDB().NewQuery(query).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Lesson{}
	for rows.Next() {
		lesson, err := scanLessonRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *lesson)
	}
	return out, rows.Err()
}

func (store *Store) PromoteLesson(ctx context.Context, lessonID string) (int64, error) {
	if strings.TrimSpace(lessonID) == "" {
		return 0, nil
	}
	var promoted int64
	err := store.withTransaction("promote lesson", func(txApp core.App) error {
		promoted = 0
		record, err := txApp.FindRecordById("lessons", lessonID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("promoted", true)
		record.Set("untrusted", false)
		if err := txApp.Save(record); err != nil {
			return err
		}
		promoted = 1
		return nil
	})
	return promoted, err
}

func dreamerSettingsFromRecord(record *core.Record, taskID string) DreamerSettings {
	return DreamerSettings{
		TaskID:          taskID,
		Enabled:         record.GetBool("enabled"),
		Revision:        record.GetInt64("revision"),
		DailyAttemptCap: record.GetInt("daily_attempt_cap"),
		DailyTokenCap:   record.GetInt64("daily_token_cap"),
	}
}

func (store *Store) GetDreamerSettings(ctx context.Context, taskID string) (DreamerSettings, error) {
	if strings.TrimSpace(taskID) == "" {
		return DreamerSettings{}, ErrDreamerTaskNotFound
	}
	var enabled int
	settings := DreamerSettings{TaskID: taskID}
	err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(settings.enabled, 0),
       COALESCE(settings.revision, 0),
       COALESCE(settings.daily_attempt_cap, {:attemptCap}),
       COALESCE(settings.daily_token_cap, {:tokenCap})
FROM tasks task
LEFT JOIN task_dreamer_settings settings ON settings.task_id = task.id
WHERE task.id = {:task} AND task.deleted_at = ''`).Bind(dbx.Params{
		"task":       taskID,
		"attemptCap": DreamerDefaultDailyAttemptCap,
		"tokenCap":   DreamerDefaultDailyTokenCap,
	}).Row(&enabled, &settings.Revision, &settings.DailyAttemptCap, &settings.DailyTokenCap)
	if errors.Is(err, sql.ErrNoRows) {
		return DreamerSettings{}, ErrDreamerTaskNotFound
	}
	if err != nil {
		return DreamerSettings{}, err
	}
	settings.Enabled = enabled != 0
	return settings, nil
}

func (store *Store) PutDreamerSettings(ctx context.Context, taskID string, update DreamerSettingsUpdate) (DreamerSettings, error) {
	if strings.TrimSpace(taskID) == "" {
		return DreamerSettings{}, ErrDreamerTaskNotFound
	}
	if update.DailyAttemptCap < 0 || update.DailyTokenCap < 0 || update.ExpectedRevision < 0 {
		return DreamerSettings{}, fmt.Errorf("%w: caps and revision must be non-negative", ErrDreamerSettingsInvalid)
	}
	var settings DreamerSettings
	err := store.withTransaction("put dreamer settings", func(txApp core.App) error {
		var exists int
		if err := txApp.NonconcurrentDB().NewQuery(
			`SELECT COUNT(*) FROM tasks WHERE id = {:task} AND deleted_at = ''`,
		).Bind(dbx.Params{"task": taskID}).Row(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return ErrDreamerTaskNotFound
		}
		record, err := txApp.FindFirstRecordByFilter(
			"task_dreamer_settings",
			"task_id = {:task}",
			dbx.Params{"task": taskID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			record, err = createRecord(txApp, "task_dreamer_settings", map[string]any{
				"task_id":           taskID,
				"enabled":           false,
				"revision":          0,
				"daily_attempt_cap": DreamerDefaultDailyAttemptCap,
				"daily_token_cap":   DreamerDefaultDailyTokenCap,
			})
		}
		if err != nil {
			return err
		}
		settings = dreamerSettingsFromRecord(record, taskID)
		sameState := settings.Enabled == update.Enabled &&
			settings.DailyAttemptCap == update.DailyAttemptCap &&
			settings.DailyTokenCap == update.DailyTokenCap
		if sameState {
			return nil
		}
		if update.ExpectedRevision != settings.Revision {
			return fmt.Errorf("%w: current revision is %d", ErrDreamerRevisionConflict, settings.Revision)
		}
		record.Set("enabled", update.Enabled)
		record.Set("revision", settings.Revision+1)
		record.Set("daily_attempt_cap", update.DailyAttemptCap)
		record.Set("daily_token_cap", update.DailyTokenCap)
		if err := txApp.Save(record); err != nil {
			return err
		}
		settings = dreamerSettingsFromRecord(record, taskID)
		return nil
	})
	return settings, err
}

func (store *Store) DreamerUsageToday(ctx context.Context, taskID string) (int, int64, error) {
	if strings.TrimSpace(taskID) == "" {
		return 0, 0, nil
	}
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	var attempts, tokens int64
	err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(SUM(attempts), 0), COALESCE(SUM(tokens_used), 0)
FROM task_dreamer_batches
WHERE task_id = {:task} AND created >= {:cutoff}`).Bind(dbx.Params{
		"task": taskID, "cutoff": formatPBTime(start),
	}).Row(&attempts, &tokens)
	if err != nil {
		return 0, 0, err
	}
	return int(attempts), tokens, nil
}

func (store *Store) RecordDreamerBatch(ctx context.Context, input DreamerBatchInput) (*DreamerBatch, error) {
	if strings.TrimSpace(input.TaskID) == "" {
		return nil, fmt.Errorf("dreamer batch task id must be non-empty")
	}
	if input.Attempts < 0 || input.TokensUsed < 0 || input.Examined < 0 || input.CandidateCount < 0 {
		return nil, fmt.Errorf("dreamer batch counters must be non-negative")
	}
	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = "completed"
	}
	details := input.Details
	if len(details) == 0 {
		details = json.RawMessage("{}")
	}
	if !json.Valid(details) {
		return nil, fmt.Errorf("dreamer batch details must be valid JSON")
	}
	var batch *DreamerBatch
	err := store.withTransaction("record dreamer batch", func(txApp core.App) error {
		completedAt := ""
		if status == "completed" {
			completedAt = pbNow()
		}
		record, err := createRecord(txApp, "task_dreamer_batches", map[string]any{
			"task_id":         input.TaskID,
			"status":          status,
			"attempts":        input.Attempts,
			"tokens_used":     input.TokensUsed,
			"examined":        input.Examined,
			"candidate_count": input.CandidateCount,
			"details":         string(details),
			"completed_at":    completedAt,
		})
		if err != nil {
			return err
		}
		batch = &DreamerBatch{
			ID:             record.Id,
			TaskID:         input.TaskID,
			Status:         status,
			Attempts:       input.Attempts,
			TokensUsed:     input.TokensUsed,
			Examined:       input.Examined,
			CandidateCount: input.CandidateCount,
			CreatedAt:      record.GetDateTime("created").Time(),
		}
		if completedAt != "" {
			timestamp := record.GetDateTime("completed_at").Time()
			batch.CompletedAt = &timestamp
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return batch, nil
}

func (store *Store) ExistingDreamerCandidateKeys(ctx context.Context, explorationID string) (map[string]bool, error) {
	keys := map[string]bool{}
	if strings.TrimSpace(explorationID) == "" {
		return keys, nil
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(payload, '{}') FROM exploration_nodes WHERE exploration_id = {:exp}`,
	).Bind(dbx.Params{"exp": explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var data map[string]any
		if json.Unmarshal([]byte(payload), &data) != nil {
			continue
		}
		candidate := false
		switch value := data["dreamer_candidate"].(type) {
		case bool:
			candidate = value
		case string:
			candidate = value == "true"
		}
		if !candidate {
			continue
		}
		key, _ := data["dreamer_key"].(string)
		if strings.TrimSpace(key) != "" {
			keys[key] = true
		}
	}
	return keys, rows.Err()
}
