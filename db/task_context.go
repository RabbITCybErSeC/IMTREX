package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const IntentBlockedLLMQuota = "llm_quota_exhausted"

func (store *Store) hydrateTaskContext(task *Task) error {
	if task == nil {
		return nil
	}
	legacyProfileID, activeProfileID, revision, chain, err := store.taskLLMContext(task.ID)
	if err != nil {
		return err
	}
	sources, err := store.TaskSourceIDs(task.ID)
	if err != nil {
		return err
	}
	task.SourceTaskIDs = sources
	companies, err := store.TaskCompanyIDs(task.ID)
	if err != nil {
		return err
	}
	task.CompanyIDs = companies
	applyTaskLLMContext(task, legacyProfileID, activeProfileID, revision, chain)
	return nil
}

func applyTaskLLMContext(task *Task, legacyProfileID, activeProfileID *string, revision int64, chain []TaskLLMProfile) {
	task.LLMProfileID = legacyProfileID
	task.ActiveLLMProfileID = activeProfileID
	task.LLMChainRevision = revision
	task.LLMProfileIDs = make([]string, 0, len(chain))
	task.LLMFailoverState = "default"
	task.LLMFailoverReason = ""
	var latest *TaskLLMProfile
	activeReady := false
	for index := range chain {
		entry := chain[index]
		task.LLMProfileIDs = append(task.LLMProfileIDs, entry.ProfileID)
		if task.ActiveLLMProfileID != nil && entry.ProfileID == *task.ActiveLLMProfileID && entry.Status == "ready" {
			activeReady = true
		}
		if entry.ExhaustedAt != nil && (latest == nil || entry.ExhaustedAt.After(*latest.ExhaustedAt)) {
			copied := entry
			latest = &copied
		}
	}
	if len(chain) > 0 {
		if activeReady {
			task.LLMFailoverState = "ready"
		} else {
			task.LLMFailoverState = "chain_exhausted"
		}
	}
	if latest != nil {
		task.LLMFailoverReason = latest.LastError
	}
}

func (store *Store) hydrateTasksContext(tasks []*Task) error {
	for _, task := range tasks {
		if err := store.hydrateTaskContext(task); err != nil {
			return err
		}
	}
	return nil
}

func (store *Store) taskLLMContext(taskID string) (*string, *string, int64, []TaskLLMProfile, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(t.llm_profile_id, ''), COALESCE(t.active_llm_profile_id, ''), llm_chain_revision,
       COALESCE(p.profile_id, ''), COALESCE(p.position, 0), COALESCE(p.status, ''),
       COALESCE(p.last_error, ''), COALESCE(p.exhausted_at, '')
FROM tasks t
LEFT JOIN task_llm_profiles p ON p.task_id = t.id
WHERE t.id = {:id}
ORDER BY p.position`).Bind(dbx.Params{"id": taskID}).Rows()
	if err != nil {
		return nil, nil, 0, nil, err
	}
	defer rows.Close()
	var (
		legacyProfileID *string
		activeProfileID *string
		revision        int64
		chain           []TaskLLMProfile
		found           bool
	)
	for rows.Next() {
		var legacy, active, profileID, status, lastError, exhaustedAt string
		var position int
		var rowRevision int64
		if err := rows.Scan(&legacy, &active, &rowRevision, &profileID, &position, &status, &lastError, &exhaustedAt); err != nil {
			return nil, nil, 0, nil, err
		}
		if !found {
			found = true
			revision = rowRevision
			if legacy != "" {
				value := legacy
				legacyProfileID = &value
			}
			if active != "" {
				value := active
				activeProfileID = &value
			}
		}
		if profileID == "" {
			continue
		}
		entry := TaskLLMProfile{ProfileID: profileID, Position: position, Status: status, LastError: lastError}
		if exhaustedAt != "" {
			parsed := parsePBTime(exhaustedAt)
			entry.ExhaustedAt = &parsed
		}
		chain = append(chain, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, nil, err
	}
	if !found {
		return nil, nil, 0, nil, sql.ErrNoRows
	}
	return legacyProfileID, activeProfileID, revision, chain, nil
}

func (store *Store) TaskSourceIDs(taskID string) ([]string, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT source_task_id FROM task_relations WHERE task_id = {:task} ORDER BY created, source_task_id`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (store *Store) TaskCompanyIDs(taskID string) ([]string, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(company_id, '') FROM task_scope
WHERE task_id = {:task} AND kind = 'company' AND COALESCE(company_id, '') != ''
ORDER BY rowid`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (store *Store) TaskSources(taskID string) ([]TaskSource, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT t.id, t.exploration_id, COALESCE(t.description, ''), COALESCE(t.goal, ''), COALESCE(t.status, '')
FROM task_relations r
JOIN tasks t ON t.id = r.source_task_id AND COALESCE(t.deleted_at, '') = ''
WHERE r.task_id = {:task}
ORDER BY r.created, r.source_task_id`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskSource
	for rows.Next() {
		source := TaskSource{}
		if err := rows.Scan(&source.TaskID, &source.ExplorationID, &source.Description, &source.Goal, &source.Status); err != nil {
			return nil, err
		}
		out = append(out, source)
	}
	return out, rows.Err()
}

func (store *Store) TaskLLMProfiles(taskID string) ([]TaskLLMProfile, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(profile_id, ''), COALESCE(position, 0), COALESCE(status, ''),
       COALESCE(last_error, ''), COALESCE(exhausted_at, '')
FROM task_llm_profiles WHERE task_id = {:task} ORDER BY position`).
		Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskLLMProfile
	for rows.Next() {
		entry := TaskLLMProfile{}
		var exhaustedAt string
		if err := rows.Scan(&entry.ProfileID, &entry.Position, &entry.Status, &entry.LastError, &exhaustedAt); err != nil {
			return nil, err
		}
		if exhaustedAt != "" {
			parsed := parsePBTime(exhaustedAt)
			entry.ExhaustedAt = &parsed
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

func (store *Store) ReplaceTaskLLMProfiles(taskID string, profileIDs []string, activeProfileID string, rotate ...*bool) error {
	var rotateValue *bool
	if len(rotate) > 0 {
		rotateValue = rotate[0]
	}
	return store.withTransaction("replace task llm profiles", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", taskID)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task %s not found", taskID)
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" {
			return fmt.Errorf("task %s not found", taskID)
		}
		if err := deleteRecordsWhere(txApp, "task_llm_profiles", "task_id = {:task}", dbx.Params{"task": taskID}); err != nil {
			return err
		}
		if err := insertTaskLLMProfiles(txApp, taskID, profileIDs); err != nil {
			return err
		}
		if len(profileIDs) == 0 {
			activeProfileID = ""
		} else if activeProfileID == "" {
			activeProfileID = profileIDs[0]
		}
		if activeProfileID != "" {
			found := false
			for _, id := range profileIDs {
				if id == activeProfileID {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("active LLM profile %s is not in the task chain", activeProfileID)
			}
		}
		record.Set("active_llm_profile_id", activeProfileID)
		record.Set("llm_profile_id", activeProfileID)
		record.Set("llm_chain_revision", record.GetInt("llm_chain_revision")+1)
		if rotateValue != nil {
			record.Set("llm_rotate", *rotateValue)
		}
		return txApp.Save(record)
	})
}

func (store *Store) MarkTaskLLMProfileQuotaExhausted(taskID, profileID string, reason string) (TaskLLMTransition, error) {
	return store.markTaskLLMProfileQuotaExhausted(taskID, profileID, 0, false, reason)
}

func (store *Store) MarkTaskLLMProfileQuotaExhaustedAtRevision(taskID, profileID string, revision int64, reason string) (TaskLLMTransition, error) {
	return store.markTaskLLMProfileQuotaExhausted(taskID, profileID, revision, true, reason)
}

func (store *Store) markTaskLLMProfileQuotaExhausted(taskID, profileID string, revision int64, checkRevision bool, reason string) (TaskLLMTransition, error) {
	var out TaskLLMTransition
	err := store.withTransaction("mark task llm profile exhausted", func(txApp core.App) error {
		out = TaskLLMTransition{PreviousProfileID: profileID}
		record, err := txApp.FindRecordById("tasks", taskID)
		if errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err != nil {
			return err
		}
		active := record.GetString("active_llm_profile_id")
		currentRevision := int64(record.GetInt("llm_chain_revision"))
		if checkRevision && revision != currentRevision {
			out.Stale = true
			return nil
		}
		entry, err := findByFilter(txApp, "task_llm_profiles",
			"task_id = {:task} && profile_id = {:profile}",
			dbx.Params{"task": taskID, "profile": profileID})
		if err != nil {
			return err
		}
		if entry == nil {
			return nil
		}
		if active == "" {
			out.ChainExhausted = true
			return nil
		}
		trimmedReason := truncateUTF8(strings.TrimSpace(reason), 1000)
		if entry.GetString("status") != "quota_exhausted" {
			entry.Set("status", "quota_exhausted")
			entry.Set("last_error", trimmedReason)
			entry.Set("exhausted_at", pbNow())
			if err := txApp.Save(entry); err != nil {
				return err
			}
		}
		if active != profileID {
			next := active
			out.NextProfileID = &next
			return nil
		}
		position := entry.GetInt("position")
		var nextID string
		err = txApp.NonconcurrentDB().NewQuery(`
SELECT profile_id FROM task_llm_profiles
WHERE task_id = {:task} AND position > {:position} AND status = 'ready'
ORDER BY position LIMIT 1`).Bind(dbx.Params{"task": taskID, "position": position}).Row(&nextID)
		switch {
		case err == nil:
			out.Advanced = true
			out.NextProfileID = &nextID
			record.Set("active_llm_profile_id", nextID)
			record.Set("llm_profile_id", nextID)
			record.Set("llm_chain_revision", currentRevision+1)
			return txApp.Save(record)
		case errors.Is(err, sql.ErrNoRows):
			out.Advanced = true
			out.ChainExhausted = true
			record.Set("active_llm_profile_id", "")
			record.Set("llm_profile_id", "")
			record.Set("llm_chain_revision", currentRevision+1)
			return txApp.Save(record)
		default:
			return err
		}
	})
	return out, err
}

func truncateUTF8(value string, maxBytes int) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	if maxBytes <= 0 {
		return ""
	}
	if len(value) <= maxBytes {
		return value
	}
	end := maxBytes
	for end > 0 && !utf8.ValidString(value[:end]) {
		end--
	}
	return value[:end]
}

func (exploration *ExplorationStore) SetIntentBlockedReason(id, reason string) error {
	return exploration.store.withTransaction("set intent blocked reason", func(txApp core.App) error {
		record, err := findExplorationNode(txApp, exploration.explorationID, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("kind") != KindIntent {
			return nil
		}
		record.Set("state", "blocked")
		record.Set("blocked_reason", reason)
		record.Set("completed_at", pbNow())
		record.Set("content_version", record.GetInt("content_version")+1)
		return txApp.Save(record)
	})
}

func (exploration *ExplorationStore) ReopenIntentsByBlockedReason(reason string) (int64, error) {
	var reopened int64
	err := exploration.store.withTransaction("reopen intents by blocked reason", func(txApp core.App) error {
		reopened = 0
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = 'intent' AND state = 'blocked' AND blocked_reason = {:reason}`).
			Bind(dbx.Params{"exp": exploration.explorationID, "reason": reason}).Rows()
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
			record, err := findExplorationNode(txApp, exploration.explorationID, id)
			if err != nil {
				return err
			}
			record.Set("state", "open")
			record.Set("blocked_reason", "")
			record.Set("completed_at", "")
			record.Set("content_version", record.GetInt("content_version")+1)
			if err := txApp.Save(record); err != nil {
				return err
			}
			reopened++
		}
		return nil
	})
	return reopened, err
}

// insertTaskLLMProfiles is shared by task creation and chain replacement.
func insertTaskLLMProfiles(txApp core.App, taskID string, profileIDs []string) error {
	seen := map[string]bool{}
	for position, profileID := range profileIDs {
		profileID = strings.TrimSpace(profileID)
		if profileID == "" || seen[profileID] {
			return fmt.Errorf("invalid or duplicate LLM profile id %s", profileID)
		}
		seen[profileID] = true
		if _, err := txApp.FindRecordById("llm_profiles", profileID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrLLMProfileNotFound
			}
			return err
		}
		if _, err := createRecord(txApp, "task_llm_profiles", map[string]any{
			"task_id": taskID, "profile_id": profileID, "position": position, "status": "ready",
		}); err != nil {
			return err
		}
	}
	return nil
}

var _ = json.Marshal
var _ = time.Now
