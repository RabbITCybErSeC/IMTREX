package db

import (
	"database/sql"
	"errors"
	"fmt"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func normalizeRuleAction(action string) string {
	if action == "allow" {
		return "allow"
	}
	return "block"
}

func (assets *AssetStore) CreateTaskInterceptRule(taskID, action, kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	var id string
	err := assets.store.withTransaction("create task intercept rule", func(txApp core.App) error {
		record, err := createRecord(txApp, "task_intercept_rules", map[string]any{
			"task_id": taskID, "enabled": enabled, "action": normalizeRuleAction(action),
			"kind": kind, "pattern": pattern, "note": note,
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	if err != nil {
		return AssetInterceptRule{}, err
	}
	return assets.getTaskInterceptRule(taskID, id)
}

func (assets *AssetStore) getTaskInterceptRule(taskID, ruleID string) (AssetInterceptRule, error) {
	rows, err := assets.builder().NewQuery(`
SELECT id, enabled, COALESCE(action, ''), kind, COALESCE(pattern, ''), COALESCE(note, ''),
       COALESCE(created, ''), COALESCE(updated, '')
FROM task_intercept_rules WHERE id = {:id} AND task_id = {:task}`).
		Bind(dbx.Params{"id": ruleID, "task": taskID}).Rows()
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		return AssetInterceptRule{}, sql.ErrNoRows
	}
	rule := AssetInterceptRule{}
	var enabled int
	var created, updated string
	if err := rows.Scan(&rule.ID, &enabled, &rule.Action, &rule.Kind, &rule.Pattern, &rule.Note, &created, &updated); err != nil {
		return rule, err
	}
	rule.Enabled = enabled != 0
	rule.CreatedAt = parsePBTime(created)
	rule.UpdatedAt = parsePBTime(updated)
	return rule, nil
}

func (assets *AssetStore) UpdateTaskInterceptRule(taskID, ruleID, action, kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	err := assets.store.withTransaction("update task intercept rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_intercept_rules", ruleID)
		if errors.Is(err, sql.ErrNoRows) {
			return sql.ErrNoRows
		}
		if err != nil {
			return err
		}
		if record.GetString("task_id") != taskID {
			return sql.ErrNoRows
		}
		record.Set("enabled", enabled)
		record.Set("action", normalizeRuleAction(action))
		record.Set("kind", kind)
		record.Set("pattern", pattern)
		record.Set("note", note)
		return txApp.Save(record)
	})
	if err != nil {
		return AssetInterceptRule{}, err
	}
	return assets.getTaskInterceptRule(taskID, ruleID)
}

func (assets *AssetStore) DeleteTaskInterceptRule(taskID, ruleID string) (bool, error) {
	deleted := false
	err := assets.store.withTransaction("delete task intercept rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_intercept_rules", ruleID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("task_id") != taskID {
			return nil
		}
		if err := txApp.Delete(record); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	return deleted, err
}

func (assets *AssetStore) ToggleTaskInterceptRule(taskID, ruleID string, enabled bool) error {
	return assets.store.withTransaction("toggle task intercept rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_intercept_rules", ruleID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("task_id") != taskID {
			return nil
		}
		record.Set("enabled", enabled)
		return txApp.Save(record)
	})
}

func insertTaskInterceptRules(txApp core.App, taskID string, rules []TaskInterceptRuleInput) error {
	for _, rule := range rules {
		if _, err := createRecord(txApp, "task_intercept_rules", map[string]any{
			"task_id": taskID, "enabled": rule.Enabled, "action": normalizeRuleAction(rule.Action),
			"kind": rule.Kind, "pattern": rule.Pattern, "note": rule.Note,
		}); err != nil {
			return fmt.Errorf("insert task intercept rule %q: %w", rule.Pattern, err)
		}
	}
	return nil
}
