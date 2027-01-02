package db

import (
	"database/sql"
	"errors"
	"fmt"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (exploration *ExplorationStore) ListConstraints() ([]Constraint, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT id, kind, COALESCE(text, ''), COALESCE(origin, ''), COALESCE(created, '')
FROM task_constraints WHERE exploration_id = {:exp}
ORDER BY CASE WHEN kind = 'deny' THEN 1 ELSE 0 END, created, rowid`).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Constraint
	for rows.Next() {
		var item Constraint
		var createdAt string
		if err := rows.Scan(&item.ID, &item.Kind, &item.Text, &item.Origin, &createdAt); err != nil {
			return nil, err
		}
		item.CreatedAt = parsePBTime(createdAt)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) AddConstraint(kind, text, origin string) (string, error) {
	if kind != "allow" && kind != "deny" {
		return "", fmt.Errorf("kind must be allow or deny")
	}
	if origin == "" {
		origin = "system"
	}
	var id string
	err := exploration.store.withTransaction("add task constraint", func(txApp core.App) error {
		record, err := createRecord(txApp, "task_constraints", map[string]any{
			"exploration_id": exploration.explorationID,
			"kind":           kind,
			"text":           text,
			"origin":         origin,
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

func (exploration *ExplorationStore) UpdateConstraint(id, kind, text string) error {
	if kind != "allow" && kind != "deny" {
		return fmt.Errorf("kind must be allow or deny")
	}
	return exploration.store.withTransaction("update task constraint", func(txApp core.App) error {
		record, err := txApp.FindFirstRecordByFilter(
			"task_constraints",
			"id = {:id} && exploration_id = {:exp}",
			dbx.Params{"id": id, "exp": exploration.explorationID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("the constraint does not exist")
		}
		if err != nil {
			return err
		}
		record.Set("kind", kind)
		record.Set("text", text)
		return txApp.Save(record)
	})
}

func (exploration *ExplorationStore) DeleteConstraint(id string) error {
	return exploration.store.withTransaction("delete task constraint", func(txApp core.App) error {
		record, err := txApp.FindFirstRecordByFilter(
			"task_constraints",
			"id = {:id} && exploration_id = {:exp}",
			dbx.Params{"id": id, "exp": exploration.explorationID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("the constraint does not exist")
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}
