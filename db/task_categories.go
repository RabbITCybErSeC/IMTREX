package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const MaxTaskCategoryNameRunes = 80
const MaxTaskCategoryBatchSize = 100

var (
	ErrTaskCategoryInvalid      = errors.New("invalid task category")
	ErrTaskCategoryNameConflict = errors.New("task category name already exists")
	ErrTaskCategoryNotFound     = errors.New("task category not found")
	ErrTaskCategoryTaskNotFound = errors.New("task not found")
)

func normalizeTaskCategoryName(name string) (string, string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return "", "", fmt.Errorf("%w: name is required", ErrTaskCategoryInvalid)
	}
	if utf8.RuneCountInString(name) > MaxTaskCategoryNameRunes {
		return "", "", fmt.Errorf("%w: name exceeds %d characters", ErrTaskCategoryInvalid, MaxTaskCategoryNameRunes)
	}
	return name, strings.ToLower(name), nil
}

func scanTaskCategory(row interface{ Scan(...any) error }) (TaskCategory, error) {
	category := TaskCategory{}
	var createdAt, updatedAt string
	if err := row.Scan(&category.ID, &category.Name, &category.NKey, &category.TaskCount, &createdAt, &updatedAt); err != nil {
		return category, err
	}
	category.CreatedAt = parsePBTime(createdAt)
	category.UpdatedAt = parsePBTime(updatedAt)
	return category, nil
}

const taskCategoryColumns = `category.id, category.name, category.nkey,
	(SELECT COUNT(*) FROM tasks task WHERE task.category_id = category.id AND COALESCE(task.deleted_at, '') = ''),
	COALESCE(category.created, ''), COALESCE(category.updated, '')`

func (store *Store) CreateTaskCategory(name string) (*TaskCategory, error) {
	name, nkey, err := normalizeTaskCategoryName(name)
	if err != nil {
		return nil, err
	}
	var id string
	err = store.withTransaction("create task category", func(txApp core.App) error {
		existing, err := findByField(txApp, "task_categories", "nkey", nkey)
		if err != nil {
			return err
		}
		if existing != nil {
			return ErrTaskCategoryNameConflict
		}
		record, err := createRecord(txApp, "task_categories", map[string]any{"name": name, "nkey": nkey})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return store.GetTaskCategory(id)
}

func (store *Store) ListTaskCategories() ([]*TaskCategory, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + taskCategoryColumns + `
FROM task_categories category
ORDER BY category.name, category.rowid`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	categories := []*TaskCategory{}
	for rows.Next() {
		category, err := scanTaskCategory(rows)
		if err != nil {
			return nil, err
		}
		categories = append(categories, &category)
	}
	return categories, rows.Err()
}

func (store *Store) GetTaskCategory(id string) (*TaskCategory, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + taskCategoryColumns + `
FROM task_categories category WHERE category.id = {:id}`).
		Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	category, err := scanTaskCategory(rows)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &category, nil
}

func (store *Store) RenameTaskCategory(id string, name string) (*TaskCategory, error) {
	name, nkey, err := normalizeTaskCategoryName(name)
	if err != nil {
		return nil, err
	}
	err = store.withTransaction("rename task category", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_categories", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskCategoryNotFound
		}
		if err != nil {
			return err
		}
		conflict, err := findByFilter(txApp, "task_categories", "nkey = {:nkey} && id != {:id}",
			dbx.Params{"nkey": nkey, "id": id})
		if err != nil {
			return err
		}
		if conflict != nil {
			return ErrTaskCategoryNameConflict
		}
		record.Set("name", name)
		record.Set("nkey", nkey)
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTaskCategory(id)
}

func (store *Store) DeleteTaskCategory(id string) (bool, error) {
	deleted := false
	err := store.withTransaction("delete task category", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_categories", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM tasks WHERE category_id = {:id}`,
		).Bind(dbx.Params{"id": id}).Rows()
		if err != nil {
			return err
		}
		var taskIDs []string
		for rows.Next() {
			var taskID string
			if err := rows.Scan(&taskID); err != nil {
				rows.Close()
				return err
			}
			taskIDs = append(taskIDs, taskID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, taskID := range taskIDs {
			taskRecord, err := txApp.FindRecordById("tasks", taskID)
			if err != nil {
				return err
			}
			taskRecord.Set("category_id", "")
			if err := txApp.Save(taskRecord); err != nil {
				return err
			}
		}
		if err := txApp.Delete(record); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	return deleted, err
}

func (store *Store) SetTaskCategory(taskID string, categoryID *string) (*TaskCategory, error) {
	if categoryID == nil {
		err := store.withTransaction("clear task category", func(txApp core.App) error {
			record, err := txApp.FindRecordById("tasks", taskID)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrTaskCategoryTaskNotFound
			}
			if err != nil {
				return err
			}
			if record.GetString("deleted_at") != "" {
				return ErrTaskCategoryTaskNotFound
			}
			record.Set("category_id", "")
			return txApp.Save(record)
		})
		return nil, err
	}
	if *categoryID == "" {
		return nil, fmt.Errorf("%w: category id is required", ErrTaskCategoryInvalid)
	}
	category, err := store.GetTaskCategory(*categoryID)
	if err != nil {
		return nil, err
	}
	if category == nil {
		return nil, ErrTaskCategoryNotFound
	}
	err = store.withTransaction("set task category", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", taskID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskCategoryTaskNotFound
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" {
			return ErrTaskCategoryTaskNotFound
		}
		record.Set("category_id", *categoryID)
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTaskCategory(*categoryID)
}

func (store *Store) SetTasksCategory(taskIDs []string, categoryID *string) ([]string, *TaskCategory, error) {
	if len(taskIDs) == 0 {
		return nil, nil, fmt.Errorf("%w: task ids are required", ErrTaskCategoryInvalid)
	}
	if len(taskIDs) > MaxTaskCategoryBatchSize {
		return nil, nil, fmt.Errorf("%w: at most %d tasks per request", ErrTaskCategoryInvalid, MaxTaskCategoryBatchSize)
	}
	for _, id := range taskIDs {
		if strings.TrimSpace(id) == "" {
			return nil, nil, fmt.Errorf("%w: task id is required", ErrTaskCategoryInvalid)
		}
	}
	if categoryID != nil && *categoryID == "" {
		return nil, nil, fmt.Errorf("%w: category id is required", ErrTaskCategoryInvalid)
	}
	updated := []string{}
	err := store.withTransaction("set tasks category", func(txApp core.App) error {
		if categoryID != nil {
			if _, err := txApp.FindRecordById("task_categories", *categoryID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrTaskCategoryNotFound
				}
				return err
			}
		}
		for _, taskID := range taskIDs {
			record, err := txApp.FindRecordById("tasks", taskID)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if record.GetString("deleted_at") != "" {
				continue
			}
			value := ""
			if categoryID != nil {
				value = *categoryID
			}
			record.Set("category_id", value)
			if err := txApp.Save(record); err != nil {
				return err
			}
			updated = append(updated, taskID)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	var category *TaskCategory
	if categoryID != nil {
		category, err = store.GetTaskCategory(*categoryID)
		if err != nil {
			return nil, nil, err
		}
	}
	return updated, category, nil
}
