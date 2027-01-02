package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	MaxTaskTemplateNameRunes = 120
	MaxTaskTemplateTextRunes = 16000
)

var (
	ErrTaskTemplateInvalid      = errors.New("invalid task template")
	ErrTaskTemplateNameConflict = errors.New("task template name already exists")
	ErrTaskTemplateNotFound     = errors.New("task template not found")
)

func taskTemplateName(name string) string {
	return strings.Join(strings.Fields(name), " ")
}

func taskTemplateNKey(name string) string {
	return strings.ToLower(taskTemplateName(name))
}

func normalizeTaskTemplateInput(input TaskTemplateInput) (TaskTemplateInput, string, error) {
	input.Name = taskTemplateName(input.Name)
	input.Description = strings.TrimSpace(input.Description)
	input.Goal = strings.TrimSpace(input.Goal)
	switch {
	case input.Name == "":
		return input, "", fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(input.Name) > MaxTaskTemplateNameRunes:
		return input, "", fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
	case input.Description == "":
		return input, "", fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(input.Description) > MaxTaskTemplateTextRunes:
		return input, "", fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	case input.Goal == "":
		return input, "", fmt.Errorf("%w: goal is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(input.Goal) > MaxTaskTemplateTextRunes:
		return input, "", fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	}
	return input, taskTemplateNKey(input.Name), nil
}

func normalizeTaskTemplatePatch(patch TaskTemplatePatch) (TaskTemplatePatch, *string, error) {
	if patch.Name == nil && patch.Description == nil && patch.Goal == nil && !patch.SetCategoryID && !patch.SetInterceptRules {
		return patch, nil, fmt.Errorf("%w: no fields supplied", ErrTaskTemplateInvalid)
	}
	var nkey *string
	if patch.Name != nil {
		name := taskTemplateName(*patch.Name)
		if name == "" {
			return patch, nil, fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(name) > MaxTaskTemplateNameRunes {
			return patch, nil, fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
		}
		key := taskTemplateNKey(name)
		patch.Name = &name
		nkey = &key
	}
	if patch.Description != nil {
		description := strings.TrimSpace(*patch.Description)
		if description == "" {
			return patch, nil, fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(description) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Description = &description
	}
	if patch.Goal != nil {
		goal := strings.TrimSpace(*patch.Goal)
		if goal == "" {
			return patch, nil, fmt.Errorf("%w: goal is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(goal) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Goal = &goal
	}
	return patch, nkey, nil
}

func marshalTemplateRules(rules []TaskInterceptRuleInput) (string, error) {
	if rules == nil {
		rules = []TaskInterceptRuleInput{}
	}
	raw, err := json.Marshal(rules)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func scanTaskTemplate(row interface{ Scan(...any) error }) (TaskTemplate, error) {
	template := TaskTemplate{}
	var categoryID, rulesRaw, created, updated string
	if err := row.Scan(&template.ID, &template.Name, &template.NKey, &template.Description,
		&template.Goal, &categoryID, &rulesRaw, &created, &updated); err != nil {
		return template, err
	}
	if categoryID != "" {
		template.CategoryID = &categoryID
	}
	template.InterceptRules = []TaskInterceptRuleInput{}
	if strings.TrimSpace(rulesRaw) != "" {
		if err := json.Unmarshal([]byte(rulesRaw), &template.InterceptRules); err != nil {
			return template, err
		}
		if template.InterceptRules == nil {
			template.InterceptRules = []TaskInterceptRuleInput{}
		}
	}
	template.CreatedAt = parsePBTime(created)
	template.UpdatedAt = parsePBTime(updated)
	return template, nil
}

const taskTemplateColumns = `id, name, nkey, COALESCE(description, ''), COALESCE(goal, ''),
	COALESCE(category_id, ''), COALESCE(intercept_rules, '[]'), COALESCE(created, ''), COALESCE(updated, '')`

func (store *Store) CreateTaskTemplate(input TaskTemplateInput) (*TaskTemplate, error) {
	input, nkey, err := normalizeTaskTemplateInput(input)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(input.InterceptRules)
	if err != nil {
		return nil, err
	}
	var id string
	err = store.withTransaction("create task template", func(txApp core.App) error {
		conflict, err := findByField(txApp, "task_templates", "nkey", nkey)
		if err != nil {
			return err
		}
		if conflict != nil {
			return ErrTaskTemplateNameConflict
		}
		fields := map[string]any{
			"name": input.Name, "nkey": nkey, "description": input.Description, "goal": input.Goal,
			"intercept_rules": rulesJSON,
		}
		if input.CategoryID != nil {
			fields["category_id"] = *input.CategoryID
		}
		record, err := createRecord(txApp, "task_templates", fields)
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return store.GetTaskTemplate(id)
}

func (store *Store) ListTaskTemplates() ([]*TaskTemplate, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + taskTemplateColumns + ` FROM task_templates ORDER BY updated DESC, rowid DESC`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	templates := []*TaskTemplate{}
	for rows.Next() {
		template, err := scanTaskTemplate(rows)
		if err != nil {
			return nil, err
		}
		templates = append(templates, &template)
	}
	return templates, rows.Err()
}

func (store *Store) GetTaskTemplate(id string) (*TaskTemplate, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + taskTemplateColumns + ` FROM task_templates WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, nil
	}
	template, err := scanTaskTemplate(rows)
	if err != nil {
		return nil, err
	}
	return &template, nil
}

func (store *Store) UpdateTaskTemplate(id string, input TaskTemplateInput) (*TaskTemplate, error) {
	input, _, err := normalizeTaskTemplateInput(input)
	if err != nil {
		return nil, err
	}
	return store.PatchTaskTemplate(id, TaskTemplatePatch{
		Name: &input.Name, Description: &input.Description, Goal: &input.Goal,
	})
}

func (store *Store) PatchTaskTemplate(id string, patch TaskTemplatePatch) (*TaskTemplate, error) {
	patch, nkey, err := normalizeTaskTemplatePatch(patch)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := marshalTemplateRules(patch.InterceptRules)
	if err != nil {
		return nil, err
	}
	err = store.withTransaction("patch task template", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_templates", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTaskTemplateNotFound
		}
		if err != nil {
			return err
		}
		if nkey != nil {
			conflict, err := findByFilter(txApp, "task_templates", "nkey = {:nkey} && id != {:id}",
				dbx.Params{"nkey": *nkey, "id": id})
			if err != nil {
				return err
			}
			if conflict != nil {
				return ErrTaskTemplateNameConflict
			}
			record.Set("name", *patch.Name)
			record.Set("nkey", *nkey)
		}
		if patch.Description != nil {
			record.Set("description", *patch.Description)
		}
		if patch.Goal != nil {
			record.Set("goal", *patch.Goal)
		}
		if patch.SetCategoryID {
			value := ""
			if patch.CategoryID != nil {
				value = *patch.CategoryID
			}
			record.Set("category_id", value)
		}
		if patch.SetInterceptRules {
			record.Set("intercept_rules", rulesJSON)
		}
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTaskTemplate(id)
}

func (store *Store) DeleteTaskTemplate(id string) (bool, error) {
	deleted := false
	err := store.withTransaction("delete task template", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_templates", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := txApp.Delete(record); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	return deleted, err
}
