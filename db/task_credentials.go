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

const (
	maxTaskCredentialLabelRunes    = 200
	maxTaskCredentialUsernameRunes = 200
	maxTaskCredentialPasswordRunes = 1024
	maxTaskCredentialRoleRunes     = 100
	maxTaskCredentialNotesRunes    = 4000
)

func normalizeTaskCredentialInput(input TaskCredentialInput) (TaskCredentialInput, error) {
	input.Label = strings.TrimSpace(input.Label)
	input.Username = strings.TrimSpace(input.Username)
	input.Role = strings.TrimSpace(input.Role)
	input.Notes = strings.TrimSpace(input.Notes)
	input.Source = strings.ToLower(strings.TrimSpace(input.Source))
	if input.Source == "" {
		input.Source = "operator"
	}
	if input.Label == "" {
		return input, fmt.Errorf("the credential label must not be empty")
	}
	if input.Username == "" {
		return input, fmt.Errorf("the credential username must not be empty")
	}
	if strings.TrimSpace(input.Password) == "" {
		return input, fmt.Errorf("the credential password must not be empty")
	}
	if input.Source != "operator" && input.Source != "agent" {
		return input, fmt.Errorf("the credential source must be operator or agent")
	}
	if utf8.RuneCountInString(input.Label) > maxTaskCredentialLabelRunes {
		return input, fmt.Errorf("the credential label may not exceed %d characters", maxTaskCredentialLabelRunes)
	}
	if utf8.RuneCountInString(input.Username) > maxTaskCredentialUsernameRunes {
		return input, fmt.Errorf("the credential username may not exceed %d characters", maxTaskCredentialUsernameRunes)
	}
	if utf8.RuneCountInString(input.Password) > maxTaskCredentialPasswordRunes {
		return input, fmt.Errorf("the credential password may not exceed %d characters", maxTaskCredentialPasswordRunes)
	}
	if utf8.RuneCountInString(input.Role) > maxTaskCredentialRoleRunes {
		return input, fmt.Errorf("the credential role may not exceed %d characters", maxTaskCredentialRoleRunes)
	}
	if utf8.RuneCountInString(input.Notes) > maxTaskCredentialNotesRunes {
		return input, fmt.Errorf("the credential notes may not exceed %d characters", maxTaskCredentialNotesRunes)
	}
	return input, nil
}

func (store *Store) CreateTaskCredential(taskID string, input TaskCredentialInput) (*TaskCredential, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, fmt.Errorf("a task id is required")
	}
	normalized, err := normalizeTaskCredentialInput(input)
	if err != nil {
		return nil, err
	}
	credential := &TaskCredential{
		TaskID: taskID, Label: normalized.Label, Username: normalized.Username,
		Password: normalized.Password, Role: normalized.Role, Notes: normalized.Notes,
		Source: normalized.Source,
	}
	err = store.withTransaction("create task credential", func(txApp core.App) error {
		record, err := createRecord(txApp, "task_credentials", map[string]any{
			"task_id": taskID, "label": normalized.Label, "username": normalized.Username,
			"password_enc": normalized.Password, "role": normalized.Role,
			"notes": normalized.Notes, "source": normalized.Source,
		})
		if err != nil {
			return err
		}
		credential.ID = record.Id
		credential.CreatedAt = parsePBTime(record.GetString("created"))
		credential.UpdatedAt = parsePBTime(record.GetString("updated"))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return credential, nil
}

func (store *Store) AddTaskCredential(taskID string, input TaskCredentialInput) (*TaskCredential, error) {
	return store.CreateTaskCredential(taskID, input)
}

func (store *Store) ListTaskCredentials(taskID string) ([]*TaskCredential, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, task_id, COALESCE(label, ''), COALESCE(username, ''), COALESCE(password_enc, ''),
       COALESCE(role, ''), COALESCE(notes, ''), COALESCE(source, ''), COALESCE(created, ''), COALESCE(updated, '')
FROM task_credentials WHERE task_id = {:task} ORDER BY rowid`).
		Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	credentials := []*TaskCredential{}
	for rows.Next() {
		credential := TaskCredential{}
		var sealedPassword, created, updated string
		if err := rows.Scan(&credential.ID, &credential.TaskID, &credential.Label, &credential.Username,
			&sealedPassword, &credential.Role, &credential.Notes, &credential.Source, &created, &updated); err != nil {
			return nil, err
		}
		password, err := store.openText(sealedPassword, taskCredentialPasswordAAD)
		if err != nil {
			return nil, fmt.Errorf("decrypt task credential %s: %w", credential.ID, err)
		}
		credential.Password = password
		credential.CreatedAt = parsePBTime(created)
		credential.UpdatedAt = parsePBTime(updated)
		credentials = append(credentials, &credential)
	}
	return credentials, rows.Err()
}

func (store *Store) DeleteTaskCredential(taskID, credentialID string) (bool, error) {
	deleted := false
	err := store.withTransaction("delete task credential", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_credentials", credentialID)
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

func (exploration *ExplorationStore) CreateTaskCredential(taskID string, input TaskCredentialInput) (*TaskCredential, error) {
	return exploration.store.CreateTaskCredential(taskID, input)
}

func (exploration *ExplorationStore) AddTaskCredential(taskID string, input TaskCredentialInput) (*TaskCredential, error) {
	return exploration.store.AddTaskCredential(taskID, input)
}

func (exploration *ExplorationStore) ListTaskCredentials(taskID string) ([]*TaskCredential, error) {
	return exploration.store.ListTaskCredentials(taskID)
}

func (exploration *ExplorationStore) DeleteTaskCredential(taskID, credentialID string) (bool, error) {
	return exploration.store.DeleteTaskCredential(taskID, credentialID)
}
