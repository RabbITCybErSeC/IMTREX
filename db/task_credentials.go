package db

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

type TaskCredential struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Label     string    `json:"label"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Role      string    `json:"role"`
	Notes     string    `json:"notes"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const (
	maxTaskCredentialLabelRunes    = 200
	maxTaskCredentialUsernameRunes = 200
	maxTaskCredentialPasswordRunes = 1024
	maxTaskCredentialRoleRunes     = 100
	maxTaskCredentialNotesRunes    = 4000
)

type TaskCredentialInput struct {
	Label    string `json:"label"`
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Notes    string `json:"notes"`
	Source   string `json:"source,omitempty"`
}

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

func (d *DB) CreateTaskCredential(taskID int64, input TaskCredentialInput) (*TaskCredential, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("a task id is required")
	}
	normalized, err := normalizeTaskCredentialInput(input)
	if err != nil {
		return nil, err
	}
	sealed, err := d.sealText(normalized.Password, taskCredentialPasswordAAD)
	if err != nil {
		return nil, err
	}
	credential := &TaskCredential{
		TaskID:   taskID,
		Label:    normalized.Label,
		Username: normalized.Username,
		Password: normalized.Password,
		Role:     normalized.Role,
		Notes:    normalized.Notes,
		Source:   normalized.Source,
	}
	err = d.QueryRow(`
INSERT INTO task_credentials(task_id, label, username, password_enc, role, notes, source)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, created_at, updated_at`,
		credential.TaskID, credential.Label, credential.Username, sealed,
		credential.Role, credential.Notes, credential.Source).
		Scan(&credential.ID, &credential.CreatedAt, &credential.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return credential, nil
}

func (d *DB) AddTaskCredential(taskID int64, input TaskCredentialInput) (*TaskCredential, error) {
	return d.CreateTaskCredential(taskID, input)
}

func (d *DB) ListTaskCredentials(taskID int64) ([]*TaskCredential, error) {
	rows, err := d.Query(`
SELECT id, task_id, label, username, password_enc, role, notes, source, created_at, updated_at
FROM task_credentials
WHERE task_id = $1
ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	credentials := []*TaskCredential{}
	for rows.Next() {
		var credential TaskCredential
		var sealedPassword string
		if err := rows.Scan(
			&credential.ID, &credential.TaskID, &credential.Label, &credential.Username,
			&sealedPassword, &credential.Role, &credential.Notes, &credential.Source,
			&credential.CreatedAt, &credential.UpdatedAt,
		); err != nil {
			return nil, err
		}
		password, err := d.openText(sealedPassword, taskCredentialPasswordAAD)
		if err != nil {
			return nil, fmt.Errorf("decrypt task credential %d: %w", credential.ID, err)
		}
		credential.Password = password
		credentials = append(credentials, &credential)
	}
	return credentials, rows.Err()
}

func (d *DB) DeleteTaskCredential(taskID, credentialID int64) (bool, error) {
	result, err := d.Exec(`DELETE FROM task_credentials WHERE id = $1 AND task_id = $2`, credentialID, taskID)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}

func (s *ExplorationStore) CreateTaskCredential(taskID int64, input TaskCredentialInput) (*TaskCredential, error) {
	return s.db.CreateTaskCredential(taskID, input)
}

func (s *ExplorationStore) AddTaskCredential(taskID int64, input TaskCredentialInput) (*TaskCredential, error) {
	return s.db.AddTaskCredential(taskID, input)
}

func (s *ExplorationStore) ListTaskCredentials(taskID int64) ([]*TaskCredential, error) {
	return s.db.ListTaskCredentials(taskID)
}

func (s *ExplorationStore) DeleteTaskCredential(taskID, credentialID int64) (bool, error) {
	return s.db.DeleteTaskCredential(taskID, credentialID)
}
