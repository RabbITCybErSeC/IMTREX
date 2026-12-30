package db

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

type User struct {
	ID              int64      `json:"id"`
	Username        string     `json:"username"`
	Email           string     `json:"email"`
	PasswordHash    string     `json:"-"`
	Source          string     `json:"source"`
	BreakGlass      bool       `json:"break_glass"`
	DisabledAt      *time.Time `json:"disabled_at,omitempty"`
	PasswordVersion int64      `json:"password_version"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type UserIdentity struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	Provider  string    `json:"provider"`
	Subject   string    `json:"subject"`
	CreatedAt time.Time `json:"created_at"`
}

type UserSession struct {
	ID         uuid.UUID  `json:"id"`
	UserID     int64      `json:"user_id"`
	AuthMethod string     `json:"auth_method"`
	IssuedAt   time.Time  `json:"issued_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

const (
	AdminUsername                = "IMTREX"
	legacyPasswordSettingKey     = "auth.password_hash"
	legacyTokenVersionSettingKey = "auth.token_version"
)

const userColumns = `id, username, COALESCE(email, ''), COALESCE(password_hash, ''), source, break_glass, disabled_at, password_version, created_at, updated_at`

// EnsureAdminUser seeds the break-glass administrator when missing and copies
// the pre-users auth.password_hash setting into an unset password hash.
func (d *DB) EnsureAdminUser() (*User, error) {
	_, err := d.Exec(`
INSERT INTO users (username, source, break_glass, password_version)
SELECT $1, 'local', true, 1 + CASE
    WHEN (SELECT BTRIM(value) FROM settings WHERE key = $2) ~ '^[0-9]+$'
    THEN (SELECT BTRIM(value) FROM settings WHERE key = $2)::BIGINT
    ELSE 0
END
WHERE NOT EXISTS (SELECT 1 FROM users WHERE LOWER(username) = LOWER($1))
ON CONFLICT DO NOTHING`, AdminUsername, legacyTokenVersionSettingKey)
	if err != nil {
		return nil, err
	}
	_, err = d.Exec(`
UPDATE users
SET password_hash = NULLIF(BTRIM(settings.value), '')
FROM settings
WHERE settings.key = $2
  AND BTRIM(settings.value) <> ''
  AND LOWER(users.username) = LOWER($1)
  AND COALESCE(users.password_hash, '') = ''`, AdminUsername, legacyPasswordSettingKey)
	if err != nil {
		return nil, err
	}
	user, err := d.GetUserByUsername(AdminUsername)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errors.New("admin user was not created")
	}
	return user, nil
}

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var user User
	var disabledAt sql.NullTime
	err := row.Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash,
		&user.Source,
		&user.BreakGlass,
		&disabledAt,
		&user.PasswordVersion,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if disabledAt.Valid {
		user.DisabledAt = &disabledAt.Time
	}
	return &user, nil
}

// GetUserByUsername looks up a user case-insensitively; nil,nil means not found.
func (d *DB) GetUserByUsername(username string) (*User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, nil
	}
	user, err := scanUser(d.QueryRow(
		`SELECT `+userColumns+` FROM users WHERE LOWER(username) = LOWER($1)`,
		username,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return user, err
}

// GetUserByID looks up a user by primary key; nil,nil means not found.
func (d *DB) GetUserByID(id int64) (*User, error) {
	if id <= 0 {
		return nil, nil
	}
	user, err := scanUser(d.QueryRow(`SELECT `+userColumns+` FROM users WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return user, err
}

// CreateUser inserts a local user account. Empty email and password hash are
// stored as NULL.
func (d *DB) CreateUser(username, email, passwordHash string) (*User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("the username must not be empty")
	}
	user, err := scanUser(d.QueryRow(`
INSERT INTO users (username, email, password_hash, source)
VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), 'local')
RETURNING `+userColumns, username, strings.TrimSpace(email), passwordHash))
	if err != nil {
		return nil, err
	}
	return user, nil
}

// SetUserPasswordHash stores a new password hash without changing the password
// version, used by first-run initialization before any session exists.
func (d *DB) SetUserPasswordHash(userID int64, passwordHash string) error {
	_, err := d.Exec(`UPDATE users SET password_hash = $2 WHERE id = $1`, userID, passwordHash)
	return err
}

// ChangeUserPassword atomically updates the hash, bumps password_version,
// revokes every session for the user, and mirrors the legacy auth settings.
func (d *DB) ChangeUserPassword(userID int64, passwordHash string) (*User, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	user, err := scanUser(tx.QueryRow(`
UPDATE users
SET password_hash = $2, password_version = password_version + 1
WHERE id = $1
RETURNING `+userColumns, userID, passwordHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return nil, err
	}
	if !strings.EqualFold(user.Username, AdminUsername) {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return user, nil
	}
	if _, err := tx.Exec(`
INSERT INTO settings (key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
		legacyPasswordSettingKey, passwordHash); err != nil {
		return nil, err
	}
	legacyVersion := user.PasswordVersion - 1
	if legacyVersion < 0 {
		legacyVersion = 0
	}
	if _, err := tx.Exec(`
INSERT INTO settings (key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
		legacyTokenVersionSettingKey, strconv.FormatInt(legacyVersion, 10)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return user, nil
}

// CreateSession inserts a user session, generating a UUID when missing.
func (d *DB) CreateSession(session UserSession) (*UserSession, error) {
	if session.ID == uuid.Nil {
		session.ID = uuid.New()
	}
	_, err := d.Exec(`
INSERT INTO user_sessions (id, user_id, auth_method, issued_at, expires_at)
VALUES ($1, $2, $3, $4, $5)`,
		session.ID, session.UserID, session.AuthMethod, session.IssuedAt, session.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &session, nil
}

// GetSession returns a session and its user; nil,nil,nil means not found.
func (d *DB) GetSession(id uuid.UUID) (*UserSession, *User, error) {
	if id == uuid.Nil {
		return nil, nil, nil
	}
	var session UserSession
	var sessionRevokedAt sql.NullTime
	var user User
	var disabledAt sql.NullTime
	err := d.QueryRow(`
SELECT s.id, s.user_id, s.auth_method, s.issued_at, s.expires_at, s.revoked_at,
       u.id, u.username, COALESCE(u.email, ''), COALESCE(u.password_hash, ''), u.source,
       u.break_glass, u.disabled_at, u.password_version, u.created_at, u.updated_at
FROM user_sessions s
JOIN users u ON u.id = s.user_id
WHERE s.id = $1`, id).Scan(
		&session.ID,
		&session.UserID,
		&session.AuthMethod,
		&session.IssuedAt,
		&session.ExpiresAt,
		&sessionRevokedAt,
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash,
		&user.Source,
		&user.BreakGlass,
		&disabledAt,
		&user.PasswordVersion,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if sessionRevokedAt.Valid {
		session.RevokedAt = &sessionRevokedAt.Time
	}
	if disabledAt.Valid {
		user.DisabledAt = &disabledAt.Time
	}
	return &session, &user, nil
}

// RevokeSession marks one session revoked; already-revoked sessions are unchanged.
func (d *DB) RevokeSession(id uuid.UUID) error {
	if id == uuid.Nil {
		return nil
	}
	_, err := d.Exec(`UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	return err
}

// RevokeUserSessions revokes every active session belonging to userID.
func (d *DB) RevokeUserSessions(userID int64) error {
	_, err := d.Exec(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}
