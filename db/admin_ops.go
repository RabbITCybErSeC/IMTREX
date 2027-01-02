package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	minAdminPasswordRunes = 12
	maxAdminPasswordBytes = 72
)

func ValidateAdminPassword(password string) error {
	if utf8.RuneCountInString(password) < minAdminPasswordRunes {
		return fmt.Errorf("password must be at least %d characters", minAdminPasswordRunes)
	}
	if len(password) > maxAdminPasswordBytes {
		return fmt.Errorf("password cannot exceed %d bytes", maxAdminPasswordBytes)
	}
	return nil
}

func registerDefaultAdminHandlers(store *Store) error {
	handlers := map[AdminOperation]AdminHandler{
		AdminBackup: func(request AdminRequest) (AdminResponse, error) {
			stream, cleanup, err := store.OpenTransientBackup()
			if err != nil {
				return AdminResponse{}, err
			}
			return AdminResponse{OK: true, Stream: stream, Cleanup: cleanup}, nil
		},
		AdminResetPassword: func(request AdminRequest) (AdminResponse, error) {
			if err := store.ResetUserPassword(request.Username, request.Password); err != nil {
				return AdminResponse{}, err
			}
			return AdminResponse{OK: true}, nil
		},
		AdminSuperuserUpsert: func(request AdminRequest) (AdminResponse, error) {
			if err := store.UpsertSuperuser(request.Email, request.Password); err != nil {
				return AdminResponse{}, err
			}
			return AdminResponse{OK: true}, nil
		},
		AdminUserCreate: func(request AdminRequest) (AdminResponse, error) {
			if err := store.CreateUser(request.Username, request.Password); err != nil {
				return AdminResponse{}, err
			}
			return AdminResponse{OK: true}, nil
		},
		AdminUserDisable: func(request AdminRequest) (AdminResponse, error) {
			if err := store.SetUserDisabled(request.Username, true); err != nil {
				return AdminResponse{}, err
			}
			return AdminResponse{OK: true}, nil
		},
		AdminUserEnable: func(request AdminRequest) (AdminResponse, error) {
			if err := store.SetUserDisabled(request.Username, false); err != nil {
				return AdminResponse{}, err
			}
			return AdminResponse{OK: true}, nil
		},
	}
	for operation, handler := range handlers {
		if err := store.registerAdminHandler(operation, handler); err != nil {
			return err
		}
	}
	return nil
}

func (store *Store) OpenTransientBackup() (io.ReadCloser, func(), error) {
	if store == nil || store.App == nil {
		return nil, nil, errors.New("pocketbase store is unavailable")
	}
	random := make([]byte, 6)
	if _, err := rand.Read(random); err != nil {
		return nil, nil, fmt.Errorf("generate backup name: %w", err)
	}
	name := fmt.Sprintf("imtrex_backup_%s_%s.zip", time.Now().UTC().Format("20060102150405"), hex.EncodeToString(random))
	path := filepath.Join(store.DataDir(), core.LocalBackupsDirName, name)
	cleanup := func() {
		_ = os.Remove(path)
		_ = os.Remove(path + ".attrs")
	}
	if err := store.CreateBackup(name); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("create backup: %w", err)
	}
	file, err := os.Open(path)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("open backup archive: %w", err)
	}
	return file, cleanup, nil
}

func (store *Store) ResetUserPassword(username, password string) error {
	if err := ValidateAdminPassword(password); err != nil {
		return err
	}
	record, err := store.findAdminUser(username)
	if err != nil {
		return err
	}
	userID := record.Id
	if err := store.withTransaction("reset user password", func(txApp core.App) error {
		current, err := txApp.FindRecordById("users", userID)
		if err != nil {
			return err
		}
		current.Set("password", password)
		current.RefreshTokenKey()
		return txApp.Save(current)
	}); err != nil {
		return fmt.Errorf("reset password: %w", err)
	}
	store.revokeUserState(userID)
	return nil
}

func (store *Store) UpsertSuperuser(email, password string) error {
	email = strings.TrimSpace(email)
	if email == "" {
		return errors.New("email is required")
	}
	if err := ValidateAdminPassword(password); err != nil {
		return err
	}
	return store.withTransaction("upsert superuser", func(txApp core.App) error {
		var id string
		err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM _superusers WHERE LOWER(COALESCE(email, '')) = LOWER({:email}) LIMIT 1`,
		).Bind(dbx.Params{"email": email}).Row(&id)
		var record *core.Record
		if err == nil && id != "" {
			record, err = txApp.FindRecordById(core.CollectionNameSuperusers, id)
			if err != nil {
				return err
			}
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		} else {
			collection, findErr := txApp.FindCachedCollectionByNameOrId(core.CollectionNameSuperusers)
			if findErr != nil {
				return findErr
			}
			record = core.NewRecord(collection)
			record.Set("email", email)
			record.Set("verified", true)
		}
		record.Set("password", password)
		record.RefreshTokenKey()
		return txApp.Save(record)
	})
}

func (store *Store) CreateUser(username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	if err := ValidateAdminPassword(password); err != nil {
		return err
	}
	return store.withTransaction("create user", func(txApp core.App) error {
		var existingID string
		err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM users WHERE username = {:username} COLLATE NOCASE LIMIT 1`,
		).Bind(dbx.Params{"username": username}).Row(&existingID)
		if err == nil && existingID != "" {
			return fmt.Errorf("user %s already exists", username)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		collection, err := txApp.FindCachedCollectionByNameOrId("users")
		if err != nil {
			return err
		}
		record := core.NewRecord(collection)
		record.Set("username", username)
		record.Set("password", password)
		record.Set("source", "local")
		record.Set("break_glass", false)
		record.Set("disabled_at", "")
		return txApp.Save(record)
	})
}

func (store *Store) SetUserDisabled(username string, disabled bool) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username is required")
	}
	record, err := store.findUserByUsername(username)
	if err != nil {
		return err
	}
	userID := record.Id
	if err := store.withTransaction("set user disabled", func(txApp core.App) error {
		current, err := txApp.FindRecordById("users", userID)
		if err != nil {
			return err
		}
		if disabled {
			current.Set("disabled_at", pbNow())
			current.RefreshTokenKey()
		} else {
			current.Set("disabled_at", "")
		}
		return txApp.Save(current)
	}); err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	if disabled {
		store.revokeUserState(userID)
	}
	return nil
}

func (store *Store) findAdminUser(username string) (*core.Record, error) {
	username = strings.TrimSpace(username)
	if username != "" {
		return store.findUserByUsername(username)
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT id FROM users WHERE break_glass = true ORDER BY id`,
	).Rows()
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(ids) == 0 {
		return nil, errors.New("no break-glass user found; specify --username")
	}
	if len(ids) > 1 {
		return nil, errors.New("multiple break-glass users found; specify --username")
	}
	return store.FindRecordById("users", ids[0])
}

func (store *Store) findUserByUsername(username string) (*core.Record, error) {
	var id string
	err := store.NonconcurrentDB().NewQuery(
		`SELECT id FROM users WHERE username = {:username} COLLATE NOCASE LIMIT 1`,
	).Bind(dbx.Params{"username": username}).Row(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("user %s not found", username)
	}
	if err != nil {
		return nil, err
	}
	return store.FindRecordById("users", id)
}

func (store *Store) SetUserRevocationHook(hook func(string)) {
	store.userRevocationMutex.Lock()
	store.userRevocationHook = hook
	store.userRevocationMutex.Unlock()
}

func (store *Store) revokeUserState(userID string) {
	if store == nil || userID == "" {
		return
	}
	store.userRevocationMutex.RLock()
	hook := store.userRevocationHook
	store.userRevocationMutex.RUnlock()
	if hook != nil {
		hook(userID)
		return
	}
	broker := store.SubscriptionsBroker()
	if broker == nil {
		return
	}
	for clientID, client := range broker.Clients() {
		authRecord, _ := client.Get(apis.RealtimeClientAuthKey).(*core.Record)
		if authRecord != nil && authRecord.Collection() != nil &&
			authRecord.Collection().Name == "users" && authRecord.Id == userID {
			broker.Unregister(clientID)
		}
	}
}
