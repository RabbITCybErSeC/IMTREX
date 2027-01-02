package db

import (
	"database/sql"
	"errors"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// GetSetting returns the stored value and ok=false when the key is unset.
func (store *Store) GetSetting(key string) (value string, ok bool, err error) {
	err = store.NonconcurrentDB().NewQuery(`SELECT COALESCE(value, '') FROM settings WHERE key = {:key}`).
		Bind(map[string]any{"key": key}).Row(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if isSecretSettingKey(key) {
		box := store.currentSecretBox()
		if box == nil {
			return "", false, errors.New("secret key is not configured")
		}
		value, err = box.Open(value, settingAAD(key))
		if err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

// SetSetting upserts a setting value.
func (store *Store) SetSetting(key, value string) error {
	return store.withTransaction("set setting", func(txApp core.App) error {
		return writeSetting(txApp, key, value)
	})
}

// InsertSettingIfAbsent inserts only if the key is absent.
func (store *Store) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	err = store.withTransaction("insert setting if absent", func(txApp core.App) error {
		existing, err := findByField(txApp, "settings", "key", key)
		if err != nil {
			return err
		}
		if existing != nil {
			inserted = false
			return nil
		}
		inserted = true
		return writeSetting(txApp, key, value)
	})
	return inserted, err
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (store *Store) GetBool(key string, def bool) bool {
	value, ok, err := store.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return value == "true" || value == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (store *Store) SetBool(key string, val bool) error {
	if val {
		return store.SetSetting(key, "true")
	}
	return store.SetSetting(key, "false")
}
