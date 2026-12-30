package db

import "database/sql"

// Settings is a tiny key-value store for global app config the UI toggles at
// runtime (e.g. traffic_capture). Missing keys fall back to caller defaults.

// GetSetting returns the stored value and ok=false when the key is unset.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if isSecretSettingKey(key) {
		value, err = d.openText(value, settingAAD(key))
		if err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	if isSecretSettingKey(key) {
		sealed, err := d.sealText(value, settingAAD(key))
		if err != nil {
			return err
		}
		value = sealed
	}
	_, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// InsertSettingIfAbsent inserts only if the key is absent; otherwise it preserves the value.
// It is intended for first-use-only settings such as auth.password_hash; the database
// primary key enforces this even when an earlier GetSetting check fails or races.
// Unlike ON CONFLICT DO UPDATE, the existing setting cannot be overwritten.
func (d *DB) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	if isSecretSettingKey(key) {
		sealed, err := d.sealText(value, settingAAD(key))
		if err != nil {
			return false, err
		}
		value = sealed
	}
	res, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}
