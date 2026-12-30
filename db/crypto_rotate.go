package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type sealedValueKind int

const (
	sealedTextValue sealedValueKind = iota
	sealedJSONValue
)

// sealedRotationTarget describes one credential-bearing column. Keeping the
// targets in a single declarative table makes adding a new sealed column a
// one-entry change instead of another hand-written query pair.
type sealedRotationTarget struct {
	name        string
	table       string
	keyColumn   string
	valueColumn string
	kind        sealedValueKind
	nullable    bool
	aad         string
	aadForKey   bool
	keyIsText   bool
	includeKey  func(string) bool
}

var sealedRotationTargets = []sealedRotationTarget{
	{
		name:        "llm_profiles.api_key",
		table:       "llm_profiles",
		keyColumn:   "id",
		valueColumn: "api_key",
		kind:        sealedTextValue,
		nullable:    true,
		aad:         llmAPIKeyAAD,
	},
	{
		name:        "llm_profiles.proxy",
		table:       "llm_profiles",
		keyColumn:   "id",
		valueColumn: "proxy",
		kind:        sealedTextValue,
		nullable:    true,
		aad:         llmProxyAAD,
	},
	{
		name:        "llm_profiles.custom_headers_enc",
		table:       "llm_profiles",
		keyColumn:   "id",
		valueColumn: "custom_headers_enc",
		kind:        sealedTextValue,
		aad:         llmCustomHeadersAAD,
	},
	{
		name:        "settings",
		table:       "settings",
		keyColumn:   "key",
		keyIsText:   true,
		valueColumn: "value",
		kind:        sealedTextValue,
		aadForKey:   true,
		includeKey:  func(key string) bool { return isSecretSettingKey(key) && key != settingProxyCheckURL },
	},
	{
		name:        "mcp_servers.env",
		table:       "mcp_servers",
		keyColumn:   "id",
		valueColumn: "env",
		kind:        sealedJSONValue,
		aad:         mcpEnvAAD,
	},
	{
		name:        "notification_channels.config",
		table:       "notification_channels",
		keyColumn:   "id",
		valueColumn: "config",
		kind:        sealedJSONValue,
		aad:         notificationConfigAAD,
	},
	{
		name:        "tools.exec",
		table:       "tools",
		keyColumn:   "key",
		keyIsText:   true,
		valueColumn: "exec",
		kind:        sealedJSONValue,
		aad:         toolExecAAD,
	},
	{
		name:        "task_credentials.password_enc",
		table:       "task_credentials",
		keyColumn:   "id",
		valueColumn: "password_enc",
		kind:        sealedTextValue,
		aad:         taskCredentialPasswordAAD,
	},
	{
		name:        "chat_bridges.bot_token_enc",
		table:       "chat_bridges",
		keyColumn:   "id",
		valueColumn: "bot_token_enc",
		kind:        sealedTextValue,
		aad:         chatBridgeBotTokenAAD,
	},
	{
		name:        "proxy_pool.address_enc",
		table:       "proxy_pool",
		keyColumn:   "id",
		valueColumn: "address_enc",
		kind:        sealedTextValue,
		aad:         proxyPoolAddressAAD,
	},
	{
		name:        "settings.proxy_check_url",
		table:       "settings",
		keyColumn:   "key",
		keyIsText:   true,
		valueColumn: "value",
		kind:        sealedTextValue,
		aadForKey:   true,
		includeKey:  func(key string) bool { return key == settingProxyCheckURL },
	},
	{
		name:        "traffic_rewrite_rules.matchers_enc",
		table:       "traffic_rewrite_rules",
		keyColumn:   "id",
		valueColumn: "matchers_enc",
		kind:        sealedTextValue,
		aad:         trafficRewriteMatchersAAD,
	},
	{
		name:        "traffic_rewrite_rules.actions_enc",
		table:       "traffic_rewrite_rules",
		keyColumn:   "id",
		valueColumn: "actions_enc",
		kind:        sealedTextValue,
		aad:         trafficRewriteActionsAAD,
	},
	{
		name:        "traffic_tamper_hooks.source_enc",
		table:       "traffic_tamper_hooks",
		keyColumn:   "id",
		valueColumn: "source_enc",
		kind:        sealedTextValue,
		aad:         trafficTamperHookSourceAAD,
	},
	{
		name:        "traffic_tamper_hook_versions.source_enc",
		table:       "traffic_tamper_hook_versions",
		keyColumn:   "id",
		valueColumn: "source_enc",
		kind:        sealedTextValue,
		aad:         trafficTamperHookVersionSourceAAD,
	},
}

func (target sealedRotationTarget) selectQuery() string {
	keyExpression := target.keyColumn
	if !target.keyIsText {
		keyExpression += "::text"
	}
	return fmt.Sprintf("SELECT %s, COALESCE(%s::text, '') FROM %s",
		keyExpression, target.valueColumn, target.table)
}

func (target sealedRotationTarget) updateQuery() string {
	keyCondition := target.keyColumn + " = $1"
	if !target.keyIsText {
		keyCondition = target.keyColumn + " = $1::bigint"
	}
	valueExpression := "$2"
	switch target.kind {
	case sealedJSONValue:
		valueExpression = "$2::jsonb"
	case sealedTextValue:
		if target.nullable {
			valueExpression = "NULLIF($2, '')"
		}
	}
	return fmt.Sprintf("UPDATE %s SET %s = %s WHERE %s",
		target.table, target.valueColumn, valueExpression, keyCondition)
}

func rotateSealedValue(oldBox, newBox *SecretBox, target sealedRotationTarget, key, rawValue string) (string, error) {
	aad := target.aad
	if target.aadForKey {
		aad = settingAAD(key)
	}
	if target.kind == sealedJSONValue {
		sealedValue := rawValue
		if decoded, ok := encryptedJSONString(json.RawMessage(rawValue)); ok {
			sealedValue = decoded
		}
		plaintext, err := oldBox.Open(sealedValue, aad)
		if err != nil {
			return "", err
		}
		sealed, err := newBox.Seal(plaintext, aad)
		if err != nil {
			return "", err
		}
		encoded, err := json.Marshal(sealed)
		if err != nil {
			return "", fmt.Errorf("encode sealed json: %w", err)
		}
		return string(encoded), nil
	}
	plaintext, err := oldBox.Open(rawValue, aad)
	if err != nil {
		return "", err
	}
	return newBox.Seal(plaintext, aad)
}

type sealedRowUpdate struct {
	key   string
	value string
}

func collectTargetUpdates(ctx context.Context, tx *sql.Tx, oldBox, newBox *SecretBox, target sealedRotationTarget) ([]sealedRowUpdate, error) {
	rows, err := tx.QueryContext(ctx, target.selectQuery())
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", target.name, err)
	}
	defer rows.Close()

	var updates []sealedRowUpdate
	for rows.Next() {
		var key, rawValue string
		if err := rows.Scan(&key, &rawValue); err != nil {
			return nil, fmt.Errorf("scan %s: %w", target.name, err)
		}
		if target.includeKey != nil && !target.includeKey(key) {
			continue
		}
		if rawValue == "" {
			continue
		}
		sealed, err := rotateSealedValue(oldBox, newBox, target, key, rawValue)
		if err != nil {
			return nil, fmt.Errorf("rotate %s key=%q: %w", target.name, key, err)
		}
		updates = append(updates, sealedRowUpdate{key: key, value: sealed})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", target.name, err)
	}
	return updates, nil
}

func applyTargetUpdates(ctx context.Context, tx *sql.Tx, target sealedRotationTarget, updates []sealedRowUpdate) error {
	query := target.updateQuery()
	for _, update := range updates {
		if _, err := tx.ExecContext(ctx, query, update.key, update.value); err != nil {
			return fmt.Errorf("write %s key=%q: %w", target.name, update.key, err)
		}
	}
	return nil
}

// RotateSecretKey re-encrypts every sealed database value from oldBox to newBox
// in one PostgreSQL transaction, bumps every user's password version, and
// revokes all active sessions. Any failure rolls the whole transaction back.
func (d *DB) RotateSecretKey(ctx context.Context, oldBox, newBox *SecretBox) error {
	if d == nil || d.DB == nil {
		return errors.New("rotate secrets: database is not open")
	}
	if oldBox == nil || newBox == nil {
		return errors.New("rotate secrets: old and new secret boxes are required")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("rotate secrets: begin: %w", err)
	}
	defer tx.Rollback()

	for _, target := range sealedRotationTargets {
		updates, err := collectTargetUpdates(ctx, tx, oldBox, newBox, target)
		if err != nil {
			return fmt.Errorf("rotate secrets: %w", err)
		}
		if err := applyTargetUpdates(ctx, tx, target, updates); err != nil {
			return fmt.Errorf("rotate secrets: %w", err)
		}
	}
	if err := rotateProxyPoolSecrets(ctx, tx, newBox); err != nil {
		return fmt.Errorf("rotate secrets: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_version = password_version + 1`); err != nil {
		return fmt.Errorf("rotate secrets: bump password versions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_sessions SET revoked_at = now() WHERE revoked_at IS NULL`); err != nil {
		return fmt.Errorf("rotate secrets: revoke sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("rotate secrets: commit: %w", err)
	}
	d.setSecretBox(newBox)
	return nil
}

// SecretKeyPath returns the active secret.key path for this process.
func SecretKeyPath() string {
	return secretKeyPath()
}

func readSecretKeyFile(path string) ([]byte, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink secret key %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read secret key %s: %w", path, err)
	}
	key, err := parseSecretKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("read secret key %s: %w", path, err)
	}
	return key, nil
}

func writePendingSecretKeyFile(path string, key []byte) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create secret key directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("tighten secret key directory %s: %w", dir, err)
	}
	pending, err := os.CreateTemp(dir, ".secret.key-*")
	if err != nil {
		return "", fmt.Errorf("create pending secret key: %w", err)
	}
	pendingPath := pending.Name()
	removePending := func() {
		_ = pending.Close()
		_ = os.Remove(pendingPath)
	}
	if err := pending.Chmod(0o600); err != nil {
		removePending()
		return "", fmt.Errorf("set pending secret key mode: %w", err)
	}
	if _, err := pending.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
		removePending()
		return "", fmt.Errorf("write pending secret key: %w", err)
	}
	if err := pending.Sync(); err != nil {
		removePending()
		return "", fmt.Errorf("sync pending secret key: %w", err)
	}
	if err := pending.Close(); err != nil {
		_ = os.Remove(pendingPath)
		return "", fmt.Errorf("close pending secret key: %w", err)
	}
	return pendingPath, nil
}

// RotateSecretKeyFile generates a fresh 256-bit key, re-encrypts all sealed
// database values in one committed transaction, and only then atomically
// renames the new secret.key file into place with mode 0600. On any failure
// before the commit, the old key file is left untouched.
func RotateSecretKeyFile(ctx context.Context, d *DB, keyPath string) error {
	if strings.TrimSpace(keyPath) == "" {
		return errors.New("rotate secrets: empty secret key path")
	}
	oldKey, err := readSecretKeyFile(keyPath)
	if err != nil {
		return err
	}
	oldBox, err := newSecretBox(oldKey)
	if err != nil {
		return err
	}
	newKey := make([]byte, secretKeyBytes)
	if _, err := rand.Read(newKey); err != nil {
		return fmt.Errorf("generate secret key: %w", err)
	}
	newBox, err := newSecretBox(newKey)
	if err != nil {
		return err
	}
	pendingPath, err := writePendingSecretKeyFile(keyPath, newKey)
	if err != nil {
		return err
	}
	defer func() {
		if pendingPath != "" {
			_ = os.Remove(pendingPath)
		}
	}()
	if err := d.RotateSecretKey(ctx, oldBox, newBox); err != nil {
		return err
	}
	if err := os.Rename(pendingPath, keyPath); err != nil {
		return fmt.Errorf("replace secret key %s: %w", keyPath, err)
	}
	pendingPath = ""
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return fmt.Errorf("tighten secret key %s: %w", keyPath, err)
	}
	return nil
}
