package db

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/RabbITCybErSeC/IMTREX/config"
)

// Secret values are sealed with AES-256-GCM. The "enc:v1:" prefix marks a
// ciphertext and lets Open fail closed when a key is missing or wrong. Every
// encrypted column uses an explicit AAD so ciphertext cannot be transplanted
// between tables or columns.
const (
	encryptedPrefix   = "enc:v1:"
	secretKeyFilename = "secret.key"
	secretKeyBytes    = 32
)

// Per-column AAD values. Change these only with a migration that re-seals every row.
const (
	llmAPIKeyAAD              = "llm_profiles.api_key"
	llmProxyAAD               = "llm_profiles.proxy"
	llmCustomHeadersAAD       = "llm_profiles.custom_headers"
	mcpEnvAAD                 = "mcp_servers.env"
	notificationConfigAAD     = "notification_channels.config"
	toolExecAAD               = "tools.exec"
	taskCredentialPasswordAAD = "task_credentials.password"
	settingsAADPrefix         = "settings."
)

// secretSettingKeys are the settings rows that carry credentials.
var secretSettingKeys = map[string]struct{}{
	"anthropic_api_key":     {},
	"openai_api_key":        {},
	"global_proxy":          {},
	"brave_api_key":         {},
	"tavily_api_key":        {},
	"brave_search_api_key":  {},
	"tavily_search_api_key": {},
	"web_search_proxy":      {},
}

func isSecretSettingKey(key string) bool {
	_, ok := secretSettingKeys[key]
	return ok
}

func settingAAD(key string) string {
	return settingsAADPrefix + key
}

// SecretBox holds the AES-256-GCM key used to seal credential-bearing columns.
// A nil SecretBox still opens plaintext, but refuses enc:v1: values (fail closed).
type SecretBox struct {
	aead cipher.AEAD
}

// secretBoxes keeps each opened DB's key without adding state to the DB struct
// (existing tests construct DB values with a single positional *sql.DB field).
// Keys are bound at Open; test DBs built directly load lazily on first use.
var secretBoxes sync.Map // map[*DB]*SecretBox

func (d *DB) setSecretBox(box *SecretBox) {
	secretBoxes.Store(d, box)
}

// Close releases the pool and its cached secret box.
func (d *DB) Close() error {
	runCloseHooks(d)
	secretBoxes.Delete(d)
	return d.DB.Close()
}

func (d *DB) secretBox() (*SecretBox, error) {
	if value, ok := secretBoxes.Load(d); ok {
		if box, ok := value.(*SecretBox); ok && box != nil {
			return box, nil
		}
	}
	box, err := loadSecretBox()
	if err != nil {
		return nil, err
	}
	secretBoxes.Store(d, box)
	return box, nil
}

func newSecretBox(key []byte) (*SecretBox, error) {
	if len(key) != secretKeyBytes {
		return nil, fmt.Errorf("secret key must be %d bytes, got %d", secretKeyBytes, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return &SecretBox{aead: aead}, nil
}

// Seal encrypts plaintext with the given AAD. Empty plaintext stays empty so an
// unset credential is still distinguishable from a sealed one.
func (box *SecretBox) Seal(plaintext, aad string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if box == nil || box.aead == nil {
		return "", errors.New("secret key is not configured")
	}
	nonce := make([]byte, box.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := box.aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return encryptedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Open decrypts an enc:v1: value and verifies the AAD. Plaintext passes through
// unchanged for pre-backfill rows. A ciphertext with a missing/wrong key or a
// different AAD is an error.
func (box *SecretBox) Open(value, aad string) (string, error) {
	if !strings.HasPrefix(value, encryptedPrefix) {
		return value, nil
	}
	if box == nil || box.aead == nil {
		return "", errors.New("encrypted value found but the secret key is not configured")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, encryptedPrefix))
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	nonceSize := box.aead.NonceSize()
	if len(raw) < nonceSize+box.aead.Overhead() {
		return "", errors.New("ciphertext is too short")
	}
	plain, err := box.aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(aad))
	if err != nil {
		return "", fmt.Errorf("decrypt ciphertext: %w", err)
	}
	return string(plain), nil
}

// loadSecretBox resolves the encryption key from IMTREX_SECRET_KEY, or from
// <key-dir>/secret.key (creating it with 0600 in a 0700 directory if absent).
func loadSecretBox() (*SecretBox, error) {
	if encoded := strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY")); encoded != "" {
		key, err := parseSecretKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("IMTREX_SECRET_KEY: %w", err)
		}
		return newSecretBox(key)
	}
	key, err := loadOrCreateSecretKeyFile(secretKeyPath())
	if err != nil {
		return nil, err
	}
	return newSecretBox(key)
}

func secretKeyPath() string {
	if path := strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY_FILE")); path != "" {
		return path
	}
	return filepath.Join(config.KeyDir(), secretKeyFilename)
}

func parseSecretKey(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if len(encoded) == hex.EncodedLen(secretKeyBytes) {
		if key, err := hex.DecodeString(encoded); err == nil && len(key) == secretKeyBytes {
			return key, nil
		}
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err := encoding.DecodeString(encoded); err == nil && len(key) == secretKeyBytes {
			return key, nil
		}
	}
	return nil, errors.New("secret key must be 32 bytes encoded as 64 hex characters or base64")
}

func loadOrCreateSecretKeyFile(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create secret key directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tighten secret key directory %s: %w", dir, err)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink secret key %s", path)
	}
	if data, err := os.ReadFile(path); err == nil {
		key, perr := parseSecretKey(string(data))
		if perr != nil {
			return nil, fmt.Errorf("read secret key %s: %w", path, perr)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("tighten secret key %s: %w", path, err)
		}
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secret key %s: %w", path, err)
	}
	key := make([]byte, secretKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate secret key: %w", err)
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write secret key %s: %w", path, err)
	}
	return key, nil
}

func isEncryptedText(value string) bool {
	return strings.HasPrefix(value, encryptedPrefix)
}

// sealText seals a TEXT column value; already-sealed values pass through so a
// retried write cannot double-encrypt.
func (d *DB) sealText(value, aad string) (string, error) {
	if value == "" || isEncryptedText(value) {
		return value, nil
	}
	box, err := d.secretBox()
	if err != nil {
		return "", err
	}
	return box.Seal(value, aad)
}

func (d *DB) openText(value, aad string) (string, error) {
	if !isEncryptedText(value) {
		return value, nil
	}
	box, err := d.secretBox()
	if err != nil {
		return "", err
	}
	return box.Open(value, aad)
}

// JSONB columns store a sealed value as a JSON string ("enc:v1:...") so the
// column stays valid JSONB while its contents are encrypted.
func (d *DB) sealJSON(raw json.RawMessage, aad string) (json.RawMessage, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	if _, ok := encryptedJSONString(raw); ok {
		return raw, nil
	}
	box, err := d.secretBox()
	if err != nil {
		return nil, err
	}
	sealed, err := box.Seal(string(raw), aad)
	if err != nil {
		return nil, err
	}
	return json.Marshal(sealed)
}

func (d *DB) openJSON(raw json.RawMessage, aad string) (json.RawMessage, error) {
	sealed, ok := encryptedJSONString(raw)
	if !ok {
		return raw, nil
	}
	box, err := d.secretBox()
	if err != nil {
		return nil, err
	}
	plain, err := box.Open(sealed, aad)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(plain), nil
}

func encryptedJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", false
	}
	if !isEncryptedText(value) {
		return "", false
	}
	return value, true
}

// BackfillSecrets seals plaintext credential rows and verifies every enc:v1:
// row can be opened with the configured key. It runs once per startup in one
// transaction and fails closed on any undecryptable value.
func (d *DB) BackfillSecrets(ctx context.Context) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("backfill secrets: begin: %w", err)
	}
	defer tx.Rollback()
	box, err := d.secretBox()
	if err != nil {
		return fmt.Errorf("backfill secrets: %w", err)
	}
	steps := []func(context.Context, *sql.Tx, *SecretBox) error{
		backfillLLMProfileSecrets,
		backfillSettingSecrets,
		backfillMCPEnvSecrets,
		backfillNotificationConfigSecrets,
		backfillCustomToolExecSecrets,
		backfillTaskCredentialSecrets,
	}
	for _, step := range steps {
		if err := step(ctx, tx, box); err != nil {
			return fmt.Errorf("backfill secrets: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("backfill secrets: commit: %w", err)
	}
	return nil
}

func verifyOrSealText(box *SecretBox, value, aad string) (sealed string, changed bool, err error) {
	if value == "" {
		return value, false, nil
	}
	if isEncryptedText(value) {
		if _, err := box.Open(value, aad); err != nil {
			return "", false, err
		}
		return value, false, nil
	}
	sealed, err = box.Seal(value, aad)
	if err != nil {
		return "", false, err
	}
	return sealed, true, nil
}

func verifyOrSealJSON(box *SecretBox, raw json.RawMessage, aad string) (json.RawMessage, bool, error) {
	if len(raw) == 0 {
		return raw, false, nil
	}
	if value, ok := encryptedJSONString(raw); ok {
		if _, err := box.Open(value, aad); err != nil {
			return nil, false, err
		}
		return raw, false, nil
	}
	sealed, err := box.Seal(string(raw), aad)
	if err != nil {
		return nil, false, err
	}
	encoded, err := json.Marshal(sealed)
	if err != nil {
		return nil, false, err
	}
	return encoded, true, nil
}

func backfillLLMProfileSecrets(ctx context.Context, tx *sql.Tx, box *SecretBox) error {
	type profileSecrets struct {
		id                   int64
		apiKey               string
		proxy                string
		customHeaders        string
		apiKeyChanged        bool
		proxyChanged         bool
		customHeadersChanged bool
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(api_key,''), COALESCE(proxy,''), COALESCE(custom_headers_enc,'') FROM llm_profiles`)
	if err != nil {
		return fmt.Errorf("read llm_profiles: %w", err)
	}
	var updates []profileSecrets
	for rows.Next() {
		var row profileSecrets
		if err := rows.Scan(&row.id, &row.apiKey, &row.proxy, &row.customHeaders); err != nil {
			rows.Close()
			return fmt.Errorf("scan llm_profiles: %w", err)
		}
		row.apiKey, row.apiKeyChanged, err = verifyOrSealText(box, row.apiKey, llmAPIKeyAAD)
		if err != nil {
			rows.Close()
			return fmt.Errorf("llm_profiles id=%d api_key: %w", row.id, err)
		}
		row.proxy, row.proxyChanged, err = verifyOrSealText(box, row.proxy, llmProxyAAD)
		if err != nil {
			rows.Close()
			return fmt.Errorf("llm_profiles id=%d proxy: %w", row.id, err)
		}
		row.customHeaders, row.customHeadersChanged, err = verifyOrSealText(box, row.customHeaders, llmCustomHeadersAAD)
		if err != nil {
			rows.Close()
			return fmt.Errorf("llm_profiles id=%d custom_headers: %w", row.id, err)
		}
		if row.apiKeyChanged || row.proxyChanged || row.customHeadersChanged {
			updates = append(updates, row)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read llm_profiles: %w", err)
	}
	rows.Close()
	for _, row := range updates {
		if _, err := tx.ExecContext(ctx, `UPDATE llm_profiles SET api_key=NULLIF($2,''), proxy=NULLIF($3,''), custom_headers_enc=$4 WHERE id=$1`,
			row.id, row.apiKey, row.proxy, row.customHeaders); err != nil {
			return fmt.Errorf("backfill llm_profiles id=%d: %w", row.id, err)
		}
	}
	return nil
}

func backfillSettingSecrets(ctx context.Context, tx *sql.Tx, box *SecretBox) error {
	type settingSecret struct {
		key   string
		value string
	}
	rows, err := tx.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return fmt.Errorf("read settings: %w", err)
	}
	var updates []settingSecret
	for rows.Next() {
		var row settingSecret
		if err := rows.Scan(&row.key, &row.value); err != nil {
			rows.Close()
			return fmt.Errorf("scan settings: %w", err)
		}
		if !isSecretSettingKey(row.key) {
			continue
		}
		sealed, changed, err := verifyOrSealText(box, row.value, settingAAD(row.key))
		if err != nil {
			rows.Close()
			return fmt.Errorf("settings key=%q: %w", row.key, err)
		}
		if changed {
			row.value = sealed
			updates = append(updates, row)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read settings: %w", err)
	}
	rows.Close()
	for _, row := range updates {
		if _, err := tx.ExecContext(ctx, `UPDATE settings SET value=$2, updated_at=now() WHERE key=$1`, row.key, row.value); err != nil {
			return fmt.Errorf("backfill settings key=%q: %w", row.key, err)
		}
	}
	return nil
}

func backfillMCPEnvSecrets(ctx context.Context, tx *sql.Tx, box *SecretBox) error {
	type mcpSecret struct {
		id  int64
		env json.RawMessage
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, env FROM mcp_servers`)
	if err != nil {
		return fmt.Errorf("read mcp_servers: %w", err)
	}
	var updates []mcpSecret
	for rows.Next() {
		var row mcpSecret
		var env []byte
		if err := rows.Scan(&row.id, &env); err != nil {
			rows.Close()
			return fmt.Errorf("scan mcp_servers: %w", err)
		}
		sealed, changed, err := verifyOrSealJSON(box, json.RawMessage(env), mcpEnvAAD)
		if err != nil {
			rows.Close()
			return fmt.Errorf("mcp_servers id=%d env: %w", row.id, err)
		}
		if changed {
			row.env = sealed
			updates = append(updates, row)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read mcp_servers: %w", err)
	}
	rows.Close()
	for _, row := range updates {
		if _, err := tx.ExecContext(ctx, `UPDATE mcp_servers SET env=$2::jsonb WHERE id=$1`, row.id, string(row.env)); err != nil {
			return fmt.Errorf("backfill mcp_servers id=%d: %w", row.id, err)
		}
	}
	return nil
}

func backfillNotificationConfigSecrets(ctx context.Context, tx *sql.Tx, box *SecretBox) error {
	type channelSecret struct {
		id     int64
		config json.RawMessage
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, config FROM notification_channels`)
	if err != nil {
		return fmt.Errorf("read notification_channels: %w", err)
	}
	var updates []channelSecret
	for rows.Next() {
		var row channelSecret
		var config []byte
		if err := rows.Scan(&row.id, &config); err != nil {
			rows.Close()
			return fmt.Errorf("scan notification_channels: %w", err)
		}
		sealed, changed, err := verifyOrSealJSON(box, json.RawMessage(config), notificationConfigAAD)
		if err != nil {
			rows.Close()
			return fmt.Errorf("notification_channels id=%d config: %w", row.id, err)
		}
		if changed {
			row.config = sealed
			updates = append(updates, row)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read notification_channels: %w", err)
	}
	rows.Close()
	for _, row := range updates {
		if _, err := tx.ExecContext(ctx, `UPDATE notification_channels SET config=$2::jsonb WHERE id=$1`, row.id, string(row.config)); err != nil {
			return fmt.Errorf("backfill notification_channels id=%d: %w", row.id, err)
		}
	}
	return nil
}

func backfillTaskCredentialSecrets(ctx context.Context, tx *sql.Tx, box *SecretBox) error {
	type credentialSecret struct {
		id       int64
		password string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, password_enc FROM task_credentials`)
	if err != nil {
		return fmt.Errorf("read task_credentials: %w", err)
	}
	var updates []credentialSecret
	for rows.Next() {
		var row credentialSecret
		if err := rows.Scan(&row.id, &row.password); err != nil {
			rows.Close()
			return fmt.Errorf("scan task_credentials: %w", err)
		}
		sealed, changed, err := verifyOrSealText(box, row.password, taskCredentialPasswordAAD)
		if err != nil {
			rows.Close()
			return fmt.Errorf("task_credentials id=%d: %w", row.id, err)
		}
		if changed {
			row.password = sealed
			updates = append(updates, row)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read task_credentials: %w", err)
	}
	rows.Close()
	for _, row := range updates {
		if _, err := tx.ExecContext(ctx, `UPDATE task_credentials SET password_enc=$2 WHERE id=$1`, row.id, row.password); err != nil {
			return fmt.Errorf("backfill task_credentials id=%d: %w", row.id, err)
		}
	}
	return nil
}

func backfillCustomToolExecSecrets(ctx context.Context, tx *sql.Tx, box *SecretBox) error {
	type toolSecret struct {
		key  string
		exec json.RawMessage
	}
	rows, err := tx.QueryContext(ctx, `SELECT key, exec FROM tools WHERE kind <> 'builtin'`)
	if err != nil {
		return fmt.Errorf("read tools: %w", err)
	}
	var updates []toolSecret
	for rows.Next() {
		var row toolSecret
		var execJSON []byte
		if err := rows.Scan(&row.key, &execJSON); err != nil {
			rows.Close()
			return fmt.Errorf("scan tools: %w", err)
		}
		sealed, changed, err := verifyOrSealJSON(box, json.RawMessage(execJSON), toolExecAAD)
		if err != nil {
			rows.Close()
			return fmt.Errorf("tools key=%q exec: %w", row.key, err)
		}
		if changed {
			row.exec = sealed
			updates = append(updates, row)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read tools: %w", err)
	}
	rows.Close()
	for _, row := range updates {
		if _, err := tx.ExecContext(ctx, `UPDATE tools SET exec=$2::jsonb WHERE key=$1`, row.key, string(row.exec)); err != nil {
			return fmt.Errorf("backfill tools key=%q: %w", row.key, err)
		}
	}
	return nil
}
