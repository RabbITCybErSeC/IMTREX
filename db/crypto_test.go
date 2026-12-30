package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testSecretKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func init() {
	if strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY")) == "" {
		os.Setenv("IMTREX_SECRET_KEY", testSecretKeyHex)
	}
}

func mustSecretBox(t *testing.T, fill byte) *SecretBox {
	t.Helper()
	box, err := newSecretBox(bytes.Repeat([]byte{fill}, secretKeyBytes))
	if err != nil {
		t.Fatalf("newSecretBox: %v", err)
	}
	return box
}

func TestCryptoSecretBoxRoundTrip(t *testing.T) {
	box := mustSecretBox(t, 0x11)
	first, err := box.Seal("sk-real-secret", llmAPIKeyAAD)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !strings.HasPrefix(first, encryptedPrefix) || strings.Contains(first, "sk-real-secret") {
		t.Fatalf("sealed value %q is not an opaque %s value", first, encryptedPrefix)
	}
	second, err := box.Seal("sk-real-secret", llmAPIKeyAAD)
	if err != nil {
		t.Fatalf("Seal second: %v", err)
	}
	if first == second {
		t.Fatal("two seals used the same nonce")
	}
	for _, sealed := range []string{first, second} {
		got, err := box.Open(sealed, llmAPIKeyAAD)
		if err != nil || got != "sk-real-secret" {
			t.Fatalf("Open(%q) = %q, %v", sealed, got, err)
		}
	}
	empty, err := box.Seal("", llmAPIKeyAAD)
	if err != nil || empty != "" {
		t.Fatalf("Seal empty = %q, %v; want empty", empty, err)
	}
	plain, err := box.Open("legacy-plaintext", llmAPIKeyAAD)
	if err != nil || plain != "legacy-plaintext" {
		t.Fatalf("Open plaintext = %q, %v", plain, err)
	}
}

func TestCryptoSecretBoxFailsClosed(t *testing.T) {
	box := mustSecretBox(t, 0x11)
	sealed, err := box.Seal("sk-secret", llmAPIKeyAAD)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	wrongBox := mustSecretBox(t, 0x22)
	if got, err := wrongBox.Open(sealed, llmAPIKeyAAD); err == nil {
		t.Fatalf("wrong key decrypted to %q", got)
	}
	if got, err := box.Open(sealed, llmProxyAAD); err == nil {
		t.Fatalf("wrong AAD decrypted to %q", got)
	}

	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, encryptedPrefix))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	tampered := encryptedPrefix + base64.StdEncoding.EncodeToString(raw)
	if _, err := box.Open(tampered, llmAPIKeyAAD); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
	for _, corrupt := range []string{encryptedPrefix + "not-base64!", encryptedPrefix + "AAAA"} {
		if _, err := box.Open(corrupt, llmAPIKeyAAD); err == nil {
			t.Fatalf("corrupt value %q decrypted", corrupt)
		}
	}

	var missing *SecretBox
	if _, err := missing.Open(sealed, llmAPIKeyAAD); err == nil {
		t.Fatal("nil SecretBox decrypted an encrypted value")
	}
	if got, err := missing.Open("plain", llmAPIKeyAAD); err != nil || got != "plain" {
		t.Fatalf("nil SecretBox Open plaintext = %q, %v", got, err)
	}
	if _, err := missing.Seal("plain", llmAPIKeyAAD); err == nil {
		t.Fatal("nil SecretBox sealed a value")
	}
	if _, err := newSecretBox([]byte("too-short")); err == nil {
		t.Fatal("newSecretBox accepted a short key")
	}
}

func TestSecretKeyParsingAndFile(t *testing.T) {
	keyBytes := bytes.Repeat([]byte{0xab}, secretKeyBytes)
	encodedHex := hex.EncodeToString(keyBytes)
	encodings := []string{
		encodedHex,
		strings.ToUpper(encodedHex),
		base64.StdEncoding.EncodeToString(keyBytes),
		base64.RawStdEncoding.EncodeToString(keyBytes),
		base64.URLEncoding.EncodeToString(keyBytes),
		base64.RawURLEncoding.EncodeToString(keyBytes),
	}
	for _, encoded := range encodings {
		key, err := parseSecretKey(encoded)
		if err != nil || !bytes.Equal(key, keyBytes) {
			t.Fatalf("parseSecretKey(%q) = %x, %v", encoded, key, err)
		}
	}
	for _, invalid := range []string{"", "abcd", strings.Repeat("z", 64), base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := parseSecretKey(invalid); err == nil {
			t.Fatalf("parseSecretKey(%q) unexpectedly succeeded", invalid)
		}
	}

	path := filepath.Join(t.TempDir(), "keys", "secret.key")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	first, err := loadOrCreateSecretKeyFile(path)
	if err != nil {
		t.Fatalf("loadOrCreateSecretKeyFile create: %v", err)
	}
	if len(first) != secretKeyBytes {
		t.Fatalf("generated key length = %d", len(first))
	}
	checkPerm(t, filepath.Dir(path), 0o700)
	checkPerm(t, path, 0o600)
	second, err := loadOrCreateSecretKeyFile(path)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("reload key = %x, %v; want %x", second, err, first)
	}

	if err := os.WriteFile(path, []byte("not a valid key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateSecretKeyFile(path); err == nil {
		t.Fatal("invalid key file was accepted")
	}

	validPath := filepath.Join(t.TempDir(), "valid.key")
	if err := os.WriteFile(validPath, []byte(encodedHex+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tightened, err := loadOrCreateSecretKeyFile(validPath)
	if err != nil || !bytes.Equal(tightened, keyBytes) {
		t.Fatalf("load valid key = %x, %v", tightened, err)
	}
	checkPerm(t, validPath, 0o600)

	symlinkPath := filepath.Join(t.TempDir(), "link.key")
	if err := os.Symlink(validPath, symlinkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := loadOrCreateSecretKeyFile(symlinkPath); err == nil {
		t.Fatal("symlinked key file was accepted")
	}
}

func checkPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", path, got, want)
	}
}

func TestLoadSecretBoxResolution(t *testing.T) {
	t.Setenv("IMTREX_SECRET_KEY", testSecretKeyHex)
	first, err := loadSecretBox()
	if err != nil {
		t.Fatalf("loadSecretBox env: %v", err)
	}
	sealed, err := first.Seal("value", settingAAD("openai_api_key"))
	if err != nil {
		t.Fatal(err)
	}

	keyFile := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(keyFile, []byte(testSecretKeyHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IMTREX_SECRET_KEY", "")
	t.Setenv("IMTREX_SECRET_KEY_FILE", keyFile)
	fromFile, err := loadSecretBox()
	if err != nil {
		t.Fatalf("loadSecretBox file: %v", err)
	}
	if got, err := fromFile.Open(sealed, settingAAD("openai_api_key")); err != nil || got != "value" {
		t.Fatalf("same key file failed to open env-sealed value: %q, %v", got, err)
	}

	t.Setenv("IMTREX_SECRET_KEY", "invalid")
	if _, err := loadSecretBox(); err == nil {
		t.Fatal("invalid IMTREX_SECRET_KEY was accepted")
	}
}

func TestSecretBackfillAndSealedReads(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	// LLM profile: plaintext inserted directly is sealed by BackfillSecrets and
	// decoded through the normal read path.
	profileName := "test-crypto-profile-" + suffix
	var profileID int64
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model,api_key,proxy) VALUES ($1,'openai','m','sk-old',$2) RETURNING id`,
		profileName, "http://user:pass@proxy.example:8080").Scan(&profileID); err != nil {
		t.Fatalf("insert profile: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID) })

	var rawKey, rawProxy string
	if err := d.QueryRow(`SELECT COALESCE(api_key,''), COALESCE(proxy,'') FROM llm_profiles WHERE id=$1`, profileID).Scan(&rawKey, &rawProxy); err != nil {
		t.Fatal(err)
	}
	if rawKey != "sk-old" || rawProxy != "http://user:pass@proxy.example:8080" {
		t.Fatalf("raw profile before backfill = %q, %q", rawKey, rawProxy)
	}

	// Setting: preserve whatever was stored so cleanup is exact.
	const settingKey = "web_search_proxy"
	originalSetting, originalSettingErr := rawSetting(d, settingKey)
	if err := d.SetSetting(settingKey, "http://user:pass@search-proxy.example:8080"); err != nil {
		t.Fatalf("SetSetting secret: %v", err)
	}
	t.Cleanup(func() {
		if errors.Is(originalSettingErr, sql.ErrNoRows) {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingKey)
		} else if originalSettingErr == nil {
			_, _ = d.Exec(`UPDATE settings SET value=$2 WHERE key=$1`, settingKey, originalSetting)
		}
	})
	if raw := rawSettingValue(t, d, settingKey); !isEncryptedText(raw) {
		t.Fatalf("secret setting stored raw value %q", raw)
	}
	if got, ok, err := d.GetSetting(settingKey); err != nil || !ok || got != "http://user:pass@search-proxy.example:8080" {
		t.Fatalf("GetSetting secret = %q, %v, %v", got, ok, err)
	}

	// MCP env JSONB.
	mcpName := "test-crypto-mcp-" + suffix
	var mcpID int64
	if err := d.QueryRow(`INSERT INTO mcp_servers(name,transport,env) VALUES ($1,'stdio',$2::jsonb) RETURNING id`,
		mcpName, `{"TOKEN":"mcp-secret"}`).Scan(&mcpID); err != nil {
		t.Fatalf("insert mcp: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, mcpID) })

	// Notification channel config JSONB.
	channelName := "test-crypto-channel-" + suffix
	var channelID int64
	if err := d.QueryRow(`INSERT INTO notification_channels(name,kind,config) VALUES ($1,'webhook',$2::jsonb) RETURNING id`,
		channelName, `{"url":"https://hooks.example/secret"}`).Scan(&channelID); err != nil {
		t.Fatalf("insert channel: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_channels WHERE id=$1`, channelID) })

	// Custom tool exec JSONB.
	toolKey := "test_crypto_tool_" + suffix
	if _, err := d.Exec(`INSERT INTO tools(key,system,kind,exec) VALUES ($1,false,'script',$2::jsonb)`,
		toolKey, `{"code":"print('tool-secret')"}`); err != nil {
		t.Fatalf("insert tool: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tools WHERE key=$1`, toolKey) })

	if err := d.BackfillSecrets(ctx); err != nil {
		t.Fatalf("BackfillSecrets: %v", err)
	}
	if err := d.BackfillSecrets(ctx); err != nil {
		t.Fatalf("second BackfillSecrets (idempotence): %v", err)
	}

	if raw := rawSettingValue(t, d, settingKey); !isEncryptedText(raw) {
		t.Fatalf("secret setting not sealed after backfill: %q", raw)
	}
	if err := d.QueryRow(`SELECT COALESCE(api_key,''), COALESCE(proxy,'') FROM llm_profiles WHERE id=$1`, profileID).Scan(&rawKey, &rawProxy); err != nil {
		t.Fatal(err)
	}
	if !isEncryptedText(rawKey) || !isEncryptedText(rawProxy) {
		t.Fatalf("profile not sealed after backfill: %q, %q", rawKey, rawProxy)
	}
	gotProfile, err := d.ProfileByID(profileID)
	if err != nil {
		t.Fatal(err)
	}
	if gotProfile == nil || gotProfile.APIKey != "sk-old" || gotProfile.Proxy != "http://user:pass@proxy.example:8080" {
		t.Fatalf("decrypted profile = %+v", gotProfile)
	}

	assertSealedJSON(t, d, `SELECT env::text FROM mcp_servers WHERE id=$1`, mcpID)
	servers, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var gotMCP *MCPServer
	for _, server := range servers {
		if server.ID == mcpID {
			gotMCP = server
			break
		}
	}
	if gotMCP == nil {
		t.Fatal("mcp server missing from list")
	}
	assertJSONEqual(t, "decrypted mcp env", gotMCP.Env, `{"TOKEN":"mcp-secret"}`)

	assertSealedJSON(t, d, `SELECT config::text FROM notification_channels WHERE id=$1`, channelID)
	channel, err := d.NotificationChannelByID(ctx, channelID)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, "decrypted channel config", channel.Config, `{"url":"https://hooks.example/secret"}`)

	assertSealedJSON(t, d, `SELECT exec::text FROM tools WHERE key=$1`, toolKey)
	tool, err := d.GetTool(toolKey)
	if err != nil || tool == nil {
		t.Fatalf("GetTool: %+v, %v", tool, err)
	}
	assertJSONEqual(t, "decrypted tool exec", tool.Exec, `{"code":"print('tool-secret')"}`)

	// Wrong key must fail closed when verifying already-sealed rows.
	wrongBox := mustSecretBox(t, 0x22)
	wrongDB := &DB{DB: d.DB}
	wrongDB.setSecretBox(wrongBox)
	if err := wrongDB.BackfillSecrets(ctx); err == nil {
		t.Fatal("BackfillSecrets accepted rows sealed with another key")
	}
}

func rawSetting(d *DB, key string) (string, error) {
	var value string
	err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	return value, err
}

func rawSettingValue(t *testing.T, d *DB, key string) string {
	t.Helper()
	value, err := rawSetting(d, key)
	if err != nil {
		t.Fatalf("read setting %s: %v", key, err)
	}
	return value
}

func assertJSONEqual(t *testing.T, label string, got []byte, want string) {
	t.Helper()
	var gotCompact, wantCompact bytes.Buffer
	if err := json.Compact(&gotCompact, got); err != nil {
		t.Fatalf("%s is not valid JSON: %v", label, err)
	}
	if err := json.Compact(&wantCompact, []byte(want)); err != nil {
		t.Fatalf("%s expectation is not valid JSON: %v", label, err)
	}
	if !bytes.Equal(gotCompact.Bytes(), wantCompact.Bytes()) {
		t.Fatalf("%s = %s, want %s", label, got, want)
	}
}

func assertSealedJSON(t *testing.T, d *DB, query string, arg any) {
	t.Helper()
	var raw string
	if err := d.QueryRow(query, arg).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var value string
	if err := json.Unmarshal([]byte(raw), &value); err != nil || !isEncryptedText(value) {
		t.Fatalf("JSONB value %s is not an encrypted string: %v", raw, err)
	}
}
