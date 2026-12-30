package db

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func rotateTestRawString(t *testing.T, d *DB, query string, arg any) string {
	t.Helper()
	var raw string
	if err := d.QueryRow(query, arg).Scan(&raw); err != nil {
		t.Fatalf("read %s: %v", query, err)
	}
	return raw
}

func rotateTestSealedJSON(t *testing.T, box *SecretBox, plaintext, aad string) string {
	t.Helper()
	sealed, err := box.Seal(plaintext, aad)
	if err != nil {
		t.Fatalf("seal json: %v", err)
	}
	encoded, err := json.Marshal(sealed)
	if err != nil {
		t.Fatalf("encode sealed json: %v", err)
	}
	return string(encoded)
}

func rotateTestAssertTextRotated(t *testing.T, raw, aad, plaintext string, oldBox, newBox *SecretBox) {
	t.Helper()
	if got, err := newBox.Open(raw, aad); err != nil || got != plaintext {
		t.Fatalf("new key open = %q, %v; want %q", got, err, plaintext)
	}
	if _, err := oldBox.Open(raw, aad); err == nil {
		t.Fatal("old key still decrypts rotated value")
	}
}

func rotateTestAssertJSONRotated(t *testing.T, raw, aad, plaintext string, oldBox, newBox *SecretBox) {
	t.Helper()
	var sealed string
	if err := json.Unmarshal([]byte(raw), &sealed); err != nil {
		t.Fatalf("decode jsonb %q: %v", raw, err)
	}
	rotateTestAssertTextRotated(t, sealed, aad, plaintext, oldBox, newBox)
}

func TestRotateSecretKeyReEncryptsSealedRowsAndRevokesSessions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	oldBox, err := d.secretBox()
	if err != nil {
		t.Fatalf("load current secret box: %v", err)
	}
	newBox := mustSecretBox(t, 0x62)
	rotated := false
	t.Cleanup(func() {
		if rotated {
			_ = d.RotateSecretKey(context.Background(), newBox, oldBox)
			d.setSecretBox(oldBox)
		}
	})
	d.setSecretBox(oldBox)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	username := "RotateUser_" + suffix
	user, err := d.CreateUser(username, "", "hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM users WHERE id=$1`, user.ID) })
	now := time.Now().UTC()
	session, err := d.CreateSession(UserSession{
		UserID:     user.ID,
		AuthMethod: "password",
		IssuedAt:   now,
		ExpiresAt:  now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if session.ID == uuid.Nil {
		t.Fatal("session id is nil")
	}

	profileAPIKey := "sk-rotate-" + suffix
	profileProxy := "http://user:pass@proxy.example:8080"
	profileHeaders := `{"Authorization":"Bearer rotate-secret"}`
	sealedAPIKey, err := oldBox.Seal(profileAPIKey, llmAPIKeyAAD)
	if err != nil {
		t.Fatal(err)
	}
	sealedProxy, err := oldBox.Seal(profileProxy, llmProxyAAD)
	if err != nil {
		t.Fatal(err)
	}
	sealedHeaders, err := oldBox.Seal(profileHeaders, llmCustomHeadersAAD)
	if err != nil {
		t.Fatal(err)
	}
	var profileID int64
	if err := d.QueryRow(`
INSERT INTO llm_profiles(name, format, model, api_key, proxy, custom_headers_enc)
VALUES ($1, 'openai', 'm', $2, $3, $4) RETURNING id`,
		"rotate-test-"+suffix, sealedAPIKey, sealedProxy, sealedHeaders).Scan(&profileID); err != nil {
		t.Fatalf("insert llm profile: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID) })

	const settingKey = "web_search_proxy"
	originalSetting, originalSettingErr := rawSetting(d, settingKey)
	if err := d.SetSetting(settingKey, "http://user:pass@search-rotate.example:8080"); err != nil {
		t.Fatalf("SetSetting setting: %v", err)
	}
	t.Cleanup(func() {
		if originalSettingErr != nil {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingKey)
		} else {
			_, _ = d.Exec(`UPDATE settings SET value=$2 WHERE key=$1`, settingKey, originalSetting)
		}
	})

	mcpPlain := `{"TOKEN":"mcp-rotate-` + suffix + `"}`
	var mcpID int64
	if err := d.QueryRow(`INSERT INTO mcp_servers(name, transport, env) VALUES ($1, 'stdio', $2::jsonb) RETURNING id`,
		"rotate-mcp-"+suffix, rotateTestSealedJSON(t, oldBox, mcpPlain, mcpEnvAAD)).Scan(&mcpID); err != nil {
		t.Fatalf("insert mcp server: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, mcpID) })

	channelPlain := `{"url":"https://hooks.example/rotate-` + suffix + `"}`
	var channelID int64
	if err := d.QueryRow(`INSERT INTO notification_channels(name, kind, config) VALUES ($1, 'webhook', $2::jsonb) RETURNING id`,
		"rotate-channel-"+suffix, rotateTestSealedJSON(t, oldBox, channelPlain, notificationConfigAAD)).Scan(&channelID); err != nil {
		t.Fatalf("insert notification channel: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_channels WHERE id=$1`, channelID) })

	toolKey := "rotate_tool_" + suffix
	toolExecPlain := `{"code":"print('rotate-` + suffix + `')"}`
	if _, err := d.Exec(`INSERT INTO tools(key, system, kind, exec) VALUES ($1, false, 'script', $2::jsonb)`,
		toolKey, rotateTestSealedJSON(t, oldBox, toolExecPlain, toolExecAAD)); err != nil {
		t.Fatalf("insert tool: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tools WHERE key=$1`, toolKey) })

	task, err := d.CreateTask("rotate secrets test "+suffix, "verify secret rotation", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	credentialPassword := "rotate-credential-" + suffix
	sealedCredential, err := oldBox.Seal(credentialPassword, taskCredentialPasswordAAD)
	if err != nil {
		t.Fatal(err)
	}
	var credentialID int64
	if err := d.QueryRow(`
INSERT INTO task_credentials(task_id, label, username, password_enc, source)
VALUES ($1, 'rotate credential', 'rotate', $2, 'operator') RETURNING id`,
		task.ID, sealedCredential).Scan(&credentialID); err != nil {
		t.Fatalf("insert task credential: %v", err)
	}

	bridgeToken := "123456:rotate-token-" + suffix
	sealedBridgeToken, err := oldBox.Seal(bridgeToken, chatBridgeBotTokenAAD)
	if err != nil {
		t.Fatal(err)
	}
	var bridgeID int64
	if err := d.QueryRow(`
INSERT INTO chat_bridges(kind, name, enabled, bot_token_enc)
VALUES ('telegram', $1, false, $2) RETURNING id`,
		"rotate-bridge-"+suffix, sealedBridgeToken).Scan(&bridgeID); err != nil {
		t.Skipf("chat_bridges table unavailable (%v) — skipping bridge check", err)
	} else {
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE id=$1`, bridgeID) })
	}

	if err := d.RotateSecretKey(ctx, oldBox, newBox); err != nil {
		t.Fatalf("RotateSecretKey: %v", err)
	}
	rotated = true

	rotateTestAssertTextRotated(t,
		rotateTestRawString(t, d, `SELECT COALESCE(api_key, '') FROM llm_profiles WHERE id=$1`, profileID),
		llmAPIKeyAAD, profileAPIKey, oldBox, newBox)
	rotateTestAssertTextRotated(t,
		rotateTestRawString(t, d, `SELECT COALESCE(proxy, '') FROM llm_profiles WHERE id=$1`, profileID),
		llmProxyAAD, profileProxy, oldBox, newBox)
	rotateTestAssertTextRotated(t,
		rotateTestRawString(t, d, `SELECT custom_headers_enc FROM llm_profiles WHERE id=$1`, profileID),
		llmCustomHeadersAAD, profileHeaders, oldBox, newBox)
	rotateTestAssertTextRotated(t,
		rotateTestRawString(t, d, `SELECT value FROM settings WHERE key=$1`, settingKey),
		settingAAD(settingKey), "http://user:pass@search-rotate.example:8080", oldBox, newBox)
	rotateTestAssertJSONRotated(t,
		rotateTestRawString(t, d, `SELECT env::text FROM mcp_servers WHERE id=$1`, mcpID),
		mcpEnvAAD, mcpPlain, oldBox, newBox)
	rotateTestAssertJSONRotated(t,
		rotateTestRawString(t, d, `SELECT config::text FROM notification_channels WHERE id=$1`, channelID),
		notificationConfigAAD, channelPlain, oldBox, newBox)
	rotateTestAssertJSONRotated(t,
		rotateTestRawString(t, d, `SELECT exec::text FROM tools WHERE key=$1`, toolKey),
		toolExecAAD, toolExecPlain, oldBox, newBox)
	rotateTestAssertTextRotated(t,
		rotateTestRawString(t, d, `SELECT password_enc FROM task_credentials WHERE id=$1`, credentialID),
		taskCredentialPasswordAAD, credentialPassword, oldBox, newBox)
	if bridgeID != 0 {
		rotateTestAssertTextRotated(t,
			rotateTestRawString(t, d, `SELECT bot_token_enc FROM chat_bridges WHERE id=$1`, bridgeID),
			chatBridgeBotTokenAAD, bridgeToken, oldBox, newBox)
	}

	updatedUser, err := d.GetUserByID(user.ID)
	if err != nil || updatedUser == nil {
		t.Fatalf("GetUserByID after rotate = %+v, %v", updatedUser, err)
	}
	if updatedUser.PasswordVersion != user.PasswordVersion+1 {
		t.Fatalf("password_version = %d, want %d", updatedUser.PasswordVersion, user.PasswordVersion+1)
	}
	sessionAfter, _, err := d.GetSession(session.ID)
	if err != nil || sessionAfter == nil || sessionAfter.RevokedAt == nil {
		t.Fatalf("session after rotate = %+v, %v; want revoked", sessionAfter, err)
	}
}

func TestRotateSecretKeyFileLeavesOldKeyOnFailure(t *testing.T) {
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "secret.key")
	oldKeyHex := strings.TrimSpace(testSecretKeyHex)
	if err := os.WriteFile(keyPath, []byte(oldKeyHex+"\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	t.Setenv("IMTREX_SECRET_KEY", "")
	t.Setenv("IMTREX_SECRET_KEY_FILE", keyPath)

	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()
	oldKey, err := parseSecretKey(oldKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	oldBox, err := newSecretBox(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	d.setSecretBox(oldBox)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	profileAPIKey := "sk-before-failure-" + suffix
	sealedAPIKey, err := oldBox.Seal(profileAPIKey, llmAPIKeyAAD)
	if err != nil {
		t.Fatal(err)
	}
	var profileID int64
	if err := d.QueryRow(`
INSERT INTO llm_profiles(name, format, model, api_key)
VALUES ($1, 'openai', 'm', $2) RETURNING id`,
		"rotate-failure-"+suffix, sealedAPIKey).Scan(&profileID); err != nil {
		t.Fatalf("insert llm profile: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID) })

	username := "RotateFailUser_" + suffix
	user, err := d.CreateUser(username, "", "hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM users WHERE id=$1`, user.ID) })
	now := time.Now().UTC()
	session, err := d.CreateSession(UserSession{
		UserID:     user.ID,
		AuthMethod: "password",
		IssuedAt:   now,
		ExpiresAt:  now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	task, err := d.CreateTask("rotate failure test "+suffix, "verify rollback", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	var corruptCredentialID int64
	if err := d.QueryRow(`
INSERT INTO task_credentials(task_id, label, username, password_enc, source)
VALUES ($1, 'corrupt credential', 'broken', 'enc:v1:not-valid-ciphertext', 'operator') RETURNING id`,
		task.ID).Scan(&corruptCredentialID); err != nil {
		t.Fatalf("insert corrupt credential: %v", err)
	}

	if err := RotateSecretKeyFile(ctx, d, keyPath); err == nil {
		t.Fatal("RotateSecretKeyFile succeeded with a corrupt sealed value")
	}

	keyAfterFailure, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key file after failure: %v", err)
	}
	if string(keyAfterFailure) != oldKeyHex+"\n" {
		t.Fatalf("old key file changed after failed rotation: %q", keyAfterFailure)
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode after failure = %v, %v; want 0600", info, err)
	}
	entries, err := os.ReadDir(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "secret.key" {
			t.Fatalf("pending key file left behind after failure: %s", entry.Name())
		}
	}

	rawAfterFailure := rotateTestRawString(t, d, `SELECT COALESCE(api_key, '') FROM llm_profiles WHERE id=$1`, profileID)
	if got, err := oldBox.Open(rawAfterFailure, llmAPIKeyAAD); err != nil || got != profileAPIKey {
		t.Fatalf("old key open after rollback = %q, %v; want %q", got, err, profileAPIKey)
	}
	userAfterFailure, err := d.GetUserByID(user.ID)
	if err != nil || userAfterFailure == nil {
		t.Fatalf("GetUserByID after failure = %+v, %v", userAfterFailure, err)
	}
	if userAfterFailure.PasswordVersion != user.PasswordVersion {
		t.Fatalf("password_version changed on failed rotation: %d -> %d", user.PasswordVersion, userAfterFailure.PasswordVersion)
	}
	sessionAfterFailure, _, err := d.GetSession(session.ID)
	if err != nil || sessionAfterFailure == nil || sessionAfterFailure.RevokedAt != nil {
		t.Fatalf("session changed on failed rotation: %+v, %v", sessionAfterFailure, err)
	}

	cleanCredentialPassword := "rotate-credential-after-" + suffix
	cleanSealed, err := oldBox.Seal(cleanCredentialPassword, taskCredentialPasswordAAD)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials SET password_enc=$2 WHERE id=$1`, corruptCredentialID, cleanSealed); err != nil {
		t.Fatalf("fix credential: %v", err)
	}

	if err := RotateSecretKeyFile(ctx, d, keyPath); err != nil {
		t.Fatalf("RotateSecretKeyFile after fix: %v", err)
	}
	t.Cleanup(func() {
		newKeyData, readErr := os.ReadFile(keyPath)
		if readErr != nil {
			return
		}
		newKey, parseErr := parseSecretKey(string(newKeyData))
		if parseErr != nil {
			return
		}
		newBox, boxErr := newSecretBox(newKey)
		if boxErr != nil {
			return
		}
		_ = d.RotateSecretKey(context.Background(), newBox, oldBox)
		d.setSecretBox(oldBox)
	})

	newKeyData, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read rotated key file: %v", err)
	}
	newKey, err := parseSecretKey(string(newKeyData))
	if err != nil {
		t.Fatalf("parse rotated key: %v", err)
	}
	if string(newKey) == string(oldKey) {
		t.Fatal("rotated key file still contains the old key")
	}
	newBox, err := newSecretBox(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("rotated key file mode = %v, %v; want 0600", info, err)
	}
	rawAfterRotation := rotateTestRawString(t, d, `SELECT COALESCE(api_key, '') FROM llm_profiles WHERE id=$1`, profileID)
	rotateTestAssertTextRotated(t, rawAfterRotation, llmAPIKeyAAD, profileAPIKey, oldBox, newBox)
	rawCredential := rotateTestRawString(t, d, `SELECT password_enc FROM task_credentials WHERE id=$1`, corruptCredentialID)
	rotateTestAssertTextRotated(t, rawCredential, taskCredentialPasswordAAD, cleanCredentialPassword, oldBox, newBox)

	userAfterRotation, err := d.GetUserByID(user.ID)
	if err != nil || userAfterRotation == nil {
		t.Fatalf("GetUserByID after rotation = %+v, %v", userAfterRotation, err)
	}
	if userAfterRotation.PasswordVersion != user.PasswordVersion+1 {
		t.Fatalf("password_version after rotation = %d, want %d", userAfterRotation.PasswordVersion, user.PasswordVersion+1)
	}
	sessionAfterRotation, _, err := d.GetSession(session.ID)
	if err != nil || sessionAfterRotation == nil || sessionAfterRotation.RevokedAt == nil {
		t.Fatalf("session after rotation = %+v, %v; want revoked", sessionAfterRotation, err)
	}
}
