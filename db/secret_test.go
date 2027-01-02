package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"

)

type seededSecrets struct {
	llmProfileID       string
	mcpServerID        string
	channelID          string
	toolKey            string
	taskCredentialID   string
	chatBridgeID       string
	proxyPoolID        string
	rewriteRuleID      string
	tamperHookID       string
	tamperVersionID    string
	userID             string
	superuserID        string
	proxyAddress       string
	settingsSecretKeys []string
}

func TestMain(m *testing.M) {
	keyDir, err := os.MkdirTemp("", "imtrex-pb-test-keys-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("IMTREX_SECRET_KEY", "")
	_ = os.Setenv("IMTREX_SECRET_KEY_FILE", filepath.Join(keyDir, "secret.key"))
	code := m.Run()
	_ = os.RemoveAll(keyDir)
	os.Exit(code)
}

func saveTestRecord(t *testing.T, store *Store, collectionName string, values map[string]any) *core.Record {
	t.Helper()
	collection, err := store.FindCollectionByNameOrId(collectionName)
	if err != nil {
		t.Fatalf("find collection %s: %v", collectionName, err)
	}
	record := core.NewRecord(collection)
	for name, value := range values {
		record.Set(name, value)
	}
	if err := store.Save(record); err != nil {
		t.Fatalf("save %s: %v", collectionName, err)
	}
	return record
}

func seedAllSealedTargets(t *testing.T, store *Store) seededSecrets {
	t.Helper()
	seeded := seededSecrets{
		proxyAddress: "http://user:pass@pool.example:8080",
		settingsSecretKeys: []string{
			"anthropic_api_key", "openai_api_key", "global_proxy", "brave_api_key",
			"tavily_api_key", "brave_search_api_key", "tavily_search_api_key", "web_search_proxy",
		},
	}
	profile := saveTestRecord(t, store, "llm_profiles", map[string]any{
		"name":               "rotating-profile",
		"format":             "openai",
		"base_url":           "https://api.example.com/v1",
		"model":              "test-model",
		"api_key":            "sk-rotating-secret",
		"proxy":              "http://user:pass@proxy.example:8080",
		"custom_headers_enc": `{"Authorization":"Bearer headers-secret"}`,
	})
	seeded.llmProfileID = profile.Id
	for _, key := range seeded.settingsSecretKeys {
		saveTestRecord(t, store, "settings", map[string]any{
			"key":   key,
			"value": "setting-value-" + key,
		})
	}
	saveTestRecord(t, store, "settings", map[string]any{"key": proxyCheckURLKey, "value": "https://check.example/url"})
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("generate seed: %v", err)
	}
	saveTestRecord(t, store, "settings", map[string]any{"key": proxyPoolSeedKey, "value": hex.EncodeToString(seed)})
	mcpRecord := saveTestRecord(t, store, "mcp_servers", map[string]any{
		"name":      "rotating-mcp",
		"transport": "stdio",
		"command":   "npx",
		"env":       `{"TOKEN":"mcp-secret"}`,
	})
	seeded.mcpServerID = mcpRecord.Id
	channel := saveTestRecord(t, store, "notification_channels", map[string]any{
		"name":   "rotating-channel",
		"kind":   "telegram",
		"config": `{"bot_token":"telegram-secret","chat_id":"42"}`,
	})
	seeded.channelID = channel.Id
	tool := saveTestRecord(t, store, "tools", map[string]any{
		"key":    "rotating_tool",
		"kind":   "script",
		"exec":   `{"code":"print(1)"}`,
		"system": false,
	})
	seeded.toolKey = tool.GetString("key")
	credential := saveTestRecord(t, store, "task_credentials", map[string]any{
		"label":        "rotating credential",
		"username":     "rotate",
		"password_enc": "credential-secret",
	})
	seeded.taskCredentialID = credential.Id
	bridge := saveTestRecord(t, store, "chat_bridges", map[string]any{
		"kind":          "telegram",
		"name":          "rotating-bridge",
		"enabled":       false,
		"bot_token_enc": "123456:bridge-secret",
	})
	seeded.chatBridgeID = bridge.Id
	poolRecord := saveTestRecord(t, store, "proxy_pool", map[string]any{
		"label":       "rotating-pool",
		"address_enc": seeded.proxyAddress,
		"enabled":     true,
	})
	seeded.proxyPoolID = poolRecord.Id
	rewrite := saveTestRecord(t, store, "traffic_rewrite_rules", map[string]any{
		"name":         "rotating-rewrite",
		"enabled":      false,
		"priority":     1,
		"phase":        "request",
		"matchers_enc": `[{"type":"host","value":"example.com"}]`,
		"actions_enc":  `[{"type":"set_header","header":"X-Test","value":"secret","sensitive":true}]`,
	})
	seeded.rewriteRuleID = rewrite.Id
	hook := saveTestRecord(t, store, "traffic_tamper_hooks", map[string]any{
		"name":            "rotating-hook",
		"description":     "hook",
		"phase":           "request",
		"enabled":         false,
		"source_enc":      "function onRequest() {}",
		"current_version": 1,
	})
	seeded.tamperHookID = hook.Id
	version := saveTestRecord(t, store, "traffic_tamper_hook_versions", map[string]any{
		"hook_id":    hook.Id,
		"version":    1,
		"source_enc": "function onRequest() {}",
		"note":       "initial",
	})
	seeded.tamperVersionID = version.Id
	user := saveTestRecord(t, store, "users", map[string]any{
		"username": "rotation-user",
		"password": "correct-horse-battery",
		"source":   "local",
	})
	seeded.userID = user.Id
	superuser := saveTestRecord(t, store, core.CollectionNameSuperusers, map[string]any{
		"email":    "rotation-root@example.com",
		"password": "correct-horse-battery",
	})
	seeded.superuserID = superuser.Id
	return seeded
}

func freshRecord(t *testing.T, store *Store, collectionName, id string) *core.Record {
	t.Helper()
	record, err := store.FindRecordById(collectionName, id)
	if err != nil {
		t.Fatalf("find %s/%s: %v", collectionName, id, err)
	}
	return record
}

func assertTextRotated(t *testing.T, actual, aad, want string, oldBox, newBox *SecretBox) {
	t.Helper()
	if got, err := newBox.Open(actual, aad); err != nil || got != want {
		t.Fatalf("new key open = %q, %v; want %q", got, err, want)
	}
	if _, err := oldBox.Open(actual, aad); err == nil {
		t.Fatal("old key still decrypts rotated value")
	}
}

func assertJSONRotated(t *testing.T, actual, aad, want string, oldBox, newBox *SecretBox) {
	t.Helper()
	if got, err := openJSONSecret(newBox, actual, aad); err != nil || got != want {
		t.Fatalf("new key open json = %q, %v; want %q", got, err, want)
	}
	if _, err := openJSONSecret(oldBox, actual, aad); err == nil {
		t.Fatal("old key still decrypts rotated json value")
	}
}

func TestVerifySecretKeyCoversSixteenTargets(t *testing.T) {
	if len(sealedRotationTargets) != 15 {
		t.Fatalf("sealedRotationTargets = %d, want 15", len(sealedRotationTargets))
	}
	if len(allSealedTargets) != 16 {
		t.Fatalf("allSealedTargets = %d, want 16", len(allSealedTargets))
	}
	if proxyPoolSeedTarget.aad != "proxy_pool.address_hmac_seed" {
		t.Fatalf("proxy pool seed AAD = %q", proxyPoolSeedTarget.aad)
	}
	store := OpenTest(t)
	seedAllSealedTargets(t, store)
	if err := store.verifySecretKey(); err != nil {
		t.Fatalf("verifySecretKey with matching key failed: %v", err)
	}
}

func TestVerifySecretKeyRejectsWrongSeedAAD(t *testing.T) {
	store := OpenTest(t)
	box := store.currentSecretBox()
	sealed, err := box.Seal("not-a-valid-seed", "imtrex.wrong.seed.aad")
	if err != nil {
		t.Fatalf("seal wrong AAD seed: %v", err)
	}
	saveTestRecord(t, store, "settings", map[string]any{"key": proxyPoolSeedKey, "value": sealed})
	err = store.verifySecretKey()
	if err == nil {
		t.Fatal("verifySecretKey accepted a seed sealed under the wrong AAD")
	}
	if !strings.Contains(err.Error(), "settings.proxy_pool_hmac_seed") {
		t.Fatalf("verifySecretKey error = %v, want failing seed target", err)
	}
}

func TestVerifySecretKeyFailsClosedOnWrongKeyAtStartup(t *testing.T) {
	dataDir := tempDataDir(t)
	keyDir := tempDataDir(t)
	keyPath := filepath.Join(keyDir, "secret.key")
	t.Setenv("IMTREX_SECRET_KEY", "")
	t.Setenv("IMTREX_SECRET_KEY_FILE", keyPath)
	store, err := Open(dataDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	saveTestRecord(t, store, "llm_profiles", map[string]any{
		"name":    "wrong-key-profile",
		"format":  "openai",
		"model":   "test-model",
		"api_key": "sk-wrong-key-secret",
	})
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	wrongKey := make([]byte, 32)
	for index := range wrongKey {
		wrongKey[index] = byte(index + 1)
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(wrongKey)+"\n"), 0o600); err != nil {
		t.Fatalf("write wrong key: %v", err)
	}
	if _, err := Open(dataDir); err == nil {
		t.Fatal("Open succeeded with a mismatched secret key")
	} else if !strings.Contains(err.Error(), "llm_profiles.api_key") {
		t.Fatalf("Open error = %v, want failing llm_profiles.api_key target", err)
	}
}

func TestRotateSecretKeyFileResealsAllTargetsAndTokens(t *testing.T) {
	dataDir := tempDataDir(t)
	keyDir := tempDataDir(t)
	keyPath := filepath.Join(keyDir, "secret.key")
	t.Setenv("IMTREX_SECRET_KEY", "")
	t.Setenv("IMTREX_SECRET_KEY_FILE", keyPath)
	store, err := Open(dataDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	seeded := seedAllSealedTargets(t, store)
	oldKeyData, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read old key: %v", err)
	}
	oldBox, err := NewSecretBox(mustParseKey(t, oldKeyData))
	if err != nil {
		t.Fatalf("old secret box: %v", err)
	}
	oldUserToken := freshRecord(t, store, "users", seeded.userID).TokenKey()
	oldSuperuserToken := freshRecord(t, store, core.CollectionNameSuperusers, seeded.superuserID).TokenKey()
	if err := RotateSecretKeyFile(context.Background(), store, keyPath); err != nil {
		t.Fatalf("RotateSecretKeyFile: %v", err)
	}
	newKeyData, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read new key: %v", err)
	}
	newBox, err := NewSecretBox(mustParseKey(t, newKeyData))
	if err != nil {
		t.Fatalf("new secret box: %v", err)
	}
	if string(oldKeyData) == string(newKeyData) {
		t.Fatal("rotated key file still contains the old key")
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("rotated key mode = %v, %v; want 0600", info, err)
	}
	profile := freshRecord(t, store, "llm_profiles", seeded.llmProfileID)
	assertTextRotated(t, profile.GetString("api_key"), llmAPIKeyAAD, "sk-rotating-secret", oldBox, newBox)
	assertTextRotated(t, profile.GetString("proxy"), llmProxyAAD, "http://user:pass@proxy.example:8080", oldBox, newBox)
	assertTextRotated(t, profile.GetString("custom_headers_enc"), llmCustomHeadersAAD, `{"Authorization":"Bearer headers-secret"}`, oldBox, newBox)
	for _, key := range seeded.settingsSecretKeys {
		record, err := store.FindFirstRecordByData("settings", "key", key)
		if err != nil {
			t.Fatalf("find setting %s: %v", key, err)
		}
		assertTextRotated(t, record.GetString("value"), settingsAADPrefix+key, "setting-value-"+key, oldBox, newBox)
	}
	checkURLRecord, err := store.FindFirstRecordByData("settings", "key", proxyCheckURLKey)
	if err != nil {
		t.Fatalf("find proxy_check_url: %v", err)
	}
	assertTextRotated(t, checkURLRecord.GetString("value"), settingsAADPrefix+proxyCheckURLKey, "https://check.example/url", oldBox, newBox)
	mcp := freshRecord(t, store, "mcp_servers", seeded.mcpServerID)
	assertJSONRotated(t, rawJSONString(mcp.GetRaw("env")), mcpEnvAAD, `{"TOKEN":"mcp-secret"}`, oldBox, newBox)
	channel := freshRecord(t, store, "notification_channels", seeded.channelID)
	assertJSONRotated(t, rawJSONString(channel.GetRaw("config")), notificationConfigAAD, `{"bot_token":"telegram-secret","chat_id":"42"}`, oldBox, newBox)
	tool, err := store.FindFirstRecordByData("tools", "key", seeded.toolKey)
	if err != nil {
		t.Fatalf("find tool: %v", err)
	}
	assertJSONRotated(t, rawJSONString(tool.GetRaw("exec")), toolExecAAD, `{"code":"print(1)"}`, oldBox, newBox)
	credential := freshRecord(t, store, "task_credentials", seeded.taskCredentialID)
	assertTextRotated(t, credential.GetString("password_enc"), taskCredentialPasswordAAD, "credential-secret", oldBox, newBox)
	bridge := freshRecord(t, store, "chat_bridges", seeded.chatBridgeID)
	assertTextRotated(t, bridge.GetString("bot_token_enc"), chatBridgeBotTokenAAD, "123456:bridge-secret", oldBox, newBox)
	poolRecord := freshRecord(t, store, "proxy_pool", seeded.proxyPoolID)
	assertTextRotated(t, poolRecord.GetString("address_enc"), proxyPoolAddressAAD, seeded.proxyAddress, oldBox, newBox)
	rewrite := freshRecord(t, store, "traffic_rewrite_rules", seeded.rewriteRuleID)
	assertTextRotated(t, rewrite.GetString("matchers_enc"), trafficRewriteMatchersAAD, `[{"type":"host","value":"example.com"}]`, oldBox, newBox)
	assertTextRotated(t, rewrite.GetString("actions_enc"), trafficRewriteActionsAAD, `[{"type":"set_header","header":"X-Test","value":"secret","sensitive":true}]`, oldBox, newBox)
	hook := freshRecord(t, store, "traffic_tamper_hooks", seeded.tamperHookID)
	assertTextRotated(t, hook.GetString("source_enc"), trafficTamperHookSourceAAD, "function onRequest() {}", oldBox, newBox)
	version := freshRecord(t, store, "traffic_tamper_hook_versions", seeded.tamperVersionID)
	assertTextRotated(t, version.GetString("source_enc"), trafficTamperHookVersionSourceAAD, "function onRequest() {}", oldBox, newBox)
	seedRecord, err := store.FindFirstRecordByData("settings", "key", proxyPoolSeedKey)
	if err != nil {
		t.Fatalf("find seed setting: %v", err)
	}
	sealedSeed := seedRecord.GetString("value")
	seedHex, err := newBox.Open(sealedSeed, proxyPoolSeedAAD)
	if err != nil {
		t.Fatalf("open rotated seed: %v", err)
	}
	if _, err := oldBox.Open(sealedSeed, proxyPoolSeedAAD); err == nil {
		t.Fatal("old key still decrypts rotated proxy pool seed")
	}
	seedBytes, err := hex.DecodeString(seedHex)
	if err != nil || len(seedBytes) == 0 {
		t.Fatalf("decode rotated seed %q: %v", seedHex, err)
	}
	poolAfter := freshRecord(t, store, "proxy_pool", seeded.proxyPoolID)
	if got, want := poolAfter.GetString("address_hmac"), computeProxyAddressHMAC(seedBytes, seeded.proxyAddress); got != want {
		t.Fatalf("address_hmac = %q, want %q", got, want)
	}
	if token := freshRecord(t, store, "users", seeded.userID).TokenKey(); token == oldUserToken || token == "" {
		t.Fatal("user tokenKey was not rotated")
	}
	if token := freshRecord(t, store, core.CollectionNameSuperusers, seeded.superuserID).TokenKey(); token == oldSuperuserToken || token == "" {
		t.Fatal("superuser tokenKey was not rotated")
	}
}

func TestRotateSecretKeyFileRollsBackAndKeepsOldKeyOnFailure(t *testing.T) {
	dataDir := tempDataDir(t)
	keyDir := tempDataDir(t)
	keyPath := filepath.Join(keyDir, "secret.key")
	t.Setenv("IMTREX_SECRET_KEY", "")
	t.Setenv("IMTREX_SECRET_KEY_FILE", keyPath)
	store, err := Open(dataDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	profile := saveTestRecord(t, store, "llm_profiles", map[string]any{
		"name":    "rollback-profile",
		"format":  "openai",
		"model":   "test-model",
		"api_key": "sk-before-failure",
	})
	saveTestRecord(t, store, "task_credentials", map[string]any{
		"label":        "corrupt credential",
		"username":     "broken",
		"password_enc": "enc:v1:not-valid-ciphertext",
	})
	user := saveTestRecord(t, store, "users", map[string]any{
		"username": "rollback-user",
		"password": "correct-horse-battery",
		"source":   "local",
	})
	saveTestRecord(t, store, "settings", map[string]any{"key": proxyPoolSeedKey, "value": strings.Repeat("ab", 32)})
	oldKeyData, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read old key: %v", err)
	}
	oldUserToken := user.TokenKey()
	oldProfileRaw := freshRecord(t, store, "llm_profiles", profile.Id).GetString("api_key")
	oldSeedRaw, err := store.FindFirstRecordByData("settings", "key", proxyPoolSeedKey)
	if err != nil {
		t.Fatalf("find seed setting: %v", err)
	}
	oldSeedValue := oldSeedRaw.GetString("value")
	if err := RotateSecretKeyFile(context.Background(), store, keyPath); err == nil {
		t.Fatal("RotateSecretKeyFile succeeded with a corrupt sealed value")
	}
	keyAfterFailure, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key after failure: %v", err)
	}
	if string(keyAfterFailure) != string(oldKeyData) {
		t.Fatal("old key file changed after failed rotation")
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode after failure = %v, %v; want 0600", info, err)
	}
	entries, err := os.ReadDir(keyDir)
	if err != nil {
		t.Fatalf("read key dir: %v", err)
	}
	for _, entry := range entries {
		if entry.Name() != "secret.key" {
			t.Fatalf("pending key file left behind after failure: %s", entry.Name())
		}
	}
	if got := freshRecord(t, store, "llm_profiles", profile.Id).GetString("api_key"); got != oldProfileRaw {
		t.Fatal("llm_profiles.api_key changed after failed rotation")
	}
	if token := freshRecord(t, store, "users", user.Id).TokenKey(); token != oldUserToken {
		t.Fatal("user tokenKey changed after failed rotation")
	}
	seedAfterFailure, err := store.FindFirstRecordByData("settings", "key", proxyPoolSeedKey)
	if err != nil {
		t.Fatalf("find seed setting after failure: %v", err)
	}
	if seedAfterFailure.GetString("value") != oldSeedValue {
		t.Fatal("proxy pool seed changed after failed rotation")
	}
}

func mustParseKey(t *testing.T, data []byte) []byte {
	t.Helper()
	key, err := ParseSecretKey(string(data))
	if err != nil {
		t.Fatalf("parse secret key: %v", err)
	}
	return key
}
