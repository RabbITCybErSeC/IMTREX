package db

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	proxyCheckURLKey                  = "proxy_check_url"
	proxyPoolSeedKey                  = "proxy_pool_hmac_seed"
	proxyPoolSeedAAD                  = "proxy_pool.address_hmac_seed"
	proxyPoolAddressAAD               = "proxy_pool.address"
	llmAPIKeyAAD                      = "llm_profiles.api_key"
	llmProxyAAD                       = "llm_profiles.proxy"
	llmCustomHeadersAAD               = "llm_profiles.custom_headers"
	mcpEnvAAD                         = "mcp_servers.env"
	notificationConfigAAD             = "notification_channels.config"
	toolExecAAD                       = "tools.exec"
	taskCredentialPasswordAAD         = "task_credentials.password"
	chatBridgeBotTokenAAD             = "chat_bridges.bot_token_enc"
	trafficRewriteMatchersAAD         = "traffic_rewrite_rules.matchers"
	trafficRewriteActionsAAD          = "traffic_rewrite_rules.actions"
	trafficTamperHookSourceAAD        = "traffic_tamper_hooks.source"
	trafficTamperHookVersionSourceAAD = "traffic_tamper_hook_versions.source"
)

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

var sealedRotationTargets = []sealedRotationTarget{
	{
		name: "llm_profiles.api_key", collection: "llm_profiles", field: "api_key",
		aad: llmAPIKeyAAD,
	},
	{
		name: "llm_profiles.proxy", collection: "llm_profiles", field: "proxy",
		aad: llmProxyAAD,
	},
	{
		name: "llm_profiles.custom_headers_enc", collection: "llm_profiles", field: "custom_headers_enc",
		aad: llmCustomHeadersAAD,
	},
	{
		name: "settings", collection: "settings", field: "value", aadForKey: true,
		includeKey: func(key string) bool {
			return isSecretSettingKey(key) && key != proxyCheckURLKey
		},
	},
	{
		name: "mcp_servers.env", collection: "mcp_servers", field: "env", isJSON: true,
		aad: mcpEnvAAD,
	},
	{
		name: "notification_channels.config", collection: "notification_channels", field: "config", isJSON: true,
		aad: notificationConfigAAD,
	},
	{
		name: "tools.exec", collection: "tools", field: "exec", isJSON: true,
		aad: toolExecAAD,
	},
	{
		name: "task_credentials.password_enc", collection: "task_credentials", field: "password_enc",
		aad: taskCredentialPasswordAAD,
	},
	{
		name: "chat_bridges.bot_token_enc", collection: "chat_bridges", field: "bot_token_enc",
		aad: chatBridgeBotTokenAAD,
	},
	{
		name: "proxy_pool.address_enc", collection: "proxy_pool", field: "address_enc",
		aad: proxyPoolAddressAAD,
	},
	{
		name: "settings.proxy_check_url", collection: "settings", field: "value", aadForKey: true,
		includeKey: func(key string) bool { return key == proxyCheckURLKey },
	},
	{
		name: "traffic_rewrite_rules.matchers_enc", collection: "traffic_rewrite_rules", field: "matchers_enc",
		aad: trafficRewriteMatchersAAD,
	},
	{
		name: "traffic_rewrite_rules.actions_enc", collection: "traffic_rewrite_rules", field: "actions_enc",
		aad: trafficRewriteActionsAAD,
	},
	{
		name: "traffic_tamper_hooks.source_enc", collection: "traffic_tamper_hooks", field: "source_enc",
		aad: trafficTamperHookSourceAAD,
	},
	{
		name: "traffic_tamper_hook_versions.source_enc", collection: "traffic_tamper_hook_versions", field: "source_enc",
		aad: trafficTamperHookVersionSourceAAD,
	},
}

var proxyPoolSeedTarget = sealedRotationTarget{
	name: "settings.proxy_pool_hmac_seed", collection: "settings", field: "value",
	aad:        proxyPoolSeedAAD,
	includeKey: func(key string) bool { return key == proxyPoolSeedKey },
}

var allSealedTargets = append(append([]sealedRotationTarget{}, sealedRotationTargets...), proxyPoolSeedTarget)

func isSecretSettingKey(key string) bool {
	if key == proxyCheckURLKey {
		return true
	}
	_, ok := secretSettingKeys[key]
	return ok
}

// RotateSecretKeyFile generates a fresh 256-bit key, re-seals all 16 sealed
// targets and proxy_pool.address_hmac in one transaction while rotating every
// users/_superusers tokenKey, then atomically replaces keyPath.
func RotateSecretKeyFile(ctx context.Context, store *Store, keyPath string) error {
	if store == nil {
		return errors.New("rotate secrets: store is required")
	}
	if strings.TrimSpace(keyPath) == "" {
		return errors.New("rotate secrets: empty secret key path")
	}
	if strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY")) != "" {
		return errors.New("rotate secrets: IMTREX_SECRET_KEY is set; unset it and use secret.key before rotating")
	}
	oldKey, err := readSecretKeyFile(keyPath)
	if err != nil {
		return err
	}
	oldBox, err := NewSecretBox(oldKey)
	if err != nil {
		return err
	}
	newKey := make([]byte, secretKeyBytes)
	if _, err := rand.Read(newKey); err != nil {
		return fmt.Errorf("generate secret key: %w", err)
	}
	newBox, err := NewSecretBox(newKey)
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
	if err := rotateSecretKey(ctx, store, oldBox, newBox); err != nil {
		return err
	}
	if err := os.Rename(pendingPath, keyPath); err != nil {
		return fmt.Errorf("replace secret key %s: %w", keyPath, err)
	}
	pendingPath = ""
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return fmt.Errorf("tighten secret key %s: %w", keyPath, err)
	}
	store.secretBox.Store(newBox)
	return nil
}

func rotateSecretKey(ctx context.Context, store *Store, oldBox, newBox *SecretBox) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := store.RunInTransaction(func(txApp core.App) error {
		for _, target := range allSealedTargets {
			if err := rotateSecretTarget(txApp, oldBox, newBox, target); err != nil {
				return err
			}
		}
		if err := rotateProxyPoolHMAC(txApp, newBox); err != nil {
			return err
		}
		return rotateAuthTokenKeys(txApp)
	})
	if err != nil {
		return fmt.Errorf("rotate secrets: %w", err)
	}
	return nil
}

func rotateSecretTarget(txApp core.App, oldBox, newBox *SecretBox, target sealedRotationTarget) error {
	records, err := txApp.FindAllRecords(target.collection)
	if err != nil {
		return fmt.Errorf("rotate %s: read %s: %w", target.name, target.collection, err)
	}
	for _, record := range records {
		aad, ok := targetAAD(target, record)
		if !ok {
			continue
		}
		if target.isJSON {
			raw := rawJSONString(record.GetRaw(target.field))
			if strings.TrimSpace(raw) == "" || strings.TrimSpace(raw) == "null" {
				continue
			}
			plaintext, err := openJSONSecret(oldBox, raw, aad)
			if err != nil {
				return fmt.Errorf("rotate %s id=%s: %w", target.name, record.Id, err)
			}
			sealed, err := newBox.Seal(plaintext, aad)
			if err != nil {
				return fmt.Errorf("rotate %s id=%s: %w", target.name, record.Id, err)
			}
			record.Set(target.field, sealed)
		} else {
			value := record.GetString(target.field)
			if value == "" {
				continue
			}
			plaintext, err := oldBox.Open(value, aad)
			if err != nil {
				return fmt.Errorf("rotate %s id=%s: %w", target.name, record.Id, err)
			}
			sealed, err := newBox.Seal(plaintext, aad)
			if err != nil {
				return fmt.Errorf("rotate %s id=%s: %w", target.name, record.Id, err)
			}
			record.Set(target.field, sealed)
		}
		if err := txApp.Save(record); err != nil {
			return fmt.Errorf("rotate %s id=%s: %w", target.name, record.Id, err)
		}
	}
	return nil
}

func rotateProxyPoolHMAC(txApp core.App, newBox *SecretBox) error {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("proxy_pool hmac seed: %w", err)
	}
	sealedSeed, err := newBox.Seal(hex.EncodeToString(seed), proxyPoolSeedAAD)
	if err != nil {
		return fmt.Errorf("proxy_pool hmac seed: %w", err)
	}
	seedRecord, err := txApp.FindFirstRecordByData("settings", "key", proxyPoolSeedKey)
	if errors.Is(err, sql.ErrNoRows) {
		collection, findErr := txApp.FindCachedCollectionByNameOrId("settings")
		if findErr != nil {
			return fmt.Errorf("proxy_pool hmac seed: %w", findErr)
		}
		seedRecord = core.NewRecord(collection)
		seedRecord.Set("key", proxyPoolSeedKey)
	} else if err != nil {
		return fmt.Errorf("proxy_pool hmac seed: %w", err)
	}
	seedRecord.Set("value", sealedSeed)
	if err := txApp.Save(seedRecord); err != nil {
		return fmt.Errorf("proxy_pool hmac seed: %w", err)
	}
	records, err := txApp.FindAllRecords("proxy_pool")
	if err != nil {
		return fmt.Errorf("proxy_pool: read: %w", err)
	}
	for _, record := range records {
		sealedAddress := record.GetString("address_enc")
		if sealedAddress == "" {
			continue
		}
		address, err := newBox.Open(sealedAddress, proxyPoolAddressAAD)
		if err != nil {
			return fmt.Errorf("rotate proxy_pool id=%s address: %w", record.Id, err)
		}
		record.Set("address_hmac", computeProxyAddressHMAC(seed, address))
		if err := txApp.Save(record); err != nil {
			return fmt.Errorf("rotate proxy_pool id=%s hmac: %w", record.Id, err)
		}
	}
	return nil
}

func rotateAuthTokenKeys(txApp core.App) error {
	for _, collectionName := range []string{"users", core.CollectionNameSuperusers} {
		records, err := txApp.FindAllRecords(collectionName)
		if err != nil {
			return fmt.Errorf("rotate tokenKey %s: read: %w", collectionName, err)
		}
		for _, record := range records {
			record.RefreshTokenKey()
			if err := txApp.Save(record); err != nil {
				return fmt.Errorf("rotate tokenKey %s id=%s: %w", collectionName, record.Id, err)
			}
		}
	}
	return nil
}

func (store *Store) verifySecretKey() error {
	box := store.currentSecretBox()
	if box == nil {
		return errors.New("verify secret key: secret box is not loaded")
	}
	for _, target := range allSealedTargets {
		records, err := store.FindAllRecords(target.collection)
		if err != nil {
			return fmt.Errorf("verify secret key %s: read %s: %w", target.name, target.collection, err)
		}
		for _, record := range records {
			aad, ok := targetAAD(target, record)
			if !ok {
				continue
			}
			if target.isJSON {
				raw := rawJSONString(record.GetRaw(target.field))
				if strings.TrimSpace(raw) == "" || strings.TrimSpace(raw) == "null" {
					continue
				}
				if _, err := openJSONSecret(box, raw, aad); err != nil {
					return fmt.Errorf("verify secret key %s id=%s: %w", target.name, record.Id, err)
				}
				continue
			}
			value := record.GetString(target.field)
			if value == "" || !isEncryptedText(value) {
				continue
			}
			if _, err := box.Open(value, aad); err != nil {
				return fmt.Errorf("verify secret key %s id=%s: %w", target.name, record.Id, err)
			}
		}
	}
	return nil
}

func targetAAD(target sealedRotationTarget, record *core.Record) (string, bool) {
	if target.collection != "settings" {
		return target.aad, true
	}
	key := record.GetString("key")
	if target.includeKey != nil && !target.includeKey(key) {
		return "", false
	}
	if target.aadForKey {
		return settingsAADPrefix + key, true
	}
	return target.aad, true
}

func (store *Store) currentSecretBox() *SecretBox {
	if store == nil {
		return nil
	}
	return store.secretBox.Load()
}

func loadStoreSecretBox(store *Store) error {
	box, err := LoadSecretBox()
	if err != nil {
		return err
	}
	store.secretBox.Store(box)
	return nil
}

func isEncryptedText(value string) bool {
	return strings.HasPrefix(value, encryptedPrefix)
}

func (store *Store) sealText(value, aad string) (string, error) {
	if value == "" || isEncryptedText(value) {
		return value, nil
	}
	box := store.currentSecretBox()
	if box == nil {
		return "", errors.New("secret key is not configured")
	}
	return box.Seal(value, aad)
}

func (store *Store) openText(value, aad string) (string, error) {
	if !isEncryptedText(value) {
		return value, nil
	}
	box := store.currentSecretBox()
	if box == nil {
		return "", errors.New("secret key is not configured")
	}
	return box.Open(value, aad)
}

func (store *Store) openJSON(raw json.RawMessage, aad string) (json.RawMessage, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return raw, nil
	}
	opened, err := store.openText(text, aad)
	if err != nil {
		return nil, err
	}
	if sealed, ok := encryptedJSONString(text); ok {
		if opened, err = store.openText(sealed, aad); err != nil {
			return nil, err
		}
	}
	return json.RawMessage(opened), nil
}

func rawJSONString(value any) string {
	switch typed := value.(type) {
	case types.JSONRaw:
		return string(typed)
	case []byte:
		return string(typed)
	case string:
		return typed
	case nil:
		return ""
	default:
		return fmt.Sprint(typed)
	}
}

func encryptedJSONString(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil {
		return "", false
	}
	if !isEncryptedText(value) {
		return "", false
	}
	return value, true
}

func openJSONSecret(box *SecretBox, raw, aad string) (string, error) {
	if sealed, ok := encryptedJSONString(raw); ok {
		return box.Open(sealed, aad)
	}
	trimmed := strings.TrimSpace(raw)
	if isEncryptedText(trimmed) {
		return box.Open(trimmed, aad)
	}
	return raw, nil
}

func deriveProxyPoolHMACKey(seed []byte) []byte {
	mac := hmac.New(sha256.New, seed)
	_, _ = mac.Write([]byte("imtrex/proxy_pool/address_hmac/v1"))
	return mac.Sum(nil)
}

func computeProxyAddressHMAC(seed []byte, normalizedAddress string) string {
	mac := hmac.New(sha256.New, deriveProxyPoolHMACKey(seed))
	_, _ = mac.Write([]byte(normalizedAddress))
	return hex.EncodeToString(mac.Sum(nil))
}

func readSecretKeyFile(path string) ([]byte, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink secret key %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read secret key %s: %w", path, err)
	}
	key, err := ParseSecretKey(string(data))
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
