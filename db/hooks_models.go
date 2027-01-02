package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/RabbITCybErSeC/IMTREX/internal/urlguard"
	"github.com/RabbITCybErSeC/IMTREX/notify"
)

var sealedTargetCollectionNames = []string{
	"llm_profiles",
	"settings",
	"mcp_servers",
	"notification_channels",
	"tools",
	"task_credentials",
	"chat_bridges",
	"proxy_pool",
	"traffic_rewrite_rules",
	"traffic_tamper_hooks",
	"traffic_tamper_hook_versions",
}

var enrichCollectionNames = append(append([]string{}, sealedTargetCollectionNames...), "finding_retests")

var sensitiveEnvSubstrings = []string{
	"auth", "token", "secret", "key", "pass", "cookie", "credential", "bearer",
}

func registerModelHooks(store *Store) {
	app := store.App
	app.OnRecordCreate(sealedTargetCollectionNames...).BindFunc(func(event *core.RecordEvent) error {
		if err := store.sealRecordSecrets(event.Record); err != nil {
			return err
		}
		return event.Next()
	})
	app.OnRecordUpdate(sealedTargetCollectionNames...).BindFunc(func(event *core.RecordEvent) error {
		if err := store.sealRecordSecrets(event.Record); err != nil {
			return err
		}
		return event.Next()
	})
	app.OnRecordCreate("chat_bridges").BindFunc(func(event *core.RecordEvent) error {
		if event.Record.IsNew() && event.Record.GetInt("config_version") == 0 {
			event.Record.Set("config_version", 1)
		}
		return event.Next()
	})
	app.OnRecordEnrich(enrichCollectionNames...).BindFunc(func(event *core.RecordEnrichEvent) error {
		if event.RequestInfo != nil && event.RequestInfo.HasSuperuserAuth() {
			return event.Next()
		}
		store.enrichRecord(event.Record)
		return event.Next()
	})
}

func (store *Store) sealRecordSecrets(record *core.Record) error {
	if record == nil || record.Collection() == nil {
		return nil
	}
	box := store.currentSecretBox()
	collectionName := record.Collection().Name
	for _, target := range allSealedTargets {
		if target.collection != collectionName {
			continue
		}
		aad, ok := targetAAD(target, record)
		if !ok {
			continue
		}
		if target.isJSON {
			raw := rawJSONString(record.GetRaw(target.field))
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || trimmed == "null" {
				continue
			}
			if _, sealed := encryptedJSONString(raw); sealed || isEncryptedText(trimmed) {
				continue
			}
			if box == nil {
				return fmt.Errorf("seal %s: secret key is not configured", target.name)
			}
			sealed, err := box.Seal(raw, aad)
			if err != nil {
				return fmt.Errorf("seal %s: %w", target.name, err)
			}
			record.Set(target.field, sealed)
			continue
		}
		value := record.GetString(target.field)
		if value == "" || isEncryptedText(value) {
			continue
		}
		if box == nil {
			return fmt.Errorf("seal %s: secret key is not configured", target.name)
		}
		sealed, err := box.Seal(value, aad)
		if err != nil {
			return fmt.Errorf("seal %s: %w", target.name, err)
		}
		record.Set(target.field, sealed)
	}
	return nil
}

func (store *Store) openRecordText(record *core.Record, field, aad string) (string, error) {
	value := record.GetString(field)
	if value == "" {
		return "", nil
	}
	box := store.currentSecretBox()
	if box == nil {
		return "", errors.New("secret key is not configured")
	}
	return box.Open(value, aad)
}

func (store *Store) openRecordJSON(record *core.Record, field, aad string) (string, error) {
	raw := rawJSONString(record.GetRaw(field))
	if strings.TrimSpace(raw) == "" || strings.TrimSpace(raw) == "null" {
		return "", nil
	}
	box := store.currentSecretBox()
	if box == nil {
		return "", errors.New("secret key is not configured")
	}
	return openJSONSecret(box, raw, aad)
}

func (store *Store) enrichRecord(record *core.Record) {
	if record == nil || record.Collection() == nil {
		return
	}
	record.WithCustomData(true)
	switch record.Collection().Name {
	case "llm_profiles":
		store.enrichLLMProfile(record)
	case "mcp_servers":
		store.enrichMCPServer(record)
	case "notification_channels":
		store.enrichNotificationChannel(record)
	case "tools":
		store.enrichTool(record)
	case "task_credentials":
		store.enrichTaskCredential(record)
	case "chat_bridges":
		store.enrichChatBridge(record)
	case "proxy_pool":
		store.enrichProxyPool(record)
	case "traffic_rewrite_rules":
		store.enrichTrafficRewriteRule(record)
	case "traffic_tamper_hooks":
		store.enrichTrafficTamperHook(record)
	case "traffic_tamper_hook_versions":
		store.enrichTrafficTamperHookVersion(record)
	case "finding_retests":
		raw := rawJSONString(record.GetRaw("snapshot"))
		record.Set("snapshot_present", strings.TrimSpace(raw) != "" && strings.TrimSpace(raw) != "null")
	}
}

func (store *Store) enrichLLMProfile(record *core.Record) {
	if apiKey, err := store.openRecordText(record, "api_key", llmAPIKeyAAD); err == nil && apiKey != "" {
		record.Set("api_key_masked", notify.MaskedValue(apiKey))
		record.Set("api_key_set", true)
	} else {
		record.Set("api_key_set", false)
	}
	if proxy, err := store.openRecordText(record, "proxy", llmProxyAAD); err == nil {
		record.Set("proxy_masked", urlguard.MaskProxyURL(proxy))
	} else {
		record.Set("proxy_masked", "")
	}
	var headers map[string]string
	if raw, err := store.openRecordText(record, "custom_headers_enc", llmCustomHeadersAAD); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &headers)
	}
	if len(headers) > 0 {
		masked := make(map[string]string, len(headers))
		for name, value := range headers {
			if value != "" {
				masked[name] = notify.MaskedValue(value)
			} else {
				masked[name] = ""
			}
		}
		record.Set("custom_headers", masked)
	}
}

func (store *Store) enrichMCPServer(record *core.Record) {
	raw, err := store.openRecordJSON(record, "env", mcpEnvAAD)
	if err != nil || raw == "" {
		record.Set("env_set", false)
		return
	}
	var env map[string]string
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		record.Set("env_masked", notify.MaskedPrefix)
		record.Set("env_set", true)
		return
	}
	masked := make(map[string]string, len(env))
	for name, value := range env {
		if isSensitiveEnvEntry(name, value) {
			masked[name] = notify.MaskedValue(value)
		} else {
			masked[name] = value
		}
	}
	record.Set("env_masked", masked)
	record.Set("env_set", len(env) > 0)
}

func (store *Store) enrichNotificationChannel(record *core.Record) {
	raw, err := store.openRecordJSON(record, "config", notificationConfigAAD)
	if err != nil || raw == "" {
		return
	}
	var config map[string]any
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		return
	}
	record.Set("config_masked", notify.MaskConfig(record.GetString("kind"), config))
}

func (store *Store) enrichTool(record *core.Record) {
	raw, err := store.openRecordJSON(record, "exec", toolExecAAD)
	if err != nil || raw == "" {
		record.Set("exec_set", false)
		return
	}
	record.Set("exec_masked", notify.MaskedPrefix)
	record.Set("exec_set", raw != "" && raw != "{}")
}

func (store *Store) enrichTaskCredential(record *core.Record) {
	password, err := store.openRecordText(record, "password_enc", taskCredentialPasswordAAD)
	if err == nil && password != "" {
		record.Set("password_masked", notify.MaskedValue(password))
		record.Set("password_set", true)
	} else {
		record.Set("password_set", false)
	}
}

func (store *Store) enrichChatBridge(record *core.Record) {
	token, err := store.openRecordText(record, "bot_token_enc", chatBridgeBotTokenAAD)
	if err == nil && token != "" {
		record.Set("bot_token_masked", notify.MaskedValue(token))
		record.Set("has_bot_token", true)
	} else {
		record.Set("has_bot_token", false)
	}
}

func (store *Store) enrichProxyPool(record *core.Record) {
	isSet := record.GetString("address_enc") != ""
	address := ""
	if isSet {
		address = "**masked**"
	}
	record.Set("address", address)
	record.Set("address_set", isSet)
}

func (store *Store) enrichTrafficRewriteRule(record *core.Record) {
	if raw, err := store.openRecordJSON(record, "matchers_enc", trafficRewriteMatchersAAD); err == nil && raw != "" {
		var matchers any
		if json.Unmarshal([]byte(raw), &matchers) == nil {
			record.Set("matchers", matchers)
		}
	}
	if raw, err := store.openRecordJSON(record, "actions_enc", trafficRewriteActionsAAD); err == nil && raw != "" {
		var actions any
		if json.Unmarshal([]byte(raw), &actions) == nil {
			record.Set("actions", maskRewriteActions(actions))
		}
	}
}

func (store *Store) enrichTrafficTamperHook(record *core.Record) {
	if source, err := store.openRecordText(record, "source_enc", trafficTamperHookSourceAAD); err == nil && source != "" {
		record.Set("source", source)
	}
}

func (store *Store) enrichTrafficTamperHookVersion(record *core.Record) {
	if source, err := store.openRecordText(record, "source_enc", trafficTamperHookVersionSourceAAD); err == nil && source != "" {
		record.Set("source", source)
	}
}

func isSensitiveEnvEntry(key, value string) bool {
	if value == "" {
		return false
	}
	lowerKey := strings.ToLower(key)
	for _, needle := range sensitiveEnvSubstrings {
		if strings.Contains(lowerKey, needle) {
			return true
		}
	}
	lowerValue := strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(lowerValue, "bearer ") || strings.HasPrefix(lowerValue, "basic ")
}

func maskRewriteActions(actions any) any {
	items, ok := actions.([]any)
	if !ok {
		return actions
	}
	masked := make([]any, len(items))
	for index, item := range items {
		action, ok := item.(map[string]any)
		if !ok {
			masked[index] = item
			continue
		}
		copyAction := make(map[string]any, len(action))
		for key, value := range action {
			copyAction[key] = value
		}
		if sensitive, _ := action["sensitive"].(bool); sensitive {
			copyAction["value"] = "********"
		}
		masked[index] = copyAction
	}
	return masked
}
