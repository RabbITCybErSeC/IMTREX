package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"

	"github.com/RabbITCybErSeC/IMTREX/internal/urlguard"
	"github.com/RabbITCybErSeC/IMTREX/notify"
)

func registerRequestHooks(store *Store) {
	app := store.App
	app.OnRecordCreateRequest().BindFunc(func(event *core.RecordRequestEvent) error {
		if err := store.validateRecordRequest(event, true); err != nil {
			return event.BadRequestError(err.Error(), err)
		}
		return event.Next()
	})
	app.OnRecordUpdateRequest().BindFunc(func(event *core.RecordRequestEvent) error {
		if err := store.validateRecordRequest(event, false); err != nil {
			return event.BadRequestError(err.Error(), err)
		}
		return event.Next()
	})
	app.OnRecordDeleteRequest().BindFunc(func(event *core.RecordRequestEvent) error {
		if err := store.validateRecordDelete(event); err != nil {
			return event.BadRequestError(err.Error(), err)
		}
		return event.Next()
	})
}

func (store *Store) validateRecordRequest(event *core.RecordRequestEvent, isCreate bool) error {
	if event == nil || event.Record == nil || event.Record.Collection() == nil {
		return nil
	}
	if err := store.validateImmutableRequest(event, isCreate); err != nil {
		return err
	}
	body := rawRequestBody(event)
	switch event.Record.Collection().Name {
	case "llm_profiles":
		return store.validateLLMProfileRequest(event, body, isCreate)
	case "mcp_servers":
		return store.validateMCPRequest(event, body, isCreate)
	case "notification_channels":
		return store.validateNotificationChannelRequest(event, body, isCreate)
	case "chat_bridges":
		return store.validateChatBridgeRequest(event, body, isCreate)
	case "proxy_pool":
		return store.validateProxyPoolRequest(event, body)
	case "traffic_rewrite_rules":
		return validateTrafficRewriteRequest(event, body)
	case "traffic_tamper_hooks":
		return validateTrafficTamperHookRequest(event, body, "source_enc")
	case "traffic_tamper_hook_versions":
		return validateTrafficTamperHookRequest(event, body, "source_enc")
	case "tools":
		return validateToolsRequest(event, body)
	case "task_credentials":
		return validateTaskCredentialRequest(event, body, isCreate)
	case "settings":
		return validateSettingsRequest(event, body)
	case "intercept_rules":
		return ValidateInterceptRule(
			event.Record.GetString("match_type"),
			event.Record.GetString("action"),
			event.Record.GetString("pattern"),
		)
	}
	return nil
}

func (store *Store) validateRecordDelete(event *core.RecordRequestEvent) error {
	if event == nil || event.Record == nil || event.Record.Collection() == nil {
		return nil
	}
	switch event.Record.Collection().Name {
	case "agents":
		if event.Record.GetBool("builtin") {
			return errors.New("a builtin agent cannot be deleted")
		}
	case "tools":
		if event.Record.GetBool("system") {
			return errors.New("a builtin tool cannot be deleted")
		}
	case "traffic_tamper_hook_versions":
		return errors.New("traffic tamper hook versions are immutable")
	}
	return nil
}

func (store *Store) validateImmutableRequest(event *core.RecordRequestEvent, isCreate bool) error {
	record := event.Record
	original := record.Original()
	switch record.Collection().Name {
	case "agents":
		if isCreate {
			if record.GetBool("builtin") {
				return errors.New("a builtin agent cannot be created through the API")
			}
			return nil
		}
		if record.GetString("key") != original.GetString("key") {
			return errors.New("the agent key is immutable")
		}
		if record.GetBool("builtin") != original.GetBool("builtin") {
			return errors.New("the builtin flag is immutable")
		}
		if original.GetBool("builtin") {
			for _, field := range []string{"name", "description", "role"} {
				if record.GetString(field) != original.GetString(field) {
					return fmt.Errorf("a builtin agent's %s cannot be changed", field)
				}
			}
		}
	case "asset_intercept_rules":
		if isCreate {
			if record.GetBool("builtin") {
				return errors.New("the builtin flag cannot be set through the API")
			}
			return nil
		}
		if record.GetBool("builtin") != original.GetBool("builtin") {
			return errors.New("the builtin flag is immutable")
		}
	case "tools":
		if isCreate {
			if record.GetBool("system") || strings.EqualFold(strings.TrimSpace(record.GetString("kind")), "builtin") {
				return errors.New("builtin tools cannot be created through the API")
			}
			return nil
		}
		if record.GetString("key") != original.GetString("key") {
			return errors.New("the tool key is immutable")
		}
		if record.GetBool("system") != original.GetBool("system") {
			return errors.New("the system flag is immutable")
		}
		if original.GetBool("system") && record.GetString("kind") != original.GetString("kind") {
			return errors.New("a builtin tool's kind cannot be changed")
		}
	case "exploration_nodes":
		if isCreate {
			return nil
		}
		for _, field := range []string{"origin", "source", "provenance_tool_result_id", "verification_note"} {
			if record.GetString(field) != original.GetString(field) {
				return fmt.Errorf("the provenance field %s is immutable", field)
			}
		}
		if record.GetBool("verified") != original.GetBool("verified") {
			return errors.New("the provenance field verified is immutable")
		}
	case "task_asset_links":
		if isCreate {
			return nil
		}
		for _, field := range []string{"task_id", "asset_id", "source", "source_summary", "source_node_id"} {
			if record.GetString(field) != original.GetString(field) {
				return fmt.Errorf("the provenance field %s is immutable", field)
			}
		}
	case "traffic_tamper_hook_versions":
		if !isCreate {
			return errors.New("traffic tamper hook versions are immutable")
		}
	}
	return nil
}

func (store *Store) validateLLMProfileRequest(event *core.RecordRequestEvent, body map[string]any, isCreate bool) error {
	record := event.Record
	original := record.Original()
	for _, field := range []string{"api_key", "proxy", "custom_headers_enc"} {
		if raw, ok := bodyValue(body, field); ok {
			if err := rejectForgedValue(field, raw); err != nil {
				return err
			}
		}
	}
	storedAPIKey, storedProxy := "", ""
	storedHeaders := map[string]string{}
	if !isCreate {
		var err error
		storedAPIKey, err = store.openRecordText(original, "api_key", llmAPIKeyAAD)
		if err != nil {
			return fmt.Errorf("read stored api_key: %w", err)
		}
		storedProxy, err = store.openRecordText(original, "proxy", llmProxyAAD)
		if err != nil {
			return fmt.Errorf("read stored proxy: %w", err)
		}
		rawHeaders, err := store.openRecordText(original, "custom_headers_enc", llmCustomHeadersAAD)
		if err != nil {
			return fmt.Errorf("read stored custom_headers_enc: %w", err)
		}
		if rawHeaders != "" {
			if err := json.Unmarshal([]byte(rawHeaders), &storedHeaders); err != nil {
				return fmt.Errorf("decode stored custom_headers_enc: %w", err)
			}
		}
	}
	apiKey := storedAPIKey
	apiKeyPresent, apiKeyNew := false, false
	if raw, ok := bodyValue(body, "api_key"); ok {
		apiKeyPresent = true
		value := strings.TrimSpace(textValue(raw))
		if value != "" && !notify.IsMasked(value) {
			apiKey = value
			apiKeyNew = true
		}
	}
	proxy := storedProxy
	proxyPresent, proxyChangedValue := false, false
	if raw, ok := bodyValue(body, "proxy"); ok {
		proxyPresent = true
		value := strings.TrimSpace(textValue(raw))
		switch {
		case value == "":
			proxy = ""
			proxyChangedValue = true
		case urlguard.ProxyMatchesRedacted(value, storedProxy):
			proxy = storedProxy
		case strings.Contains(value, "***@"):
			return errors.New("proxy URL contains a redacted placeholder that does not match the stored proxy")
		default:
			proxy = value
			proxyChangedValue = true
		}
	}
	headers := storedHeaders
	headersPresent, headersReused, headersChangedValue := false, !isCreate && len(storedHeaders) > 0, false
	if raw, ok := bodyValue(body, "custom_headers_enc"); ok {
		headersPresent = true
		incoming, err := parseHeadersValue(raw)
		if err != nil {
			return err
		}
		cleaned, err := urlguard.ValidateLLMCustomHeaders(incoming)
		if err != nil {
			return fmt.Errorf("invalid custom_headers_enc: %w", err)
		}
		reused := false
		for _, value := range cleaned {
			if notify.IsMasked(value) {
				reused = true
				break
			}
		}
		headers = urlguard.MergeLLMCustomHeaders(storedHeaders, cleaned)
		headersReused = reused && len(storedHeaders) > 0
		headersChangedValue = true
		if len(headers) == 0 {
			headersReused = false
		}
	}
	baseURL := strings.TrimSpace(record.GetString("base_url"))
	if !isCreate {
		originChanged := !urlguard.SameLLMOrigin(original.GetString("base_url"), baseURL)
		proxyChanged := strings.TrimSpace(proxy) != strings.TrimSpace(storedProxy)
		if originChanged || proxyChanged {
			if storedAPIKey != "" && !apiKeyNew {
				return errors.New("cannot change base_url origin or proxy while reusing a stored API key")
			}
			if len(storedHeaders) > 0 && headersReused {
				return errors.New("cannot change base_url origin or proxy while reusing stored custom headers")
			}
		}
	}
	if err := urlguard.ValidateLLMEgressURL(context.Background(), baseURL, false); err != nil {
		return fmt.Errorf("invalid base_url: %w", err)
	}
	if err := urlguard.ValidateLLMEgressURL(context.Background(), proxy, true); err != nil {
		return fmt.Errorf("invalid proxy: %w", err)
	}
	if isCreate {
		record.Set("api_key", apiKey)
		record.Set("proxy", proxy)
		if err := setLLMProfileHeaders(record, headers); err != nil {
			return err
		}
		if apiKey != "" && record.GetString("api_key_hint") == "" {
			record.Set("api_key_hint", apiKeyHint(apiKey))
		}
		return nil
	}
	if apiKeyPresent && apiKeyNew {
		record.Set("api_key", apiKey)
		record.Set("api_key_hint", apiKeyHint(apiKey))
	}
	if proxyPresent && proxyChangedValue {
		record.Set("proxy", proxy)
	}
	if headersPresent && headersChangedValue {
		if err := setLLMProfileHeaders(record, headers); err != nil {
			return err
		}
	}
	return nil
}

func setLLMProfileHeaders(record *core.Record, headers map[string]string) error {
	if len(headers) == 0 {
		record.Set("custom_headers_enc", "")
		return nil
	}
	encoded, err := json.Marshal(headers)
	if err != nil {
		return fmt.Errorf("encode custom_headers_enc: %w", err)
	}
	record.Set("custom_headers_enc", string(encoded))
	return nil
}

func (store *Store) validateMCPRequest(event *core.RecordRequestEvent, body map[string]any, isCreate bool) error {
	record := event.Record
	var incoming map[string]any
	envPresent := false
	if raw, ok := bodyValue(body, "env"); ok {
		envPresent = true
		if err := rejectForgedValue("env", raw); err != nil {
			return err
		}
		parsed, err := parseJSONObject(raw)
		if err != nil {
			return fmt.Errorf("invalid env: %w", err)
		}
		incoming = parsed
	}
	if err := urlguard.ValidatePanelMCPConfig(&urlguard.MCPServerConfig{
		Name:      record.GetString("name"),
		Transport: record.GetString("transport"),
	}); err != nil {
		return err
	}
	if rawURL := strings.TrimSpace(record.GetString("url")); rawURL != "" {
		if err := urlguard.ValidateMCPURL(context.Background(), rawURL); err != nil {
			return fmt.Errorf("invalid url: %w", err)
		}
	}
	if !isCreate && !envPresent {
		return nil
	}
	storedEnv := map[string]string{}
	if !isCreate {
		raw, err := store.openRecordJSON(record.Original(), "env", mcpEnvAAD)
		if err != nil {
			return fmt.Errorf("read stored env: %w", err)
		}
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &storedEnv); err != nil {
				return fmt.Errorf("decode stored env: %w", err)
			}
		}
	}
	merged, err := mergeMCPEnv(storedEnv, incoming)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(merged)
	if err != nil {
		return fmt.Errorf("encode env: %w", err)
	}
	record.Set("env", string(encoded))
	return nil
}

func mergeMCPEnv(stored map[string]string, incoming map[string]any) (map[string]string, error) {
	merged := make(map[string]string, len(stored)+len(incoming))
	for key, value := range stored {
		merged[key] = value
	}
	for key, raw := range incoming {
		if raw == nil {
			delete(merged, key)
			continue
		}
		value, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("env value for %q must be a string", key)
		}
		if notify.IsMasked(value) {
			if original, exists := stored[key]; exists {
				merged[key] = original
			} else {
				delete(merged, key)
			}
			continue
		}
		merged[key] = value
	}
	return merged, nil
}

func (store *Store) validateNotificationChannelRequest(event *core.RecordRequestEvent, body map[string]any, isCreate bool) error {
	record := event.Record
	kind := strings.TrimSpace(record.GetString("kind"))
	channel, ok := notify.Get(kind)
	if !ok {
		return fmt.Errorf("channel type %q is not registered", kind)
	}
	var incoming map[string]any
	if raw, ok := bodyValue(body, "config"); ok {
		if err := rejectForgedValue("config", raw); err != nil {
			return err
		}
		parsed, err := parseJSONObject(raw)
		if err != nil {
			return fmt.Errorf("invalid config: %w", err)
		}
		incoming = parsed
	}
	var merged map[string]any
	if isCreate {
		if incoming == nil {
			incoming = map[string]any{}
		}
		if err := channel.Validate(incoming); err != nil {
			return err
		}
		merged = incoming
	} else {
		stored := map[string]any{}
		if kind == record.Original().GetString("kind") {
			raw, err := store.openRecordJSON(record.Original(), "config", notificationConfigAAD)
			if err != nil {
				return fmt.Errorf("read stored config: %w", err)
			}
			if raw != "" {
				if err := json.Unmarshal([]byte(raw), &stored); err != nil {
					return fmt.Errorf("decode stored config: %w", err)
				}
			}
		}
		prepared, err := notify.PrepareConfigUpdate(kind, stored, incoming)
		if err != nil {
			return err
		}
		if err := channel.Validate(prepared); err != nil {
			return err
		}
		merged = prepared
	}
	encoded, err := json.Marshal(merged)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	record.Set("config", string(encoded))
	return nil
}

func (store *Store) validateChatBridgeRequest(event *core.RecordRequestEvent, body map[string]any, isCreate bool) error {
	record := event.Record
	if raw, ok := bodyValue(body, "bot_token_enc"); ok {
		if err := rejectForgedValue("bot_token_enc", raw); err != nil {
			return err
		}
		value := strings.TrimSpace(textValue(raw))
		if isCreate {
			if value == "" || notify.IsMasked(value) {
				return errors.New("the Telegram bot token is required")
			}
			record.Set("bot_token_enc", value)
		} else if value != "" && !notify.IsMasked(value) {
			record.Set("bot_token_enc", value)
		}
	} else if isCreate {
		return errors.New("the Telegram bot token is required")
	}
	if isCreate {
		if record.GetInt("config_version") == 0 {
			record.Set("config_version", 1)
		}
		return nil
	}
	record.Set("config_version", record.Original().GetInt("config_version")+1)
	return nil
}

func (store *Store) validateProxyPoolRequest(event *core.RecordRequestEvent, body map[string]any) error {
	record := event.Record
	raw, ok := bodyValue(body, "address_enc")
	if !ok {
		raw, ok = bodyValue(body, "address")
	}
	if !ok {
		return nil
	}
	if err := rejectForgedValue("address_enc", raw); err != nil {
		return err
	}
	value := strings.TrimSpace(textValue(raw))
	if value == "**masked**" {
		return nil
	}
	record.Set("address_enc", value)
	return nil
}

func validateTrafficRewriteRequest(event *core.RecordRequestEvent, body map[string]any) error {
	for _, field := range []string{"matchers_enc", "actions_enc"} {
		raw, ok := bodyValue(body, field)
		if !ok {
			continue
		}
		if err := rejectForgedValue(field, raw); err != nil {
			return err
		}
		value, err := secretTextValue(raw)
		if err != nil {
			return fmt.Errorf("invalid %s: %w", field, err)
		}
		event.Record.Set(field, value)
	}
	return nil
}

func validateTrafficTamperHookRequest(event *core.RecordRequestEvent, body map[string]any, field string) error {
	raw, ok := bodyValue(body, field)
	if !ok {
		return nil
	}
	if err := rejectForgedValue(field, raw); err != nil {
		return err
	}
	value, err := secretTextValue(raw)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", field, err)
	}
	event.Record.Set(field, value)
	return nil
}

func validateToolsRequest(event *core.RecordRequestEvent, body map[string]any) error {
	raw, ok := bodyValue(body, "exec")
	if !ok {
		return nil
	}
	if err := rejectForgedValue("exec", raw); err != nil {
		return err
	}
	value, err := secretTextValue(raw)
	if err != nil {
		return fmt.Errorf("invalid exec: %w", err)
	}
	event.Record.Set("exec", value)
	return nil
}

func validateTaskCredentialRequest(event *core.RecordRequestEvent, body map[string]any, isCreate bool) error {
	raw, ok := bodyValue(body, "password_enc")
	if !ok {
		return nil
	}
	if err := rejectForgedValue("password_enc", raw); err != nil {
		return err
	}
	value := textValue(raw)
	if isCreate {
		if notify.IsMasked(value) {
			return errors.New("the credential password must be supplied in plaintext")
		}
		event.Record.Set("password_enc", value)
		return nil
	}
	if value == "" || notify.IsMasked(value) {
		return nil
	}
	event.Record.Set("password_enc", value)
	return nil
}

func validateSettingsRequest(event *core.RecordRequestEvent, body map[string]any) error {
	record := event.Record
	key := record.GetString("key")
	if !isSecretSettingKey(key) && key != proxyPoolSeedKey {
		return nil
	}
	raw, ok := bodyValue(body, "value")
	if !ok {
		return nil
	}
	if err := rejectForgedValue("value", raw); err != nil {
		return err
	}
	value := textValue(raw)
	record.Set("value", value)
	return nil
}

func rawRequestBody(event *core.RecordRequestEvent) map[string]any {
	if event == nil || event.Request == nil || event.Request.Body == nil {
		return nil
	}
	var body map[string]any
	if err := event.BindBody(&body); err != nil {
		return nil
	}
	return body
}

func bodyValue(body map[string]any, field string) (any, bool) {
	if body == nil {
		return nil, false
	}
	if value, ok := body[field]; ok {
		return value, true
	}
	for key, value := range body {
		if strings.EqualFold(key, field) {
			return value, true
		}
	}
	return nil, false
}

func textValue(raw any) string {
	if value, ok := raw.(string); ok {
		return value
	}
	if raw == nil {
		return ""
	}
	return fmt.Sprint(raw)
}

func secretTextValue(raw any) (string, error) {
	if value, ok := raw.(string); ok {
		return value, nil
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func rejectForgedValue(field string, raw any) error {
	switch typed := raw.(type) {
	case string:
		if isEncryptedText(strings.TrimSpace(typed)) {
			return fmt.Errorf("secret field %s must not be supplied as enc:v1: ciphertext", field)
		}
	case map[string]any:
		for key, value := range typed {
			if err := rejectForgedValue(field+"."+key, value); err != nil {
				return err
			}
		}
	case map[string]string:
		for key, value := range typed {
			if err := rejectForgedValue(field+"."+key, value); err != nil {
				return err
			}
		}
	case []any:
		for _, value := range typed {
			if err := rejectForgedValue(field, value); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseHeadersValue(raw any) (map[string]string, error) {
	switch typed := raw.(type) {
	case nil:
		return nil, nil
	case map[string]string:
		return typed, nil
	case map[string]any:
		headers := make(map[string]string, len(typed))
		for name, value := range typed {
			text, ok := value.(string)
			if !ok {
				return nil, errors.New("custom headers must be a string map")
			}
			headers[name] = text
		}
		return headers, nil
	case string:
		trimmed := strings.TrimSpace(typed)
		if trimmed == "" {
			return nil, nil
		}
		var headers map[string]string
		if err := json.Unmarshal([]byte(trimmed), &headers); err != nil {
			return nil, fmt.Errorf("custom_headers_enc must be a JSON string map: %w", err)
		}
		return headers, nil
	default:
		return nil, errors.New("custom headers must be a string map")
	}
}

func parseJSONObject(raw any) (map[string]any, error) {
	switch typed := raw.(type) {
	case nil:
		return map[string]any{}, nil
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, value := range typed {
			out[key] = value
		}
		return out, nil
	case map[string]string:
		out := make(map[string]any, len(typed))
		for key, value := range typed {
			out[key] = value
		}
		return out, nil
	case string:
		trimmed := strings.TrimSpace(typed)
		if trimmed == "" {
			return map[string]any{}, nil
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, fmt.Errorf("must be a JSON object: %w", err)
		}
		return out, nil
	default:
		return nil, errors.New("must be a JSON object")
	}
}

func apiKeyHint(key string) string {
	if len(key) < 4 {
		return ""
	}
	return "…" + key[len(key)-4:]
}
