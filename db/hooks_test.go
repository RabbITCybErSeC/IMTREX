package db

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/RabbITCybErSeC/IMTREX/notify"
)

func newOperatorHTTPTest(t *testing.T) (*Store, http.Handler, string) {
	t.Helper()
	t.Setenv("IMTREX_SANDBOX", "off")
	store := OpenTest(t)
	pbRouter, err := apis.NewRouter(store)
	if err != nil {
		t.Fatalf("new pocketbase router: %v", err)
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build pocketbase mux: %v", err)
	}
	user := saveTestRecord(t, store, "users", map[string]any{
		"username": "operator",
		"password": "correct-horse-battery",
		"source":   "local",
	})
	token, err := user.NewAuthToken()
	if err != nil {
		t.Fatalf("new operator token: %v", err)
	}
	return store, mux, token
}

func newSuperuserToken(t *testing.T, store *Store) string {
	t.Helper()
	superuser := saveTestRecord(t, store, core.CollectionNameSuperusers, map[string]any{
		"email":    "admin@example.com",
		"password": "correct-horse-battery",
	})
	token, err := superuser.NewAuthToken()
	if err != nil {
		t.Fatalf("new superuser token: %v", err)
	}
	return token
}

func serveRecordRequest(t *testing.T, mux http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch typed := body.(type) {
		case string:
			reader = strings.NewReader(typed)
		default:
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			reader = bytes.NewReader(encoded)
		}
	}
	request := httptest.NewRequest(method, "http://127.0.0.1"+path, reader)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)
	return recorder
}

func decodeResponseMap(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode response %q: %v", recorder.Body.String(), err)
	}
	return decoded
}

func requireStatus(t *testing.T, recorder *httptest.ResponseRecorder, want int) {
	t.Helper()
	if recorder.Code != want {
		t.Fatalf("status = %d, want %d; body=%s", recorder.Code, want, recorder.Body.String())
	}
}

func TestSecretHooksSealPlaintextAndRejectForgedCiphertext(t *testing.T) {
	store, mux, token := newOperatorHTTPTest(t)
	superuserToken := newSuperuserToken(t, store)
	box := store.currentSecretBox()

	profileRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/llm_profiles/records", token, map[string]any{
		"name":               "http-profile",
		"format":             "openai",
		"base_url":           "https://api.example.com/v1",
		"model":              "test-model",
		"api_key":            "sk-http-secret",
		"proxy":              "http://user:pass@proxy.example:8080",
		"custom_headers_enc": `{"Authorization":"Bearer header-secret"}`,
	})
	requireStatus(t, profileRec, http.StatusOK)
	profileID, _ := decodeResponseMap(t, profileRec)["id"].(string)
	profile := freshRecord(t, store, "llm_profiles", profileID)
	if !isEncryptedText(profile.GetString("api_key")) {
		t.Fatalf("api_key not sealed: %q", profile.GetString("api_key"))
	}
	if got, err := box.Open(profile.GetString("api_key"), llmAPIKeyAAD); err != nil || got != "sk-http-secret" {
		t.Fatalf("open api_key = %q, %v", got, err)
	}
	if got, err := box.Open(profile.GetString("proxy"), llmProxyAAD); err != nil || got != "http://user:pass@proxy.example:8080" {
		t.Fatalf("open proxy = %q, %v", got, err)
	}
	if got, err := box.Open(profile.GetString("custom_headers_enc"), llmCustomHeadersAAD); err != nil || got != `{"Authorization":"Bearer header-secret"}` {
		t.Fatalf("open custom_headers_enc = %q, %v", got, err)
	}

	mcpRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/mcp_servers/records", token, map[string]any{
		"name":      "http-mcp",
		"transport": "stdio",
		"command":   "npx",
		"env":       map[string]any{"TOKEN": "mcp-http-secret"},
	})
	requireStatus(t, mcpRec, http.StatusOK)
	mcpID, _ := decodeResponseMap(t, mcpRec)["id"].(string)
	mcp := freshRecord(t, store, "mcp_servers", mcpID)
	if got, err := openJSONSecret(box, rawJSONString(mcp.GetRaw("env")), mcpEnvAAD); err != nil || !strings.Contains(got, "mcp-http-secret") {
		t.Fatalf("open env = %q, %v", got, err)
	}

	channelRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/notification_channels/records", token, map[string]any{
		"name":   "http-channel",
		"kind":   "telegram",
		"config": map[string]any{"bot_token": "bot-http-secret", "chat_id": "42"},
	})
	requireStatus(t, channelRec, http.StatusOK)
	channelID, _ := decodeResponseMap(t, channelRec)["id"].(string)
	channel := freshRecord(t, store, "notification_channels", channelID)
	if got, err := openJSONSecret(box, rawJSONString(channel.GetRaw("config")), notificationConfigAAD); err != nil || !strings.Contains(got, "bot-http-secret") {
		t.Fatalf("open config = %q, %v", got, err)
	}

	bridgeRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/chat_bridges/records", token, map[string]any{
		"kind":          "telegram",
		"name":          "http-bridge",
		"enabled":       false,
		"bot_token_enc": "123:bridge-http-secret",
	})
	requireStatus(t, bridgeRec, http.StatusOK)
	bridgeID, _ := decodeResponseMap(t, bridgeRec)["id"].(string)
	bridge := freshRecord(t, store, "chat_bridges", bridgeID)
	if got, err := box.Open(bridge.GetString("bot_token_enc"), chatBridgeBotTokenAAD); err != nil || got != "123:bridge-http-secret" {
		t.Fatalf("open bot token = %q, %v", got, err)
	}

	credentialRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/task_credentials/records", token, map[string]any{
		"label":        "http credential",
		"username":     "http-user",
		"password_enc": "credential-http-secret",
	})
	requireStatus(t, credentialRec, http.StatusOK)
	credentialID, _ := decodeResponseMap(t, credentialRec)["id"].(string)
	credential := freshRecord(t, store, "task_credentials", credentialID)
	if got, err := box.Open(credential.GetString("password_enc"), taskCredentialPasswordAAD); err != nil || got != "credential-http-secret" {
		t.Fatalf("open password_enc = %q, %v", got, err)
	}

	toolRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/tools/records", superuserToken, map[string]any{
		"key":    "http_custom_tool",
		"kind":   "script",
		"exec":   map[string]any{"code": "print(1)"},
		"system": false,
	})
	requireStatus(t, toolRec, http.StatusOK)
	toolID, _ := decodeResponseMap(t, toolRec)["id"].(string)
	tool := freshRecord(t, store, "tools", toolID)
	if got, err := openJSONSecret(box, rawJSONString(tool.GetRaw("exec")), toolExecAAD); err != nil || !strings.Contains(got, "print(1)") {
		t.Fatalf("open exec = %q, %v", got, err)
	}

	rewriteRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/traffic_rewrite_rules/records", token, map[string]any{
		"name":         "http-rewrite",
		"enabled":      false,
		"priority":     1,
		"phase":        "request",
		"matchers_enc": `[{"type":"host","value":"example.com"}]`,
		"actions_enc":  `[{"type":"set_header","header":"X","value":"secret"}]`,
	})
	requireStatus(t, rewriteRec, http.StatusOK)
	rewriteID, _ := decodeResponseMap(t, rewriteRec)["id"].(string)
	rewrite := freshRecord(t, store, "traffic_rewrite_rules", rewriteID)
	if got, err := box.Open(rewrite.GetString("matchers_enc"), trafficRewriteMatchersAAD); err != nil || got == "" {
		t.Fatalf("open matchers_enc = %q, %v", got, err)
	}

	hookRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/traffic_tamper_hooks/records", superuserToken, map[string]any{
		"name":       "http-hook",
		"phase":      "request",
		"source_enc": "function onRequest() {}",
		"enabled":    false,
	})
	requireStatus(t, hookRec, http.StatusOK)
	hookID, _ := decodeResponseMap(t, hookRec)["id"].(string)
	hook := freshRecord(t, store, "traffic_tamper_hooks", hookID)
	if got, err := box.Open(hook.GetString("source_enc"), trafficTamperHookSourceAAD); err != nil || got != "function onRequest() {}" {
		t.Fatalf("open source_enc = %q, %v", got, err)
	}

	poolRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/proxy_pool/records", superuserToken, map[string]any{
		"label":       "http-pool",
		"address_enc": "http://user:pass@pool.example:8080",
		"enabled":     true,
	})
	requireStatus(t, poolRec, http.StatusOK)
	poolID, _ := decodeResponseMap(t, poolRec)["id"].(string)
	pool := freshRecord(t, store, "proxy_pool", poolID)
	if got, err := box.Open(pool.GetString("address_enc"), proxyPoolAddressAAD); err != nil || got != "http://user:pass@pool.example:8080" {
		t.Fatalf("open address_enc = %q, %v", got, err)
	}

	forgedCases := []struct {
		name   string
		method string
		path   string
		body   map[string]any
		token  string
	}{
		{
			name:   "llm api key",
			method: http.MethodPatch,
			path:   "/api/collections/llm_profiles/records/" + profileID,
			body:   map[string]any{"api_key": "enc:v1:forged-ciphertext"},
		},
		{
			name:   "mcp env",
			method: http.MethodPatch,
			path:   "/api/collections/mcp_servers/records/" + mcpID,
			body:   map[string]any{"env": map[string]any{"TOKEN": "enc:v1:forged-ciphertext"}},
		},
		{
			name:   "notification config",
			method: http.MethodPatch,
			path:   "/api/collections/notification_channels/records/" + channelID,
			body:   map[string]any{"config": map[string]any{"bot_token": "enc:v1:forged-ciphertext", "chat_id": "42"}},
		},
		{
			name:   "tool exec",
			method: http.MethodPatch,
			path:   "/api/collections/tools/records/" + toolID,
			body:   map[string]any{"exec": map[string]any{"code": "enc:v1:forged-ciphertext"}},
			token:  superuserToken,
		},
	}
	for _, testCase := range forgedCases {
		t.Run(testCase.name, func(t *testing.T) {
			requestToken := token
			if testCase.token != "" {
				requestToken = testCase.token
			}
			recorder := serveRecordRequest(t, mux, testCase.method, testCase.path, requestToken, testCase.body)
			requireStatus(t, recorder, http.StatusBadRequest)
		})
	}
}

func TestSecretJSONSubkeyMergeChatBridgeAndInterceptValidation(t *testing.T) {
	store, mux, token := newOperatorHTTPTest(t)
	mcpRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/mcp_servers/records", token, map[string]any{
		"name":      "merge-mcp",
		"transport": "stdio",
		"command":   "npx",
		"env":       map[string]any{"TOKEN": "stored-token", "LOG": "debug"},
	})
	requireStatus(t, mcpRec, http.StatusOK)
	mcpID, _ := decodeResponseMap(t, mcpRec)["id"].(string)
	patchRec := serveRecordRequest(t, mux, http.MethodPatch, "/api/collections/mcp_servers/records/"+mcpID, token, map[string]any{
		"env": map[string]any{
			"TOKEN": notify.MaskedValue("stored-token"),
			"NEW":   "value",
		},
	})
	requireStatus(t, patchRec, http.StatusOK)
	mcp := freshRecord(t, store, "mcp_servers", mcpID)
	envRaw, err := openJSONSecret(store.currentSecretBox(), rawJSONString(mcp.GetRaw("env")), mcpEnvAAD)
	if err != nil {
		t.Fatalf("open merged env: %v", err)
	}
	var env map[string]string
	if err := json.Unmarshal([]byte(envRaw), &env); err != nil {
		t.Fatalf("decode merged env %q: %v", envRaw, err)
	}
	if env["TOKEN"] != "stored-token" || env["LOG"] != "debug" || env["NEW"] != "value" {
		t.Fatalf("merged env = %v", env)
	}

	channelRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/notification_channels/records", token, map[string]any{
		"name":   "merge-channel",
		"kind":   "telegram",
		"config": map[string]any{"bot_token": "stored-bot-token", "chat_id": "100"},
	})
	requireStatus(t, channelRec, http.StatusOK)
	channelID, _ := decodeResponseMap(t, channelRec)["id"].(string)
	channelPatch := serveRecordRequest(t, mux, http.MethodPatch, "/api/collections/notification_channels/records/"+channelID, token, map[string]any{
		"config": map[string]any{"chat_id": "200"},
	})
	requireStatus(t, channelPatch, http.StatusOK)
	channel := freshRecord(t, store, "notification_channels", channelID)
	configRaw, err := openJSONSecret(store.currentSecretBox(), rawJSONString(channel.GetRaw("config")), notificationConfigAAD)
	if err != nil {
		t.Fatalf("open merged config: %v", err)
	}
	var channelConfig map[string]any
	if err := json.Unmarshal([]byte(configRaw), &channelConfig); err != nil {
		t.Fatalf("decode merged config: %v", err)
	}
	if channelConfig["bot_token"] != "stored-bot-token" || channelConfig["chat_id"] != "200" {
		t.Fatalf("merged config = %v", channelConfig)
	}

	bridgeRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/chat_bridges/records", token, map[string]any{
		"kind":          "telegram",
		"name":          "versioned-bridge",
		"enabled":       false,
		"bot_token_enc": "123:versioned-token",
	})
	requireStatus(t, bridgeRec, http.StatusOK)
	bridgeID, _ := decodeResponseMap(t, bridgeRec)["id"].(string)
	if got := freshRecord(t, store, "chat_bridges", bridgeID).GetInt("config_version"); got != 1 {
		t.Fatalf("created config_version = %d, want 1", got)
	}
	bridgePatch := serveRecordRequest(t, mux, http.MethodPatch, "/api/collections/chat_bridges/records/"+bridgeID, token, map[string]any{
		"name": "versioned-bridge-renamed",
	})
	requireStatus(t, bridgePatch, http.StatusOK)
	bridge := freshRecord(t, store, "chat_bridges", bridgeID)
	if bridge.GetInt("config_version") != 2 {
		t.Fatalf("updated config_version = %d, want 2", bridge.GetInt("config_version"))
	}
	if got, err := store.currentSecretBox().Open(bridge.GetString("bot_token_enc"), chatBridgeBotTokenAAD); err != nil || got != "123:versioned-token" {
		t.Fatalf("bridge token after rename = %q, %v", got, err)
	}

	badIntercept := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/intercept_rules/records", token, map[string]any{
		"name":       "argv-python",
		"match_type": "argv",
		"action":     "allow",
		"pattern":    "python3 -c print(1)",
	})
	requireStatus(t, badIntercept, http.StatusBadRequest)
	goodIntercept := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/intercept_rules/records", token, map[string]any{
		"name":       "argv-curl",
		"match_type": "argv",
		"action":     "allow",
		"pattern":    "curl -s",
	})
	requireStatus(t, goodIntercept, http.StatusOK)
}

func TestSecretImmutableBuiltinAndProvenanceChecks(t *testing.T) {
	store, mux, token := newOperatorHTTPTest(t)
	superuserToken := newSuperuserToken(t, store)

	builtinAgent, err := store.FindFirstRecordByData("agents", "key", "planner")
	if err != nil {
		t.Fatalf("find builtin agent: %v", err)
	}
	renameBuiltin := serveRecordRequest(t, mux, http.MethodPatch, "/api/collections/agents/records/"+builtinAgent.Id, token, map[string]any{
		"name": "renamed-builtin",
	})
	requireStatus(t, renameBuiltin, http.StatusBadRequest)
	deleteBuiltin := serveRecordRequest(t, mux, http.MethodDelete, "/api/collections/agents/records/"+builtinAgent.Id, token, nil)
	requireStatus(t, deleteBuiltin, http.StatusBadRequest)

	createBuiltinRule := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/asset_intercept_rules/records", token, map[string]any{
		"enabled": true,
		"kind":    "fuzzy_domain",
		"pattern": ".test",
		"note":    "forged builtin",
		"builtin": true,
	})
	requireStatus(t, createBuiltinRule, http.StatusBadRequest)
	builtinAssetRule, err := store.FindFirstRecordByData("asset_intercept_rules", "builtin", true)
	if err != nil {
		t.Fatalf("find builtin asset rule: %v", err)
	}
	flipBuiltin := serveRecordRequest(t, mux, http.MethodPatch, "/api/collections/asset_intercept_rules/records/"+builtinAssetRule.Id, token, map[string]any{
		"builtin": false,
	})
	requireStatus(t, flipBuiltin, http.StatusBadRequest)

	systemTool := saveTestRecord(t, store, "tools", map[string]any{
		"key":    "system_tool",
		"kind":   "builtin",
		"system": true,
		"exec":   `{}`,
	})
	deleteSystemTool := serveRecordRequest(t, mux, http.MethodDelete, "/api/collections/tools/records/"+systemTool.Id, superuserToken, nil)
	requireStatus(t, deleteSystemTool, http.StatusBadRequest)
	createSystemTool := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/tools/records", superuserToken, map[string]any{
		"key":    "new_system_tool",
		"kind":   "builtin",
		"system": true,
		"exec":   `{}`,
	})
	requireStatus(t, createSystemTool, http.StatusBadRequest)

	exploration := saveTestRecord(t, store, "explorations", map[string]any{"description": "provenance test"})
	node := saveTestRecord(t, store, "exploration_nodes", map[string]any{
		"exploration_id":            exploration.Id,
		"kind":                      "fact",
		"state":                     "confirmed",
		"origin":                    "worker",
		"source":                    "inference",
		"provenance_tool_result_id": "",
		"verified":                  false,
	})
	changeProvenance := serveRecordRequest(t, mux, http.MethodPatch, "/api/collections/exploration_nodes/records/"+node.Id, superuserToken, map[string]any{
		"source": "operator",
	})
	requireStatus(t, changeProvenance, http.StatusBadRequest)
}

func TestSSRFGuardsOnLLMAndMCPRecords(t *testing.T) {
	t.Setenv("IMTREX_LLM_PRIVATE_ENDPOINTS", "")
	t.Setenv("IMTREX_MCP_ALLOW_LOCAL", "")
	t.Setenv("IMTREX_SANDBOX", "off")
	_, mux, token := newOperatorHTTPTest(t)

	blockedLLM := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/llm_profiles/records", token, map[string]any{
		"name":     "ssrf-profile",
		"format":   "openai",
		"base_url": "http://127.0.0.1:8080/v1",
		"model":    "test-model",
		"api_key":  "sk-test",
	})
	requireStatus(t, blockedLLM, http.StatusBadRequest)
	blockedProxy := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/llm_profiles/records", token, map[string]any{
		"name":     "ssrf-proxy-profile",
		"format":   "openai",
		"base_url": "https://93.184.216.34/v1",
		"proxy":    "http://169.254.169.254:8080",
		"model":    "test-model",
		"api_key":  "sk-test",
	})
	requireStatus(t, blockedProxy, http.StatusBadRequest)
	blockedMCP := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/mcp_servers/records", token, map[string]any{
		"name":      "ssrf-mcp",
		"transport": "http",
		"url":       "http://127.0.0.1:8080/mcp",
	})
	requireStatus(t, blockedMCP, http.StatusBadRequest)
	allowedMCP := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/mcp_servers/records", token, map[string]any{
		"name":      "public-mcp",
		"transport": "http",
		"url":       "https://93.184.216.34/mcp",
	})
	requireStatus(t, allowedMCP, http.StatusOK)

	t.Setenv("IMTREX_SANDBOX", "required")
	blockedStdio := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/mcp_servers/records", token, map[string]any{
		"name":      "stdio-mcp",
		"transport": "stdio",
		"command":   "npx",
	})
	requireStatus(t, blockedStdio, http.StatusBadRequest)
}

func TestExfilBlocksOriginAndProxyChangeReusingStoredSecrets(t *testing.T) {
	store, mux, token := newOperatorHTTPTest(t)
	profileRec := serveRecordRequest(t, mux, http.MethodPost, "/api/collections/llm_profiles/records", token, map[string]any{
		"name":               "exfil-profile",
		"format":             "openai",
		"base_url":           "https://api.example.com/v1",
		"model":              "test-model",
		"api_key":            "sk-stored-secret",
		"proxy":              "http://user:pass@proxy.example:8080",
		"custom_headers_enc": `{"Authorization":"Bearer stored-header"}`,
	})
	requireStatus(t, profileRec, http.StatusOK)
	profileID, _ := decodeResponseMap(t, profileRec)["id"].(string)
	path := "/api/collections/llm_profiles/records/" + profileID

	originChange := serveRecordRequest(t, mux, http.MethodPatch, path, token, map[string]any{
		"base_url": "https://attacker.example/v1",
	})
	requireStatus(t, originChange, http.StatusBadRequest)
	proxyChange := serveRecordRequest(t, mux, http.MethodPatch, path, token, map[string]any{
		"proxy": "http://attacker.example:8080",
	})
	requireStatus(t, proxyChange, http.StatusBadRequest)
	originWithNewKeyOnly := serveRecordRequest(t, mux, http.MethodPatch, path, token, map[string]any{
		"base_url": "https://attacker.example/v1",
		"api_key":  "sk-new-key",
	})
	requireStatus(t, originWithNewKeyOnly, http.StatusBadRequest)
	sameOriginPath := serveRecordRequest(t, mux, http.MethodPatch, path, token, map[string]any{
		"base_url": "https://api.example.com/v2",
	})
	requireStatus(t, sameOriginPath, http.StatusOK)
	originWithNewSecrets := serveRecordRequest(t, mux, http.MethodPatch, path, token, map[string]any{
		"base_url":           "https://attacker.example/v1",
		"api_key":            "sk-new-key",
		"custom_headers_enc": map[string]any{"Authorization": "Bearer new-header"},
	})
	requireStatus(t, originWithNewSecrets, http.StatusOK)
	profile := freshRecord(t, store, "llm_profiles", profileID)
	if g := profile.GetString("base_url"); g != "https://attacker.example/v1" {
		t.Fatalf("base_url = %q", g)
	}
	if got, err := store.currentSecretBox().Open(profile.GetString("api_key"), llmAPIKeyAAD); err != nil || got != "sk-new-key" {
		t.Fatalf("new api_key = %q, %v", got, err)
	}
}

func TestFilterOracleBlocksHiddenSecretQueries(t *testing.T) {
	store, mux, token := newOperatorHTTPTest(t)
	profile := saveTestRecord(t, store, "llm_profiles", map[string]any{
		"name":    "oracle-profile",
		"format":  "openai",
		"model":   "test-model",
		"api_key": "sk-oracle-secret",
	})
	pool := saveTestRecord(t, store, "proxy_pool", map[string]any{
		"label":        "oracle-pool",
		"address_enc":  "http://user:pass@pool.example:8080",
		"address_hmac": "deadbeef",
	})
	cases := []struct {
		name   string
		path   string
		leaked string
	}{
		{
			name:   "api_key filter",
			path:   "/api/collections/llm_profiles/records?filter=" + "(api_key~%22enc%22)",
			leaked: profile.GetString("api_key"),
		},
		{
			name:   "address_hmac filter",
			path:   "/api/collections/proxy_pool/records?filter=" + "(address_hmac~%22dead%22)",
			leaked: pool.GetString("address_hmac"),
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := serveRecordRequest(t, mux, http.MethodGet, testCase.path, token, nil)
			requireStatus(t, recorder, http.StatusBadRequest)
			if strings.Contains(recorder.Body.String(), "enc:v1:") || (testCase.leaked != "" && strings.Contains(recorder.Body.String(), testCase.leaked)) {
				t.Fatalf("filter oracle leaked secret ciphertext: %s", recorder.Body.String())
			}
		})
	}
	getProfile := serveRecordRequest(t, mux, http.MethodGet, "/api/collections/llm_profiles/records/"+profile.Id, token, nil)
	requireStatus(t, getProfile, http.StatusOK)
	body := getProfile.Body.String()
	if strings.Contains(body, "enc:v1:") || strings.Contains(body, "sk-oracle-secret") {
		t.Fatalf("record response leaked secret column: %s", body)
	}
}

func TestEnrichMasksOperatorAndSkipsSuperuser(t *testing.T) {
	store, mux, token := newOperatorHTTPTest(t)
	superuserToken := newSuperuserToken(t, store)
	profile := saveTestRecord(t, store, "llm_profiles", map[string]any{
		"name":               "enrich-profile",
		"format":             "openai",
		"base_url":           "https://api.example.com/v1",
		"model":              "test-model",
		"api_key":            "sk-enrich-secret",
		"proxy":              "http://alice:proxy-secret@proxy.example:8080",
		"custom_headers_enc": `{"Authorization":"Bearer header-secret"}`,
	})
	pool := saveTestRecord(t, store, "proxy_pool", map[string]any{
		"label":       "enrich-pool",
		"address_enc": "http://user:pass@pool.example:8080",
	})

	operatorRec := serveRecordRequest(t, mux, http.MethodGet, "/api/collections/llm_profiles/records/"+profile.Id, token, nil)
	requireStatus(t, operatorRec, http.StatusOK)
	operatorBody := decodeResponseMap(t, operatorRec)
	for _, hidden := range []string{"api_key", "proxy", "custom_headers_enc"} {
		if _, exists := operatorBody[hidden]; exists {
			t.Fatalf("operator response exposed hidden schema field %s: %v", hidden, operatorBody)
		}
	}
	if masked, _ := operatorBody["api_key_masked"].(string); !strings.HasPrefix(masked, notify.MaskedPrefix) {
		t.Fatalf("api_key_masked = %v", operatorBody["api_key_masked"])
	}
	if masked, _ := operatorBody["proxy_masked"].(string); masked != "http://alice:***@proxy.example:8080" {
		t.Fatalf("proxy_masked = %q", masked)
	}
	headers, _ := operatorBody["custom_headers"].(map[string]any)
	if headers["Authorization"] != notify.MaskedValue("Bearer header-secret") {
		t.Fatalf("custom_headers = %v", headers)
	}
	if strings.Contains(operatorRec.Body.String(), "enc:v1:") {
		t.Fatalf("operator response leaked ciphertext: %s", operatorRec.Body.String())
	}

	superuserRec := serveRecordRequest(t, mux, http.MethodGet, "/api/collections/llm_profiles/records/"+profile.Id, superuserToken, nil)
	requireStatus(t, superuserRec, http.StatusOK)
	superuserBody := decodeResponseMap(t, superuserRec)
	if _, exists := superuserBody["api_key_masked"]; exists {
		t.Fatalf("superuser Admin UI response was mutated with custom fields: %v", superuserBody)
	}
	if superuserBody["api_key"] != profile.GetString("api_key") {
		t.Fatalf("superuser api_key = %v, want stored value %q", superuserBody["api_key"], profile.GetString("api_key"))
	}

	operatorPool := serveRecordRequest(t, mux, http.MethodGet, "/api/collections/proxy_pool/records/"+pool.Id, token, nil)
	requireStatus(t, operatorPool, http.StatusOK)
	poolBody := decodeResponseMap(t, operatorPool)
	if _, exists := poolBody["address_enc"]; exists {
		t.Fatal("operator response exposed address_enc")
	}
	if _, exists := poolBody["address_hmac"]; exists {
		t.Fatal("operator response exposed address_hmac")
	}
	if poolBody["address"] != "**masked**" || poolBody["address_set"] != true {
		t.Fatalf("proxy_pool enrich fields = %v", poolBody)
	}
}
