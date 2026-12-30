package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/llm"
	"github.com/RabbITCybErSeC/IMTREX/llmrec"
	"github.com/RabbITCybErSeC/IMTREX/notify"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

type llmService struct {
	server *Server
}

// llmProfileServiceDTO augments the shared profile DTO with fields owned by the
// LLM service (masked custom headers and User-Agent) without changing dto.go.
type llmProfileServiceDTO struct {
	LLMProfileDTO
	CustomHeaders        map[string]string `json:"custom_headers,omitempty"`
	UserAgent            string            `json:"user_agent,omitempty"`
	InputPricePer1M      *float64          `json:"input_price_per_1m"`
	OutputPricePer1M     *float64          `json:"output_price_per_1m"`
	CacheReadPricePer1M  *float64          `json:"cache_read_price_per_1m"`
	CacheWritePricePer1M *float64          `json:"cache_write_price_per_1m"`
}

var _ api.LLMService = (*llmService)(nil)

func newLLMService(server *Server) *llmService {
	return &llmService{server: server}
}

func validateLLMCustomHeaders(headers map[string]string) (map[string]string, error) {
	cleaned, err := agent.ValidateCustomHeaders(agent.HeaderConfig(headers))
	if err != nil {
		return nil, err
	}
	if cleaned == nil {
		return nil, nil
	}
	return map[string]string(cleaned), nil
}

func maskLLMCustomHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	masked := make(map[string]string, len(headers))
	for name, value := range headers {
		if value == "" {
			masked[name] = ""
			continue
		}
		masked[name] = notify.MaskedValue(value)
	}
	return masked
}

func headerConfigMap(value any) map[string]string {
	switch headers := value.(type) {
	case agent.HeaderConfig:
		return map[string]string(headers)
	case map[string]string:
		return headers
	default:
		return nil
	}
}

func mergeLLMCustomHeaders(stored, incoming map[string]string) map[string]string {
	if len(incoming) == 0 {
		return nil
	}
	storedByLowerName := make(map[string]string, len(stored))
	for name, value := range stored {
		storedByLowerName[strings.ToLower(name)] = value
	}
	merged := make(map[string]string, len(incoming))
	for name, value := range incoming {
		if notify.IsMasked(value) {
			original, exists := stored[name]
			if !exists {
				original, exists = storedByLowerName[strings.ToLower(name)]
			}
			if exists {
				merged[name] = original
			}
			continue
		}
		merged[name] = value
	}
	if len(merged) == 0 {
		return nil
	}
	return merged
}

func llmProfileServiceDTOFor(profile *db.LLMProfile) llmProfileServiceDTO {
	return llmProfileServiceDTO{
		LLMProfileDTO:        llmProfileDTO(profile),
		CustomHeaders:        maskLLMCustomHeaders(profile.CustomHeaders),
		UserAgent:            profile.UserAgent,
		InputPricePer1M:      profile.InputPricePer1M,
		OutputPricePer1M:     profile.OutputPricePer1M,
		CacheReadPricePer1M:  profile.CacheReadPricePer1M,
		CacheWritePricePer1M: profile.CacheWritePricePer1M,
	}
}

func (service *llmService) CheckReady() error {
	_, err := service.server.requirePG()
	return err
}

func (service *llmService) GetConfig() map[string]any {
	server := service.server
	server.cfgMu.Lock()
	defer server.cfgMu.Unlock()
	cfg := server.llmCfg
	return map[string]any{
		"configured":       server.llmOn,
		"provider":         cfg.Provider(),
		"model":            cfg.Model,
		"base_url":         cfg.BaseURL,
		"proxy":            maskProxyURL(cfg.Proxy),
		"key_set":          cfg.APIKey != "",
		"rate_per_second":  cfg.RatePerSecond,
		"rate_per_minute":  cfg.RatePerMinute,
		"context_window_k": cfg.ContextWindowK,
		"thinking_type":    cfg.ThinkingType,
		"reasoning_effort": cfg.ReasoningEffort,
	}
}

func (service *llmService) SetConfig(request api.LLMConfigRequest) (map[string]any, error) {
	server := service.server
	cfg := agent.ConfigFrom(request.Provider, request.Model, request.BaseURL, request.APIKey, request.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = request.RatePerSecond, request.RatePerMinute
	cfg.ThinkingType = request.ThinkingType
	cfg.ReasoningEffort = request.ReasoningEffort
	if request.ContextWindowK > 0 {
		cfg.ContextWindowK = min(request.ContextWindowK, 1000)
	}
	server.cfgMu.Lock()
	existingAPIKey, existingBaseURL, existingProxy := server.llmCfg.APIKey, server.llmCfg.BaseURL, server.llmCfg.Proxy
	existingHeaders, existingUserAgent := server.llmCfg.CustomHeaders, server.llmCfg.UserAgent
	server.cfgMu.Unlock()

	headers, err := validateLLMCustomHeaders(request.CustomHeaders)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid custom_headers: " + err.Error(), Cause: err}
	}
	existingHeadersMap := headerConfigMap(existingHeaders)
	resolvedHeaders := existingHeadersMap
	if request.CustomHeaders != nil {
		resolvedHeaders = mergeLLMCustomHeaders(existingHeadersMap, headers)
	}
	rawUserAgent := request.UserAgent
	if strings.TrimSpace(rawUserAgent) == "" {
		rawUserAgent = existingUserAgent
	}
	userAgent, err := agent.ValidateUserAgent(rawUserAgent)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	cfg.CustomHeaders = agent.HeaderConfig(resolvedHeaders)
	cfg.UserAgent = userAgent

	keyless := cfg.Format == agent.ProviderFormatOllama || cfg.Format == agent.ProviderFormatBedrockGateway
	keepStoredKey := strings.TrimSpace(cfg.APIKey) == "" || notify.IsMasked(cfg.APIKey)
	if keyless {
		if cfg.Format == agent.ProviderFormatOllama || keepStoredKey {
			cfg.APIKey = ""
		}
		keepStoredKey = false
	} else if keepStoredKey {
		cfg.APIKey = existingAPIKey
	}
	if cfg.Proxy != "" && isMaskedProxyURL(cfg.Proxy) && cfg.Proxy == maskProxyURL(existingProxy) {
		cfg.Proxy = existingProxy
	}
	if cfg.APIKey == "" && !keyless {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "api_key required"}
	}
	if keepStoredKey && existingAPIKey != "" {
		if !sameLLMOrigin(existingBaseURL, cfg.BaseURL) {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot change base_url origin while reusing a stored API key"}
		}
		if strings.TrimSpace(cfg.Proxy) != strings.TrimSpace(existingProxy) {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot change proxy while reusing a stored API key"}
		}
	}
	if err := validateLLMEgressURL(context.Background(), cfg.BaseURL, false); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid base_url: " + err.Error(), Cause: err}
	}
	if err := validateLLMEgressURL(context.Background(), cfg.Proxy, true); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid proxy: " + err.Error(), Cause: err}
	}
	if _, err := cfg.NewProvider(); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "provider init failed: " + err.Error(), Cause: err}
	}
	if err := server.saveLLMConfig(cfg); err != nil {
		return nil, &api.ServiceError{Message: "persist provider failed: " + err.Error(), Cause: err}
	}
	server.invalidateProfileAgents()
	if _, ok := server.loadLLMConfig(); !ok && !keyless {
		return nil, &api.ServiceError{Message: "saved provider is unavailable"}
	}
	if err := server.applyLLM(cfg); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "provider init failed: " + err.Error(), Cause: err}
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	return service.GetConfig(), nil
}

func (service *llmService) TestConnection(ctx context.Context, request api.LLMTestRequest) (map[string]any, error) {
	server := service.server

	var storedProfile *db.LLMProfile
	if request.ProfileID != nil && server.m != nil && server.m.pg != nil {
		if profile, err := server.m.pg.ProfileByID(*request.ProfileID); err == nil && profile != nil {
			storedProfile = profile
		}
	}

	provider := strings.TrimSpace(request.Provider)
	model := strings.TrimSpace(request.Model)
	baseURL := strings.TrimSpace(request.BaseURL)
	proxy := strings.TrimSpace(request.Proxy)
	thinkingType := request.ThinkingType
	reasoningEffort := request.ReasoningEffort
	sessionHeaderKey := request.SessionHeaderKey
	maxTokensField := strings.TrimSpace(request.MaxTokensField)
	if storedProfile != nil {
		if provider == "" {
			provider = storedProfile.Format
		}
		if model == "" {
			model = storedProfile.Model
		}
		if baseURL == "" {
			baseURL = storedProfile.BaseURL
		}
		if proxy == "" {
			proxy = storedProfile.Proxy
		}
		if thinkingType == "" {
			thinkingType = storedProfile.ThinkingType
		}
		if reasoningEffort == "" {
			reasoningEffort = storedProfile.ReasoningEffort
		}
		if sessionHeaderKey == "" {
			sessionHeaderKey = storedProfile.SessionHeaderKey
		}
		if maxTokensField == "" {
			maxTokensField = storedProfile.MaxTokensField
		}
	}

	cfg := agent.ConfigFrom(provider, model, baseURL, request.APIKey, proxy)
	// Match production thinking, streaming, and session-header settings, but not retries.
	cfg.ThinkingType = thinkingType
	cfg.ReasoningEffort = reasoningEffort
	if request.Streaming != nil {
		cfg.Stream = *request.Streaming
	}
	cfg.SessionHeaderKey = sessionHeaderKey
	cfg.MaxTokensField = maxTokensField

	usingStoredKey := strings.TrimSpace(request.APIKey) == "" || notify.IsMasked(request.APIKey)
	if usingStoredKey {
		cfg.APIKey = ""
	}
	var storedBaseURL, storedProxy string
	if storedProfile != nil {
		storedBaseURL = agent.ConfigFrom(provider, "", storedProfile.BaseURL, "", "").BaseURL
		storedProxy = strings.TrimSpace(storedProfile.Proxy)
		if usingStoredKey {
			cfg.APIKey = storedProfile.APIKey
		}
	}
	allowKeyless := cfg.Format == agent.ProviderFormatOllama || cfg.Format == agent.ProviderFormatBedrockGateway
	if usingStoredKey && cfg.APIKey == "" && !allowKeyless {
		server.cfgMu.Lock()
		cfg.APIKey = server.llmCfg.APIKey
		storedBaseURL = server.llmCfg.BaseURL
		storedProxy = strings.TrimSpace(server.llmCfg.Proxy)
		server.cfgMu.Unlock()
	}
	if cfg.APIKey == "" && !allowKeyless {
		return map[string]any{"ok": false, "error": "no API key was provided"}, nil
	}

	headers, err := validateLLMCustomHeaders(request.CustomHeaders)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid custom_headers: " + err.Error(), Cause: err}
	}
	var storedHeaders map[string]string
	if storedProfile != nil {
		storedHeaders = storedProfile.CustomHeaders
	}
	var resolvedHeaders map[string]string
	if request.CustomHeaders == nil {
		resolvedHeaders = storedHeaders
	} else {
		resolvedHeaders = mergeLLMCustomHeaders(storedHeaders, headers)
	}
	cfg.CustomHeaders = agent.HeaderConfig(resolvedHeaders)

	rawUserAgent := request.UserAgent
	if strings.TrimSpace(rawUserAgent) == "" && storedProfile != nil {
		rawUserAgent = storedProfile.UserAgent
	}
	userAgent, err := agent.ValidateUserAgent(rawUserAgent)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	cfg.UserAgent = userAgent

	if cfg.Proxy != "" && isMaskedProxyURL(cfg.Proxy) && cfg.Proxy == maskProxyURL(storedProxy) {
		cfg.Proxy = storedProxy
	}
	if usingStoredKey && cfg.APIKey != "" {
		if !sameLLMOrigin(cfg.BaseURL, storedBaseURL) || (cfg.Proxy != "" && cfg.Proxy != storedProxy) {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot override base_url or proxy when reusing a stored API key"}
		}
	}
	if err := validateLLMEgressURL(ctx, cfg.BaseURL, false); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid base_url: " + err.Error(), Cause: err}
	}
	if err := validateLLMEgressURL(ctx, cfg.Proxy, true); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid proxy: " + err.Error(), Cause: err}
	}
	latency, reply, err := agent.TestConnection(ctx, cfg)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}, nil
	}
	return map[string]any{
		"ok": true, "latency_ms": latency.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
	}, nil
}

func (service *llmService) ListModels(ctx context.Context, request api.LLMModelsRequest) (map[string]any, error) {
	server := service.server
	provider := strings.ToLower(strings.TrimSpace(request.Provider))
	baseURL := strings.TrimSpace(request.BaseURL)
	proxyRaw := strings.TrimSpace(request.Proxy)
	apiKey := strings.TrimSpace(request.APIKey)
	usingStoredKey := apiKey == "" || notify.IsMasked(apiKey)
	if usingStoredKey {
		apiKey = ""
	}

	var storedHeaders map[string]string
	var storedUserAgent string
	// Keep stored credentials bound to their profile's destination and proxy.
	if request.ProfileID != nil && server.m != nil && server.m.pg != nil {
		if profile, err := server.m.pg.ProfileByID(*request.ProfileID); err == nil && profile != nil {
			storedBase := strings.TrimSpace(profile.BaseURL)
			if baseURL == "" {
				baseURL = storedBase
			}
			if baseURL == "" || sameLLMOrigin(baseURL, storedBase) {
				storedProxy := strings.TrimSpace(profile.Proxy)
				if proxyRaw == "" || proxyMatchesRedacted(proxyRaw, storedProxy) {
					proxyRaw = storedProxy
				} else if proxyRaw != storedProxy && usingStoredKey {
					return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot override proxy when using a stored profile API key"}
				}
				if usingStoredKey {
					apiKey = profile.APIKey
				}
				storedHeaders = profile.CustomHeaders
				storedUserAgent = profile.UserAgent
			} else if usingStoredKey {
				return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot override base_url when using a stored profile API key"}
			}
		}
	}
	if provider == "" {
		provider = string(agent.ProviderFormatAnthropic)
	}
	allowKeyless := provider == string(agent.ProviderFormatOllama) || provider == string(agent.ProviderFormatBedrockGateway)
	if apiKey == "" && !allowKeyless {
		return map[string]any{"ok": false, "error": "no API key was provided"}, nil
	}
	if provider == string(agent.ProviderFormatOllama) {
		baseURL = agent.NormalizeProviderBaseURL(provider, baseURL)
	}

	headers, err := validateLLMCustomHeaders(request.CustomHeaders)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid custom_headers: " + err.Error(), Cause: err}
	}
	var resolvedHeaders map[string]string
	if request.CustomHeaders == nil {
		resolvedHeaders = storedHeaders
	} else {
		resolvedHeaders = mergeLLMCustomHeaders(storedHeaders, headers)
	}
	rawUserAgent := request.UserAgent
	if strings.TrimSpace(rawUserAgent) == "" {
		rawUserAgent = storedUserAgent
	}
	userAgent, err := agent.ValidateUserAgent(rawUserAgent)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}

	type candidate struct {
		url    string
		header http.Header
	}
	applyHeaders := func(header http.Header) {
		for name, value := range resolvedHeaders {
			header.Set(name, value)
		}
		if userAgent != "" {
			header.Set("User-Agent", userAgent)
		}
	}
	bearerHeader := http.Header{}
	if apiKey != "" {
		bearerHeader.Set("Authorization", "Bearer "+apiKey)
	}
	applyHeaders(bearerHeader)
	anthropicHeader := http.Header{}
	if apiKey != "" {
		anthropicHeader.Set("x-api-key", apiKey)
	}
	anthropicHeader.Set("anthropic-version", "2023-06-01")
	applyHeaders(anthropicHeader)
	var candidates []candidate
	switch provider {
	case string(agent.ProviderFormatOpenAI), string(agent.ProviderFormatOpenAIResponses), string(agent.ProviderFormatOllama), string(agent.ProviderFormatBedrockGateway):
		if baseURL == "" {
			if provider == string(agent.ProviderFormatOllama) {
				baseURL = agent.NormalizeProviderBaseURL(provider, "")
			} else {
				baseURL = "https://api.openai.com/v1"
			}
		}
		root := agent.NormalizeProviderBaseURL(provider, baseURL)
		candidates = append(candidates, candidate{root + "/models", bearerHeader})
	default:
		if baseURL == "" {
			baseURL = "https://api.anthropic.com"
		}
		base := agent.NormalizeProviderBaseURL(string(agent.ProviderFormatAnthropic), baseURL)
		candidates = append(candidates, candidate{base + "/v1/models", anthropicHeader})
		// Some Anthropic-compatible gateways list models only on their OpenAI paths.
		if root := strings.TrimRight(strings.TrimSuffix(base, "/anthropic"), "/"); root != base {
			candidates = append(candidates, candidate{root + "/models", bearerHeader}, candidate{root + "/v1/models", bearerHeader})
		}
	}
	for _, endpoint := range candidates {
		if err := validateLLMEgressURL(ctx, endpoint.url, false); err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid base_url: only public http/https URLs are allowed: " + err.Error(), Cause: err}
		}
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
			Control: llmDialControl(baseURL, proxyRaw),
		}).DialContext,
	}
	if proxyRaw != "" {
		if err := validateLLMEgressURL(ctx, proxyRaw, true); err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid proxy: " + err.Error(), Cause: err}
		}
		proxyURL, err := url.Parse(proxyRaw)
		if err != nil || proxyURL.Host == "" {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid proxy URL", Cause: err}
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       30 * time.Second,
		CheckRedirect: CheckSameOriginRedirect,
	}

	var lastError string
	emptyOK := false
	for _, endpoint := range candidates {
		httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.url, nil)
		if err != nil {
			lastError = "failed to build the request: " + notify.OneLine(err.Error(), 200)
			continue
		}
		httpRequest.Header = endpoint.header.Clone()
		response, err := client.Do(httpRequest)
		if err != nil {
			lastError = "the request failed: " + notify.OneLine(err.Error(), 200)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4<<20))
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			lastError = fmt.Sprintf("the API returned %d", response.StatusCode)
			if snippet := notify.OneLine(string(body), 160); snippet != "" {
				lastError += ": " + snippet
			}
			continue
		}
		var parsed struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			lastError = "failed to parse the response: " + err.Error()
			continue
		}
		models := make([]string, 0, len(parsed.Data))
		for _, model := range parsed.Data {
			if model.ID != "" {
				models = append(models, model.ID)
			}
		}
		if len(models) > 0 {
			return map[string]any{"ok": true, "models": models}, nil
		}
		emptyOK = true // The fallback may still return model IDs.
	}
	if emptyOK {
		return map[string]any{"ok": true, "models": []string{}}, nil
	}
	if lastError == "" {
		lastError = "no model list was obtained"
	}
	return map[string]any{"ok": false, "error": lastError}, nil
}

func (service *llmService) ListProfiles() (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	profiles, err := pg.ListProfiles()
	if err != nil {
		return nil, &api.ServiceError{Message: err.Error(), Cause: err}
	}
	profilesDTO := make([]llmProfileServiceDTO, 0, len(profiles))
	for _, profile := range profiles {
		profilesDTO = append(profilesDTO, llmProfileServiceDTOFor(profile))
	}
	return map[string]any{"profiles": profilesDTO}, nil
}

func (service *llmService) SaveProfile(request api.LLMProfileRequest) (int64, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return 0, err
	}
	var existing *db.LLMProfile
	if request.ID > 0 {
		existing, err = pg.ProfileByID(request.ID)
		if err != nil {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot verify the stored profile", Cause: err}
		}
	}

	headers, err := validateLLMCustomHeaders(request.CustomHeaders)
	if err != nil {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid custom_headers: " + err.Error(), Cause: err}
	}
	if request.CustomHeaders == nil {
		if existing != nil {
			headers = existing.CustomHeaders
		}
	} else if existing != nil {
		headers = mergeLLMCustomHeaders(existing.CustomHeaders, headers)
	}
	userAgent, err := agent.ValidateUserAgent(request.UserAgent)
	if err != nil {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}

	profile := db.LLMProfile{
		ID: request.ID, Name: request.Name, Format: strings.ToLower(strings.TrimSpace(request.Format)), BaseURL: request.BaseURL,
		Proxy: request.Proxy, Model: request.Model, APIKey: request.APIKey, APIKeyHint: request.APIKeyHint,
		RatePerSecond: request.RatePerSecond, RatePerMinute: request.RatePerMinute,
		ContextWindowK: request.ContextWindowK, ThinkingType: request.ThinkingType, ReasoningEffort: request.ReasoningEffort,
		IsDefault: request.IsDefault, Priority: request.Priority, PoolExclude: request.PoolExclude,
		Streaming: request.Streaming == nil || *request.Streaming,
		MaxTokens: max(0, request.MaxTokens), MaxTokensField: request.MaxTokensField, SessionHeaderKey: request.SessionHeaderKey,
		CustomHeaders: headers, UserAgent: userAgent,
		InputPricePer1M: request.InputPricePer1M, OutputPricePer1M: request.OutputPricePer1M,
		CacheReadPricePer1M: request.CacheReadPricePer1M, CacheWritePricePer1M: request.CacheWritePricePer1M,
		Retry: db.RetryOverride{
			Connect: db.RetryRule(request.Retry.Connect),
			Empty:   db.RetryRule(request.Retry.Empty),
			Stream:  db.RetryRule(request.Retry.Stream),
		},
	}
	if profile.Format == string(agent.ProviderFormatOllama) || profile.Format == string(agent.ProviderFormatBedrockGateway) {
		profile.BaseURL = agent.ConfigFrom(profile.Format, profile.Model, profile.BaseURL, profile.APIKey, profile.Proxy).BaseURL
	}
	if (profile.Format != string(agent.ProviderFormatOpenAI) && profile.Format != string(agent.ProviderFormatBedrockGateway)) || profile.MaxTokensField != llm.MaxTokensFieldCompletion {
		profile.MaxTokensField = ""
	}
	if existing != nil && strings.Contains(profile.Proxy, "***@") {
		if !proxyMatchesRedacted(profile.Proxy, existing.Proxy) {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "proxy URL contains a redacted placeholder that does not match the stored proxy"}
		}
		profile.Proxy = existing.Proxy
	}
	if err := validateLLMEgressURL(context.Background(), profile.BaseURL, false); err != nil {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid base_url: " + err.Error(), Cause: err}
	}
	if err := validateLLMEgressURL(context.Background(), profile.Proxy, true); err != nil {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid proxy: " + err.Error(), Cause: err}
	}
	if existing != nil && (strings.TrimSpace(profile.APIKey) == "" || notify.IsMasked(profile.APIKey)) {
		if !sameLLMOrigin(existing.BaseURL, profile.BaseURL) {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot change base_url origin while keeping the stored API key"}
		}
		if strings.TrimSpace(profile.Proxy) != strings.TrimSpace(existing.Proxy) {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot change proxy while keeping the stored API key"}
		}
		if notify.IsMasked(profile.APIKey) {
			profile.APIKey = existing.APIKey
		}
	}
	id, err := pg.SaveProfile(&profile)
	if err != nil {
		return 0, &api.ServiceError{Message: err.Error(), Cause: err}
	}
	// Even an inactive profile edit can reshape the running failover chain.
	service.server.invalidateProfileAgents()
	service.server.reapplyActiveProfile()
	return id, nil
}

func (service *llmService) ContextSummary() (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	summary, err := llmrec.ContextSummaryFor(pg)
	if err != nil {
		return nil, &api.ServiceError{Message: err.Error(), Cause: err}
	}
	return map[string]any{
		"enabled":        summary.Enabled,
		"calls":          summary.Calls,
		"input_bytes":    summary.InputBytes,
		"section_shares": summary.SectionShares,
		"ratios":         summary.Ratios,
		"top_tasks":      summary.TopTasks,
	}, nil
}

func (service *llmService) DeleteProfile(ctx context.Context, id int64) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteProfileContext(ctx, id); err != nil {
		switch {
		case errors.Is(err, db.ErrActiveLLMProfileDelete):
			return &api.ServiceError{Kind: api.ErrConflict, Message: "the currently active LLM configuration cannot be deleted; activate another one first", Cause: err}
		case errors.Is(err, db.ErrLLMProfileReferencesChanged):
			return &api.ServiceError{Kind: api.ErrConflict, Message: "the LLM configuration is being modified by a task or session, please retry", Cause: err}
		case errors.Is(err, context.DeadlineExceeded):
			return &api.ServiceError{Kind: api.ErrConflict, Message: "timed out waiting for the LLM configuration's references to be released, please retry", Cause: err}
		case errors.Is(err, db.ErrLLMProfileNotFound):
			return &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error(), Cause: err}
		default:
			return &api.ServiceError{Message: err.Error(), Cause: err}
		}
	}
	server := service.server
	server.invalidateProfileAgents()
	server.llmHealth.Reset(id)
	server.restoreTasksAfterProfileDelete(pg)
	// Wake up tasks only after their profile chains have been synchronized.
	server.reapplyActiveProfile()
	return nil
}

func (service *llmService) ActivateProfile(request api.LLMProfileIDRequest) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.SetActiveProfile(request.ID); err != nil {
		return &api.ServiceError{Message: err.Error(), Cause: err}
	}
	service.server.invalidateProfileAgents()
	service.server.reapplyActiveProfile()
	return nil
}

func (service *llmService) GetRetryPolicy() (api.LLMRetryPolicy, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.LLMRetryPolicy{}, err
	}
	return llmRetryPolicyToAPI(pg.LLMRetryPolicy()), nil
}

func (service *llmService) SaveRetryPolicy(request api.LLMRetryPolicy) (api.LLMRetryPolicy, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.LLMRetryPolicy{}, err
	}
	policy := db.LLMRetryPolicy{
		Connect: db.RetryRule(request.Connect),
		Empty:   db.RetryRule(request.Empty),
		Stream:  db.RetryRule(request.Stream),
		Breaker: db.RetryRule(request.Breaker),
		Intent:  db.RetryRule(request.Intent),
	}
	if err := pg.SetLLMRetryPolicy(policy); err != nil {
		return api.LLMRetryPolicy{}, &api.ServiceError{Message: err.Error(), Cause: err}
	}
	service.server.applyRetryPolicy()
	service.server.invalidateProfileAgents()
	service.server.reapplyActiveProfile()
	return llmRetryPolicyToAPI(pg.LLMRetryPolicy()), nil
}

func (service *llmService) PoolStatus() (map[string]any, error) {
	if _, err := service.server.requirePG(); err != nil {
		return nil, err
	}
	return service.server.llmPoolStatus(), nil
}

func (service *llmService) ResetPool(request api.LLMProfileIDRequest) (map[string]any, error) {
	if _, err := service.server.requirePG(); err != nil {
		return nil, err
	}
	server := service.server
	if request.ID > 0 {
		server.llmHealth.Reset(request.ID)
	} else {
		for id := range server.llmHealth.Snapshot() {
			server.llmHealth.Reset(id)
		}
	}
	return server.llmPoolStatus(), nil
}

func llmRetryPolicyToAPI(policy db.LLMRetryPolicy) api.LLMRetryPolicy {
	return api.LLMRetryPolicy{
		Connect: api.RetryRule(policy.Connect),
		Empty:   api.RetryRule(policy.Empty),
		Stream:  api.RetryRule(policy.Stream),
		Breaker: api.RetryRule(policy.Breaker),
		Intent:  api.RetryRule(policy.Intent),
	}
}
