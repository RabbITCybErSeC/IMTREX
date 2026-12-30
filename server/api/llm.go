package api

import (
	"context"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

type LLMService interface {
	CheckReady() error
	GetConfig() map[string]any
	SetConfig(request LLMConfigRequest) (map[string]any, error)
	TestConnection(ctx context.Context, request LLMTestRequest) (map[string]any, error)
	ListModels(ctx context.Context, request LLMModelsRequest) (map[string]any, error)
	ListProfiles() (map[string]any, error)
	SaveProfile(request LLMProfileRequest) (int64, error)
	DeleteProfile(ctx context.Context, id int64) error
	ActivateProfile(request LLMProfileIDRequest) error
	GetRetryPolicy() (LLMRetryPolicy, error)
	SaveRetryPolicy(request LLMRetryPolicy) (LLMRetryPolicy, error)
	PoolStatus() (map[string]any, error)
	ResetPool(request LLMProfileIDRequest) (map[string]any, error)
}

// LLMContextSummaryService is implemented by services that expose opt-in LLM
// context telemetry; kept optional so existing test stubs stay valid.
type LLMContextSummaryService interface {
	ContextSummary() (map[string]any, error)
}

type LLMConfigRequest struct {
	Provider        string            `json:"provider"`
	Model           string            `json:"model"`
	BaseURL         string            `json:"base_url"`
	Proxy           string            `json:"proxy"`
	APIKey          string            `json:"api_key"`
	RatePerSecond   float64           `json:"rate_per_second"`
	RatePerMinute   float64           `json:"rate_per_minute"`
	ContextWindowK  int               `json:"context_window_k"`
	ThinkingType    string            `json:"thinking_type"`
	ReasoningEffort string            `json:"reasoning_effort"`
	CustomHeaders   map[string]string `json:"custom_headers,omitempty"`
	UserAgent       string            `json:"user_agent,omitempty"`
}

type LLMTestRequest struct {
	Provider         string            `json:"provider"`
	Model            string            `json:"model"`
	BaseURL          string            `json:"base_url"`
	Proxy            string            `json:"proxy"`
	APIKey           string            `json:"api_key"`
	ThinkingType     string            `json:"thinking_type"`
	ReasoningEffort  string            `json:"reasoning_effort"`
	ProfileID        *int64            `json:"profile_id"`
	Streaming        *bool             `json:"streaming"`
	SessionHeaderKey string            `json:"session_header_key"`
	MaxTokensField   string            `json:"max_tokens_field,omitempty"`
	CustomHeaders    map[string]string `json:"custom_headers,omitempty"`
	UserAgent        string            `json:"user_agent,omitempty"`
}

type LLMModelsRequest struct {
	Provider      string            `json:"provider"`
	BaseURL       string            `json:"base_url"`
	APIKey        string            `json:"api_key"`
	Proxy         string            `json:"proxy"`
	ProfileID     *int64            `json:"profile_id"`
	CustomHeaders map[string]string `json:"custom_headers,omitempty"`
	UserAgent     string            `json:"user_agent,omitempty"`
}

type LLMProfileRequest struct {
	ID                   int64             `json:"id"`
	Name                 string            `json:"name"`
	Format               string            `json:"format"`
	BaseURL              string            `json:"base_url,omitempty"`
	Proxy                string            `json:"proxy,omitempty"`
	Model                string            `json:"model"`
	APIKeyHint           string            `json:"api_key_hint,omitempty"`
	RatePerSecond        float64           `json:"rate_per_second"`
	RatePerMinute        float64           `json:"rate_per_minute"`
	ContextWindowK       int               `json:"context_window_k"`
	ThinkingType         string            `json:"thinking_type"`
	ReasoningEffort      string            `json:"reasoning_effort"`
	IsDefault            bool              `json:"is_default"`
	Priority             int               `json:"priority"`
	PoolExclude          bool              `json:"pool_exclude"`
	MaxTokens            int               `json:"max_tokens"`
	MaxTokensField       string            `json:"max_tokens_field"`
	SessionHeaderKey     string            `json:"session_header_key"`
	CustomHeaders        map[string]string `json:"custom_headers,omitempty"`
	UserAgent            string            `json:"user_agent,omitempty"`
	Retry                RetryOverride     `json:"retry"`
	APIKey               string            `json:"api_key"`
	Streaming            *bool             `json:"streaming"`
	InputPricePer1M      *float64          `json:"input_price_per_1m"`
	OutputPricePer1M     *float64          `json:"output_price_per_1m"`
	CacheReadPricePer1M  *float64          `json:"cache_read_price_per_1m"`
	CacheWritePricePer1M *float64          `json:"cache_write_price_per_1m"`
}

type LLMProfileIDRequest struct {
	ID int64 `json:"id"`
}

type RetryRule struct {
	Attempts   int `json:"attempts"`
	IntervalMS int `json:"interval_ms"`
}

type RetryOverride struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
}

type LLMRetryPolicy struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
	Breaker RetryRule `json:"breaker"`
	Intent  RetryRule `json:"intent"`
}

type LLMHandler struct {
	service LLMService
}

func NewLLMHandler(service LLMService) *LLMHandler {
	return &LLMHandler{service: service}
}

func (handler *LLMHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/llm", handler.getConfig)
	engine.POST("/api/llm", handler.setConfig)
	engine.POST("/api/llm/test", handler.testConnection)
	engine.POST("/api/llm/models", handler.listModels)
	engine.GET("/api/llm/profiles", handler.listProfiles)
	engine.POST("/api/llm/profiles", handler.saveProfile)
	engine.DELETE("/api/llm/profiles/:id", handler.deleteProfile)
	engine.POST("/api/llm/profiles/active", handler.activateProfile)
	engine.GET("/api/llm/retry-policy", handler.getRetryPolicy)
	engine.POST("/api/llm/retry-policy", handler.saveRetryPolicy)
	engine.GET("/api/llm/pool", handler.poolStatus)
	engine.POST("/api/llm/pool/reset", handler.resetPool)
	engine.GET("/api/llm/context/summary", handler.contextSummary)
}

func (handler *LLMHandler) getConfig(ginCtx *gin.Context) {
	WriteJSON(ginCtx, http.StatusOK, handler.service.GetConfig())
}

func (handler *LLMHandler) setConfig(ginCtx *gin.Context) {
	var request LLMConfigRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SetConfig(request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *LLMHandler) testConnection(ginCtx *gin.Context) {
	var request LLMTestRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.TestConnection(ginCtx.Request.Context(), request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *LLMHandler) listModels(ginCtx *gin.Context) {
	var request LLMModelsRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ListModels(ginCtx.Request.Context(), request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *LLMHandler) listProfiles(ginCtx *gin.Context) {
	result, err := handler.service.ListProfiles()
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *LLMHandler) saveProfile(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request LLMProfileRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	id, err := handler.service.SaveProfile(request)
	writeResult(ginCtx, http.StatusOK, map[string]any{"id": id}, err)
}

func (handler *LLMHandler) deleteProfile(ginCtx *gin.Context) {
	// Legacy deletion used ParseInt's result even on syntax errors or overflow.
	id, _ := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	err := handler.service.DeleteProfile(ginCtx.Request.Context(), id)
	writeResult(ginCtx, http.StatusOK, map[string]any{"deleted": id}, err)
}

func (handler *LLMHandler) activateProfile(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request LLMProfileIDRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	err := handler.service.ActivateProfile(request)
	writeResult(ginCtx, http.StatusOK, map[string]any{"ok": true}, err)
}

func (handler *LLMHandler) getRetryPolicy(ginCtx *gin.Context) {
	result, err := handler.service.GetRetryPolicy()
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *LLMHandler) saveRetryPolicy(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request LLMRetryPolicy
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SaveRetryPolicy(request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *LLMHandler) poolStatus(ginCtx *gin.Context) {
	result, err := handler.service.PoolStatus()
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *LLMHandler) resetPool(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request LLMProfileIDRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ResetPool(request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *LLMHandler) contextSummary(ginCtx *gin.Context) {
	service, ok := handler.service.(LLMContextSummaryService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "LLM context telemetry is unavailable"})
		return
	}
	result, err := service.ContextSummary()
	writeResult(ginCtx, http.StatusOK, result, err)
}
