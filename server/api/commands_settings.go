package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// CommandsSettingsService defines the business operations for command history,
// LLM call records, token usage, and runtime settings.
type CommandsSettingsService interface {
	ListCommands(task string, keyword string, page int, size int) (any, int64, error)
	ToolStats(task string, keyword string) (any, error)
	ListLLMRecords(model string, session string, task string, page int, size int) (any, int64, error)
	DeleteLLMRecords(task string) (int64, error)
	LLMTasks() (any, error)
	TokenByModel(task string) (any, error)
	GetLLMRecord(id int64) (any, error)
	UsageStats(days int) (any, any, error)
	GetSettings() map[string]any
	UpdateSettings(req UpdateSettingsRequest) (map[string]any, error)
	TestWebSearch(ctx context.Context, req TestWebSearchRequest) (map[string]any, error)
	DetectPython() (string, error)
}

// UpdateSettingsRequest carries partial runtime settings updates.
type UpdateSettingsRequest struct {
	TrafficCapture           *bool   `json:"traffic_capture"`
	TrafficRetentionDays     *int    `json:"traffic_retention_days"`
	AgentTrafficBinding      *bool   `json:"agent_traffic_binding"`
	LLMRecord                *bool   `json:"llm_record"`
	WebSearchEnabled         *bool   `json:"web_search_enabled"`
	WebSearchBackend         *string `json:"web_search_backend"`
	BraveKey                 *string `json:"brave_search_api_key"`
	TavilyKey                *string `json:"tavily_search_api_key"`
	WebSearchProxy           *string `json:"web_search_proxy"`
	GlobalProxy              *string `json:"global_proxy"`
	PythonInterp             *string `json:"python_interpreter"`
	Workers                  *int    `json:"workers"`
	ConcurrencyEnabled       *bool   `json:"task_concurrency_enabled"`
	ConcurrencyLimit         *int    `json:"task_concurrency_limit"`
	LLMPoolEnabled           *bool   `json:"llm_pool_enabled"`
	LLMPoolBindFallback      *bool   `json:"llm_pool_bind_fallback"`
	ConstraintsInjectPlanner *bool   `json:"constraints_inject_planner"`
	ConstraintsInjectWorker  *bool   `json:"constraints_inject_worker"`
	NoaCompaction            *bool   `json:"noa_compaction"`
	NotifyEnabled            *bool   `json:"notify_enabled"`
	NotifyBaseURL            *string `json:"notify_public_base_url"`
	NotifyDigestMins         *int    `json:"notify_digest_interval_min"`
	NotifySummaryMaxRunes    *int    `json:"notify_summary_max_runes"`
	NotifyAssetsMaxShown     *int    `json:"notify_assets_max_shown"`
	NoiseProfile             *string `json:"noise_profile"`
}

// TestWebSearchRequest carries optional unsaved overrides for probing web search.
type TestWebSearchRequest struct {
	Backend   string `json:"web_search_backend"`
	Proxy     string `json:"web_search_proxy"`
	BraveKey  string `json:"brave_search_api_key"`
	TavilyKey string `json:"tavily_search_api_key"`
}

// CommandsSettingsHandler adapts Gin requests to CommandsSettingsService.
type CommandsSettingsHandler struct {
	service CommandsSettingsService
}

// NewCommandsSettingsHandler creates a CommandsSettingsHandler.
func NewCommandsSettingsHandler(service CommandsSettingsService) *CommandsSettingsHandler {
	return &CommandsSettingsHandler{service: service}
}

// RegisterRoutes mounts the 13 commands, LLM records, token usage, and settings
// routes onto engine.
func (handler *CommandsSettingsHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/commands", handler.listCommands)
	engine.GET("/api/commands/stats", handler.toolStats)
	engine.GET("/api/llm/records", handler.listLLMRecords)
	engine.DELETE("/api/llm/records", handler.deleteLLMRecords)
	engine.GET("/api/llm/records/tasks", handler.llmTasks)
	engine.GET("/api/llm/records/by-model", handler.tokenByModel)
	engine.GET("/api/llm/records/:id", handler.getLLMRecord)
	engine.GET("/api/tokens/usage", handler.usageStats)
	engine.GET("/api/settings", handler.getSettings)
	engine.GET("/api/settings/noise", handler.noiseStatus)
	engine.PUT("/api/settings", handler.putSettings)
	engine.POST("/api/settings/web-search/test", handler.testWebSearch)
	engine.POST("/api/settings/python/detect", handler.detectPython)
}

func (handler *CommandsSettingsHandler) listCommands(ginCtx *gin.Context) {
	page := queryIntDefault(ginCtx, "page", 0)
	size := queryIntDefault(ginCtx, "size", 50)
	records, total, err := handler.service.ListCommands(ginCtx.Query("task"), ginCtx.Query("q"), page, size)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"commands": records, "total": total})
}

func (handler *CommandsSettingsHandler) toolStats(ginCtx *gin.Context) {
	stats, err := handler.service.ToolStats(ginCtx.Query("task"), ginCtx.Query("q"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"stats": stats})
}

func (handler *CommandsSettingsHandler) listLLMRecords(ginCtx *gin.Context) {
	page := queryIntDefault(ginCtx, "page", 0)
	size := queryIntDefault(ginCtx, "size", 50)
	records, total, err := handler.service.ListLLMRecords(
		ginCtx.Query("model"),
		ginCtx.Query("session"),
		ginCtx.Query("task"),
		page,
		size,
	)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"records": records, "total": total})
}

func (handler *CommandsSettingsHandler) deleteLLMRecords(ginCtx *gin.Context) {
	deleted, err := handler.service.DeleteLLMRecords(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": deleted})
}

func (handler *CommandsSettingsHandler) llmTasks(ginCtx *gin.Context) {
	tasks, err := handler.service.LLMTasks()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"tasks": tasks})
}

func (handler *CommandsSettingsHandler) tokenByModel(ginCtx *gin.Context) {
	models, err := handler.service.TokenByModel(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"models": models})
}

func (handler *CommandsSettingsHandler) getLLMRecord(ginCtx *gin.Context) {
	id, err := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid id"})
		return
	}
	record, err := handler.service.GetLLMRecord(id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, record)
}

func (handler *CommandsSettingsHandler) usageStats(ginCtx *gin.Context) {
	days := queryIntDefault(ginCtx, "days", 365)
	byProfile, daily, err := handler.service.UsageStats(days)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"by_profile": byProfile, "daily": daily})
}

func (handler *CommandsSettingsHandler) getSettings(ginCtx *gin.Context) {
	WriteJSON(ginCtx, http.StatusOK, handler.service.GetSettings())
}

func (handler *CommandsSettingsHandler) noiseStatus(ginCtx *gin.Context) {
	if service, ok := handler.service.(interface{ NoiseStatus() (any, error) }); ok {
		status, err := service.NoiseStatus()
		if err != nil {
			WriteError(ginCtx, err)
			return
		}
		WriteJSON(ginCtx, http.StatusOK, status)
		return
	}
	settings := handler.service.GetSettings()
	profile, _ := settings["noise_profile"].(string)
	if profile == "" {
		profile = "off"
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"profile": profile, "hosts": []any{}})
}

func (handler *CommandsSettingsHandler) putSettings(ginCtx *gin.Context) {
	var req UpdateSettingsRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	payload, err := handler.service.UpdateSettings(req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *CommandsSettingsHandler) testWebSearch(ginCtx *gin.Context) {
	var req TestWebSearchRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		// Empty body is valid: probe falls back to the stored configuration.
		var serviceErr *ServiceError
		if !errors.As(err, &serviceErr) || !errors.Is(serviceErr.Cause, io.EOF) {
			WriteError(ginCtx, err)
			return
		}
	}
	result, err := handler.service.TestWebSearch(ginCtx.Request.Context(), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *CommandsSettingsHandler) detectPython(ginCtx *gin.Context) {
	pythonPath, err := handler.service.DetectPython()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"python_interpreter": pythonPath})
}

func queryIntDefault(ginCtx *gin.Context, key string, fallback int) int {
	raw := ginCtx.Query(key)
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return parsed
}
