package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/gin-gonic/gin"
)

type AgentService interface {
	CheckReady() error
	CheckAgentExists(key string) error
	CheckAgentEditable(key string) error
	CheckCustomAgent(key string) error
	ListAgents() (map[string]any, error)
	CreateAgent(request CreateAgentRequest) (any, error)
	GetAgent(key string) (map[string]any, error)
	UpdateAgent(key string, request UpdateAgentRequest) (map[string]any, error)
	DeleteAgent(key string) (map[string]any, error)
	SaveAgentConfig(key string, request AgentConfigRequest) (map[string]any, error)
	SavePrompt(key string, request SaveAgentPromptRequest) (map[string]any, error)
	ResetPrompt(key string) (map[string]any, error)
	SaveWrapup(key string, request AgentWrapupRequest) (map[string]any, error)
	ResetWrapup(key string) (map[string]any, error)
	SaveTaskTimeoutWrapup(key string, request AgentWrapupRequest) (map[string]any, error)
	ResetTaskTimeoutWrapup(key string) (map[string]any, error)
	ListPromptVersions(key string) (map[string]any, error)
	PromptVars(key string) (map[string]any, error)
	PreviewPrompt(key string, request PreviewAgentPromptRequest) (map[string]any, error)
	ListTriggers(key string) (map[string]any, error)
	CreateTrigger(key string, request AgentTriggerRequest) (*db.AgentTrigger, error)
	UpdateTrigger(id int64, request AgentTriggerRequest) (map[string]any, error)
	DeleteTrigger(id int64) (map[string]any, error)
	GetAgentVisibility(key string) (map[string]any, error)
	SetAgentVisibility(key string, request AgentVisibilityRequest) (map[string]any, error)
	ResourceVisibility(kind string, id int64) (map[string]any, error)
	ToggleVisibility(request ToggleVisibilityRequest) (map[string]any, error)
	SkillVisibility(name string) (map[string]any, error)
	ToggleSkillVisibility(request ToggleSkillVisibilityRequest) (map[string]any, error)
}

type AgentsHandler struct {
	service AgentService
}

type CreateAgentRequest struct {
	Key, Name, Description string
}

type UpdateAgentRequest struct {
	Name, Description string
}

type AgentConfigRequest struct {
	MaxTurns           *int            `json:"max_turns"`
	RunSeconds         *int            `json:"run_seconds"`
	WebSearch          *bool           `json:"web_search"`
	InteractiveShell   *bool           `json:"interactive_shell"`
	LLMProfileID       json.RawMessage `json:"llm_profile_id"` // Absent leaves the binding alone; null unbinds it.
	TriggerRunMode     *string         `json:"trigger_run_mode"`
	TriggerMergeMode   *string         `json:"trigger_merge_mode"`
	TriggerMaxParallel *int            `json:"trigger_max_parallel"`
}

type SaveAgentPromptRequest struct {
	Template, Note string
}

type PreviewAgentPromptRequest struct {
	Template string            `json:"template"`
	Sample   map[string]string `json:"sample"`
}

type AgentWrapupRequest struct {
	Prompt   string `json:"prompt"`
	MaxTurns *int   `json:"max_turns"`
}

type AgentTriggerRequest struct {
	Enabled            bool     `json:"enabled"`
	IntervalSec        int      `json:"interval_sec"`
	OnFinding          bool     `json:"on_finding"`
	OnGoalMet          bool     `json:"on_goal_met"`
	OnTaskTimeout      bool     `json:"on_task_timeout"`
	OnToolCall         bool     `json:"on_tool_call"`
	OnTaskCreate       bool     `json:"on_task_create"`
	IntervalMessage    string   `json:"interval_message"`
	FindingMessage     string   `json:"finding_message"`
	GoalMessage        string   `json:"goal_message"`
	TaskTimeoutMessage string   `json:"task_timeout_message"`
	ToolCallMessage    string   `json:"tool_call_message"`
	TaskCreateMessage  string   `json:"task_create_message"`
	ToolNames          []string `json:"tool_names"`
}

type AgentVisibilityRequest struct {
	MCP   []int64  `json:"mcp"`
	Skill []string `json:"skill"`
}

type ToggleVisibilityRequest struct {
	AgentID    int64  `json:"agent_id,string"`
	Kind       string `json:"kind"`
	ResourceID int64  `json:"resource_id"`
	Visible    bool   `json:"visible"`
}

type ToggleSkillVisibilityRequest struct {
	AgentID   int64  `json:"agent_id,string"`
	SkillName string `json:"skill_name"`
	Visible   bool   `json:"visible"`
}

func NewAgentsHandler(service AgentService) *AgentsHandler {
	return &AgentsHandler{service: service}
}

func (handler *AgentsHandler) RegisterRoutes(engine *gin.Engine) {
	agents := engine.Group("/api/agents")
	agents.GET("", handler.listAgents)
	agents.POST("", handler.createAgent)
	agents.GET("/:key", handler.getAgent)
	agents.PATCH("/:key", handler.updateAgent)
	agents.DELETE("/:key", handler.deleteAgent)
	agents.PUT("/:key/config", handler.saveAgentConfig)
	agents.PUT("/:key/prompt", handler.savePrompt)
	agents.POST("/:key/prompt/reset", handler.resetPrompt)
	agents.PUT("/:key/wrapup", handler.saveWrapup)
	agents.POST("/:key/wrapup/reset", handler.resetWrapup)
	agents.PUT("/:key/wrapup/task-timeout", handler.saveTaskTimeoutWrapup)
	agents.POST("/:key/wrapup/task-timeout/reset", handler.resetTaskTimeoutWrapup)
	agents.GET("/:key/prompts", handler.listPromptVersions)
	agents.GET("/:key/variables", handler.promptVars)
	agents.POST("/:key/prompt/preview", handler.previewPrompt)
	agents.GET("/:key/triggers", handler.listTriggers)
	agents.POST("/:key/triggers", handler.createTrigger)
	agents.GET("/:key/visibility", handler.getAgentVisibility)
	agents.PUT("/:key/visibility", handler.setAgentVisibility)
	engine.PATCH("/api/triggers/:id", handler.updateTrigger)
	engine.DELETE("/api/triggers/:id", handler.deleteTrigger)
	visibility := engine.Group("/api/visibility")
	visibility.GET("/:kind/:id", handler.resourceVisibility)
	visibility.POST("/toggle", handler.toggleVisibility)
	visibility.GET("/skill/:name", handler.skillVisibility)
	visibility.POST("/skill/toggle", handler.toggleSkillVisibility)
}

func (handler *AgentsHandler) listAgents(ginCtx *gin.Context) {
	result, err := handler.service.ListAgents()
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) createAgent(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request CreateAgentRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.CreateAgent(request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) getAgent(ginCtx *gin.Context) {
	result, err := handler.service.GetAgent(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) updateAgent(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.service.CheckAgentEditable(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request UpdateAgentRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.UpdateAgent(key, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) deleteAgent(ginCtx *gin.Context) {
	result, err := handler.service.DeleteAgent(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) saveAgentConfig(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.service.CheckAgentExists(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request AgentConfigRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SaveAgentConfig(key, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) savePrompt(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.service.CheckAgentExists(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request SaveAgentPromptRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SavePrompt(key, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) resetPrompt(ginCtx *gin.Context) {
	result, err := handler.service.ResetPrompt(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) saveWrapup(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.service.CheckAgentExists(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request AgentWrapupRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SaveWrapup(key, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) resetWrapup(ginCtx *gin.Context) {
	result, err := handler.service.ResetWrapup(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) saveTaskTimeoutWrapup(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.service.CheckAgentExists(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request AgentWrapupRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SaveTaskTimeoutWrapup(key, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) resetTaskTimeoutWrapup(ginCtx *gin.Context) {
	result, err := handler.service.ResetTaskTimeoutWrapup(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) listPromptVersions(ginCtx *gin.Context) {
	result, err := handler.service.ListPromptVersions(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) promptVars(ginCtx *gin.Context) {
	result, err := handler.service.PromptVars(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) previewPrompt(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.service.CheckAgentExists(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request PreviewAgentPromptRequest
	// An absent or invalid body can still preview the current prompt.
	_ = BindJSON(ginCtx, 0, &request, AllowEmptyBody(), AllowTrailing())
	result, err := handler.service.PreviewPrompt(key, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) listTriggers(ginCtx *gin.Context) {
	result, err := handler.service.ListTriggers(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) createTrigger(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.service.CheckCustomAgent(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request AgentTriggerRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.CreateTrigger(key, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) updateTrigger(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	id, parseErr := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	if parseErr != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad trigger id"})
		return
	}
	var request AgentTriggerRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.UpdateTrigger(id, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) deleteTrigger(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	id, parseErr := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	if parseErr != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad trigger id"})
		return
	}
	result, err := handler.service.DeleteTrigger(id)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) getAgentVisibility(ginCtx *gin.Context) {
	result, err := handler.service.GetAgentVisibility(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) setAgentVisibility(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.service.CheckAgentExists(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request AgentVisibilityRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SetAgentVisibility(key, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) resourceVisibility(ginCtx *gin.Context) {
	// Legacy lookup uses ParseInt's result even when parsing fails.
	id, _ := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	result, err := handler.service.ResourceVisibility(ginCtx.Param("kind"), id)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) toggleVisibility(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request ToggleVisibilityRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ToggleVisibility(request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) skillVisibility(ginCtx *gin.Context) {
	result, err := handler.service.SkillVisibility(ginCtx.Param("name"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *AgentsHandler) toggleSkillVisibility(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request ToggleSkillVisibilityRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ToggleSkillVisibility(request)
	writeResult(ginCtx, http.StatusOK, result, err)
}
