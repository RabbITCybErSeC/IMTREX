package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/intercept"
	"github.com/gin-gonic/gin"
)

// ErrInterceptGone indicates the target task, session, or conversation was deleted.
var ErrInterceptGone = errors.New("gone")

// InterceptService defines business operations for global tool interception,
// global asset blocklists, and task-scoped intercept rules.
type InterceptService interface {
	ListRules() (any, error)
	CreateRule(req InterceptRuleRequest) (any, error)
	UpdateRule(id int64, req InterceptRuleRequest) (any, error)
	DeleteRule(id int64) error
	ToggleRule(id int64, enabled bool) error

	ListPending() (any, error)
	GetPending(id int64) (any, error)
	DecidePending(id int64, decision string) error

	ListHistory(query InterceptListQuery) (InterceptListResult, error)
	GetHistoryDetail(id int64) (any, error)
	GetHistoryExecution(id int64, conversationQuery string) (map[string]any, error)
	ListTaskItems(taskID string, query InterceptListQuery) (InterceptListResult, error)

	GetToolConfig() ([]string, error)
	SetToolConfig(enabledTools []string) error
	GetJudgeConfig() intercept.JudgeConfig
	SetJudgeConfig(cfg intercept.JudgeConfig) error
	JudgeUsage(days int) (any, error)

	ListAssetRules() (any, error)
	CreateAssetRule(req AssetInterceptRuleRequest) (any, error)
	UpdateAssetRule(id int64, req AssetInterceptRuleRequest) (any, error)
	DeleteAssetRule(id int64) error
	ToggleAssetRule(id int64, enabled bool) error

	ListTaskRules(taskID int64) (any, error)
	CreateTaskRule(taskID int64, req TaskInterceptRuleRequest) (any, error)
	UpdateTaskRule(taskID int64, ruleID int64, req TaskInterceptRuleRequest) (any, error)
	DeleteTaskRule(taskID int64, ruleID int64) (bool, error)
	ToggleTaskRule(taskID int64, ruleID int64, enabled bool) error
}

// BatchApprovalRequest carries a batch of pending approval decisions.
type BatchApprovalRequest struct {
	IDs      []int64 `json:"ids"`
	Decision string  `json:"decision"`
	Note     string  `json:"note"`
}

// BatchApprovalFailure names one ID that could not be settled.
type BatchApprovalFailure struct {
	ID    int64  `json:"id"`
	Error string `json:"error"`
}

// BatchApprovalResult reports which IDs settled and which failed.
type BatchApprovalResult struct {
	Settled []int64                `json:"settled"`
	Failed  []BatchApprovalFailure `json:"failed"`
}

// BatchApprovalService is the optional capability for settling approvals in
// batches. Keeping it separate preserves the single-decision interface for
// existing callers and mocks.
type BatchApprovalService interface {
	DecidePendingBatch(ids []int64, decision, note string) (BatchApprovalResult, error)
}

// TargetGateService is the optional capability exposing target-gate posture,
// task pins, and live task gate switches. It stays separate so existing
// InterceptService stubs remain valid.
type TargetGateService interface {
	TargetGatePosture() (any, error)
	ListTaskTargetPins(taskID string) (any, error)
	RevokeTaskTargetPin(taskID string, pinID int64) (any, error)
	SetTaskTargetGate(taskID string, req TaskTargetGateRequest) (any, error)
}

// TaskTargetGateRequest carries one audited task target-gate switch.
type TaskTargetGateRequest struct {
	Mode             string
	OperatorUsername string
	ClientIP         string
}

// TaskTurboService is the optional capability exposing the per-task Turbo Mode switch.
type TaskTurboService interface {
	SetTaskTurbo(taskID string, req TaskTurboRequest) (any, error)
}

// TaskTurboRequest carries one audited task Turbo Mode switch.
type TaskTurboRequest struct {
	Turbo            bool
	OperatorUsername string
	ClientIP         string
}

// InterceptRuleRequest carries fields for creating or updating a global tool intercept rule.
type InterceptRuleRequest struct {
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"`
	MatchType      string `json:"match_type"`
	Pattern        string `json:"pattern"`
	Action         string `json:"action"`
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
}

// AssetInterceptRuleRequest carries fields for creating or updating a global asset blocklist rule.
type AssetInterceptRuleRequest struct {
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

// TaskInterceptRuleRequest carries fields for creating or updating a task-scoped asset rule.
type TaskInterceptRuleRequest struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

// InterceptListQuery carries filter and pagination options for intercept history endpoints.
type InterceptListQuery struct {
	Status         string
	DecisionSource string
	DecidedBy      string
	Page           int
	Size           int
	HasPage        bool
	HasSize        bool
}

// InterceptListResult carries intercept approval rows and optional pagination metadata.
type InterceptListResult struct {
	Items    any
	Total    int
	Page     int
	PageSize int
	Paged    bool
}

type toggleEnabledRequest struct {
	Enabled bool `json:"enabled"`
}

// InterceptHandler adapts Gin requests to InterceptService.
type InterceptHandler struct {
	service InterceptService
}

// NewInterceptHandler creates an InterceptHandler.
func NewInterceptHandler(service InterceptService) *InterceptHandler {
	return &InterceptHandler{service: service}
}

// RegisterRoutes mounts all 28 global, asset, and task-scoped intercept routes
// onto engine.
func (handler *InterceptHandler) RegisterRoutes(engine *gin.Engine) {
	engine.Use(handler.taskTargetGatePatchMiddleware())
	engine.GET("/api/target-gate/posture", handler.targetGatePosture)
	engine.GET("/api/tasks/:id/target-pins", handler.listTaskTargetPins)
	engine.DELETE("/api/tasks/:id/target-pins/:pinId", handler.revokeTaskTargetPin)

	engine.GET("/api/intercept/rules", handler.listRules)
	engine.POST("/api/intercept/rules", handler.createRule)
	engine.PUT("/api/intercept/rules/:id", handler.updateRule)
	engine.DELETE("/api/intercept/rules/:id", handler.deleteRule)
	engine.POST("/api/intercept/rules/:id/toggle", handler.toggleRule)
	engine.GET("/api/intercept/pending", handler.listPending)
	engine.GET("/api/intercept/pending/:id", handler.getPending)
	engine.POST("/api/intercept/pending/:id/decide", handler.decidePending)
	engine.POST("/api/intercept/approvals/batch", handler.decidePendingBatch)
	engine.GET("/api/intercept/history", handler.listHistory)
	engine.GET("/api/intercept/history/:id", handler.getHistoryDetail)
	engine.GET("/api/intercept/history/:id/execution", handler.getHistoryExecution)
	engine.GET("/api/intercept/task/:taskID", handler.listTaskItems)
	engine.GET("/api/intercept/tool-config", handler.getToolConfig)
	engine.PUT("/api/intercept/tool-config", handler.setToolConfig)
	engine.GET("/api/intercept/judge", handler.getJudgeConfig)
	engine.PUT("/api/intercept/judge", handler.setJudgeConfig)
	engine.GET("/api/intercept/judge/usage", handler.judgeUsage)

	engine.GET("/api/asset-intercept/rules", handler.listAssetRules)
	engine.POST("/api/asset-intercept/rules", handler.createAssetRule)
	engine.PUT("/api/asset-intercept/rules/:id", handler.updateAssetRule)
	engine.DELETE("/api/asset-intercept/rules/:id", handler.deleteAssetRule)
	engine.POST("/api/asset-intercept/rules/:id/toggle", handler.toggleAssetRule)

	engine.GET("/api/tasks/:id/intercept-rules", handler.listTaskRules)
	engine.POST("/api/tasks/:id/intercept-rules", handler.createTaskRule)
	engine.PUT("/api/tasks/:id/intercept-rules/:rid", handler.updateTaskRule)
	engine.DELETE("/api/tasks/:id/intercept-rules/:rid", handler.deleteTaskRule)
	engine.POST("/api/tasks/:id/intercept-rules/:rid/toggle", handler.toggleTaskRule)
}

func (handler *InterceptHandler) listRules(ginCtx *gin.Context) {
	rules, err := handler.service.ListRules()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"rules": rules})
}

func (handler *InterceptHandler) createRule(ginCtx *gin.Context) {
	var req InterceptRuleRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.CreateRule(req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *InterceptHandler) updateRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad rule id")
	if !ok {
		return
	}
	var req InterceptRuleRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.UpdateRule(id, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *InterceptHandler) deleteRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad rule id")
	if !ok {
		return
	}
	if err := handler.service.DeleteRule(id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": id})
}

func (handler *InterceptHandler) toggleRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad rule id")
	if !ok {
		return
	}
	var req toggleEnabledRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if err := handler.service.ToggleRule(id, req.Enabled); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (handler *InterceptHandler) listPending(ginCtx *gin.Context) {
	pending, err := handler.service.ListPending()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"pending": pending})
}

func (handler *InterceptHandler) getPending(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad pending id")
	if !ok {
		return
	}
	pending, err := handler.service.GetPending(id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, pending)
}

func (handler *InterceptHandler) decidePending(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad pending id")
	if !ok {
		return
	}
	var req struct {
		Decision string `json:"decision"`
	}
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if err := handler.service.DecidePending(id, req.Decision); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

const maxBatchApprovalIDs = 100

func (handler *InterceptHandler) decidePendingBatch(ginCtx *gin.Context) {
	var req BatchApprovalRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if len(req.IDs) > maxBatchApprovalIDs {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "at most 100 approval ids are allowed"})
		return
	}
	if req.Decision != "allow" && req.Decision != "deny" {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "decision must be allow or deny"})
		return
	}
	batchService, ok := handler.service.(BatchApprovalService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Message: "batch approval is not supported"})
		return
	}
	result, err := batchService.DecidePendingBatch(req.IDs, req.Decision, req.Note)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	if result.Settled == nil {
		result.Settled = []int64{}
	}
	if result.Failed == nil {
		result.Failed = []BatchApprovalFailure{}
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *InterceptHandler) listHistory(ginCtx *gin.Context) {
	result, err := handler.service.ListHistory(parseInterceptListQuery(ginCtx))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	writeInterceptListResult(ginCtx, result)
}

func (handler *InterceptHandler) getHistoryDetail(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad approval id")
	if !ok {
		return
	}
	detail, err := handler.service.GetHistoryDetail(id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, detail)
}

func (handler *InterceptHandler) getHistoryExecution(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad approval id")
	if !ok {
		return
	}
	payload, err := handler.service.GetHistoryExecution(id, ginCtx.Query("conversation"))
	if err != nil {
		if errors.Is(err, ErrInterceptGone) {
			WriteJSON(ginCtx, http.StatusGone, map[string]string{"error": err.Error()})
			return
		}
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *InterceptHandler) listTaskItems(ginCtx *gin.Context) {
	taskID := ginCtx.Param("taskID")
	if taskID == "" {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad task id"})
		return
	}
	result, err := handler.service.ListTaskItems(taskID, parseInterceptListQuery(ginCtx))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	writeInterceptListResult(ginCtx, result)
}

func (handler *InterceptHandler) getToolConfig(ginCtx *gin.Context) {
	tools, err := handler.service.GetToolConfig()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"enabled_tools": tools})
}

func (handler *InterceptHandler) setToolConfig(ginCtx *gin.Context) {
	var req struct {
		EnabledTools []string `json:"enabled_tools"`
	}
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if err := handler.service.SetToolConfig(req.EnabledTools); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

func (handler *InterceptHandler) getJudgeConfig(ginCtx *gin.Context) {
	WriteJSON(ginCtx, http.StatusOK, handler.service.GetJudgeConfig())
}

func (handler *InterceptHandler) setJudgeConfig(ginCtx *gin.Context) {
	var req intercept.JudgeConfig
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if err := handler.service.SetJudgeConfig(req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

func (handler *InterceptHandler) judgeUsage(ginCtx *gin.Context) {
	days := queryIntDefault(ginCtx, "days", 30)
	usage, err := handler.service.JudgeUsage(days)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, usage)
}

func (handler *InterceptHandler) listAssetRules(ginCtx *gin.Context) {
	rules, err := handler.service.ListAssetRules()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"rules": rules})
}

func (handler *InterceptHandler) createAssetRule(ginCtx *gin.Context) {
	var req AssetInterceptRuleRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.CreateAssetRule(req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *InterceptHandler) updateAssetRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad rule id")
	if !ok {
		return
	}
	var req AssetInterceptRuleRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.UpdateAssetRule(id, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *InterceptHandler) deleteAssetRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad rule id")
	if !ok {
		return
	}
	if err := handler.service.DeleteAssetRule(id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": id})
}

func (handler *InterceptHandler) toggleAssetRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad rule id")
	if !ok {
		return
	}
	var req toggleEnabledRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if err := handler.service.ToggleAssetRule(id, req.Enabled); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (handler *InterceptHandler) listTaskRules(ginCtx *gin.Context) {
	taskID, ok := parsePositivePathInt64(ginCtx, "id", "bad task id")
	if !ok {
		return
	}
	rules, err := handler.service.ListTaskRules(taskID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"rules": rules})
}

func (handler *InterceptHandler) createTaskRule(ginCtx *gin.Context) {
	taskID, ok := parsePositivePathInt64(ginCtx, "id", "bad task id")
	if !ok {
		return
	}
	var req TaskInterceptRuleRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.CreateTaskRule(taskID, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *InterceptHandler) updateTaskRule(ginCtx *gin.Context) {
	taskID, ok := parsePositivePathInt64(ginCtx, "id", "bad task id")
	if !ok {
		return
	}
	ruleID, ok := parsePositivePathInt64(ginCtx, "rid", "bad rule id")
	if !ok {
		return
	}
	var req TaskInterceptRuleRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.UpdateTaskRule(taskID, ruleID, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *InterceptHandler) deleteTaskRule(ginCtx *gin.Context) {
	taskID, ok := parsePositivePathInt64(ginCtx, "id", "bad task id")
	if !ok {
		return
	}
	ruleID, ok := parsePositivePathInt64(ginCtx, "rid", "bad rule id")
	if !ok {
		return
	}
	deleted, err := handler.service.DeleteTaskRule(taskID, ruleID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": deleted})
}

func (handler *InterceptHandler) toggleTaskRule(ginCtx *gin.Context) {
	taskID, ok := parsePositivePathInt64(ginCtx, "id", "bad task id")
	if !ok {
		return
	}
	ruleID, ok := parsePositivePathInt64(ginCtx, "rid", "bad rule id")
	if !ok {
		return
	}
	var req toggleEnabledRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if err := handler.service.ToggleTaskRule(taskID, ruleID, req.Enabled); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (handler *InterceptHandler) targetGatePosture(ginCtx *gin.Context) {
	service, ok := handler.service.(TargetGateService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "target gate is unavailable"})
		return
	}
	posture, err := service.TargetGatePosture()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, posture)
}

func (handler *InterceptHandler) listTaskTargetPins(ginCtx *gin.Context) {
	service, ok := handler.service.(TargetGateService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "target gate is unavailable"})
		return
	}
	taskID := ginCtx.Param("id")
	if taskID == "" {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad task id"})
		return
	}
	pins, err := service.ListTaskTargetPins(taskID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, pins)
}

func (handler *InterceptHandler) revokeTaskTargetPin(ginCtx *gin.Context) {
	service, ok := handler.service.(TargetGateService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "target gate is unavailable"})
		return
	}
	taskID := ginCtx.Param("id")
	if taskID == "" {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad task id"})
		return
	}
	pinID, ok := parsePositivePathInt64(ginCtx, "pinId", "bad target pin id")
	if !ok {
		return
	}
	result, err := service.RevokeTaskTargetPin(taskID, pinID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

// taskTargetGatePatchMiddleware handles target_gate and turbo on PATCH
// /api/tasks/:id before the task-aux metadata handler. The metadata handler owns
// the route and keeps handling name/pinned; requests that also carry other
// fields are passed through after the switches are applied.
func (handler *InterceptHandler) taskTargetGatePatchMiddleware() gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		request := ginCtx.Request
		if request == nil || request.Method != http.MethodPatch || request.URL == nil {
			ginCtx.Next()
			return
		}
		taskID, ok := targetGatePatchTaskID(request.URL.Path)
		if !ok {
			ginCtx.Next()
			return
		}
		if request.Body == nil {
			ginCtx.Next()
			return
		}
		body, err := io.ReadAll(request.Body)
		request.Body = io.NopCloser(bytes.NewReader(body))
		if err != nil {
			WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid request body"})
			ginCtx.Abort()
			return
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(body, &fields) != nil {
			ginCtx.Next()
			return
		}
		rawGate, hasGate := fields["target_gate"]
		rawTurbo, hasTurbo := fields["turbo"]
		if !hasGate && !hasTurbo {
			ginCtx.Next()
			return
		}
		var mode string
		if hasGate {
			mode, err = ParseTargetGateMode(rawGate)
			if err != nil {
				WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: err.Error(), Cause: err})
				ginCtx.Abort()
				return
			}
		}
		var turbo bool
		if hasTurbo {
			if err := json.Unmarshal(rawTurbo, &turbo); err != nil || bytes.Equal(bytes.TrimSpace(rawTurbo), []byte("null")) {
				WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "turbo must be true or false"})
				ginCtx.Abort()
				return
			}
		}
		username, clientIP := requestActor(ginCtx)
		var gateResult any
		if hasGate {
			gateService, ok := handler.service.(TargetGateService)
			if !ok {
				WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "target gate is unavailable"})
				ginCtx.Abort()
				return
			}
			gateResult, err = gateService.SetTaskTargetGate(taskID, TaskTargetGateRequest{
				Mode: mode, OperatorUsername: username, ClientIP: clientIP,
			})
			if err != nil {
				WriteError(ginCtx, err)
				ginCtx.Abort()
				return
			}
		}
		var turboResult any
		if hasTurbo {
			turboService, ok := handler.service.(TaskTurboService)
			if !ok {
				WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "turbo mode is unavailable"})
				ginCtx.Abort()
				return
			}
			turboResult, err = turboService.SetTaskTurbo(taskID, TaskTurboRequest{
				Turbo: turbo, OperatorUsername: username, ClientIP: clientIP,
			})
			if err != nil {
				WriteError(ginCtx, err)
				ginCtx.Abort()
				return
			}
		}
		for key := range fields {
			if key != "target_gate" && key != "turbo" {
				ginCtx.Next()
				return
			}
		}
		switch {
		case hasGate && hasTurbo:
			WriteJSON(ginCtx, http.StatusOK, mergeTaskSwitchResults(gateResult, turboResult))
		case hasGate:
			WriteJSON(ginCtx, http.StatusOK, gateResult)
		default:
			WriteJSON(ginCtx, http.StatusOK, turboResult)
		}
		ginCtx.Abort()
	}
}

func mergeTaskSwitchResults(gateResult any, turboResult any) map[string]any {
	combined := map[string]any{}
	if values, ok := gateResult.(map[string]any); ok {
		for key, value := range values {
			combined[key] = value
		}
	}
	if values, ok := turboResult.(map[string]any); ok {
		for key, value := range values {
			combined[key] = value
		}
	}
	if len(combined) == 0 {
		combined["target_gate"] = gateResult
		combined["turbo"] = turboResult
	}
	return combined
}

func targetGatePatchTaskID(path string) (string, bool) {
	const prefix = "/api/tasks/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

func parseInterceptListQuery(ginCtx *gin.Context) InterceptListQuery {
	rawPage := ginCtx.Query("page")
	rawSize := ginCtx.Query("size")
	return InterceptListQuery{
		Status:         ginCtx.Query("status"),
		DecisionSource: ginCtx.Query("decision_source"),
		DecidedBy:      ginCtx.Query("decided_by"),
		Page:           queryIntDefault(ginCtx, "page", 1),
		Size:           queryIntDefault(ginCtx, "size", 20),
		HasPage:        rawPage != "",
		HasSize:        rawSize != "",
	}
}

func writeInterceptListResult(ginCtx *gin.Context, result InterceptListResult) {
	if result.Paged {
		WriteJSON(ginCtx, http.StatusOK, map[string]any{
			"items":     result.Items,
			"total":     result.Total,
			"page":      result.Page,
			"page_size": result.PageSize,
		})
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{
		"items": result.Items,
		"total": result.Total,
	})
}
