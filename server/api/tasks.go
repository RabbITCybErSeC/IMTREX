package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	maxBatchTaskControlBytes int64 = 256 << 10
	maxWorkerMessageBytes    int64 = 64 << 10
	maxTaskCredentialBytes   int64 = 16 << 10
)

// TaskService defines task lifecycle, control, scope, goal, constraint, and intent operations.
type TaskService interface {
	ListTasks() (tasks any, active string, err error)
	CreateTask(req CreateTaskRequest) (any, error)
	GetTask(id string) (any, error)
	DeleteTask(ctx context.Context, id string, opts DeleteTaskOptions) (any, error)
	ControlTasksBatch(req BatchTaskControlRequest) (any, error)
	ControlTask(id string, action string) (any, error)
	UpdateTaskLLMProfiles(id string, req UpdateTaskLLMProfilesRequest) (any, error)
	SetActiveTask(id string) error
	TaskCoverage(id string) (any, error)
	TaskCoverageGraph(id string) (any, error)
	TaskAssetRefs(id string, assetID int64) (intents any, facts any, findings any, err error)

	ControlIntent(ctx context.Context, id string, intentID int64, req IntentControlRequest) (any, error)
	SendWorkerMessage(id string, intentID int64, req WorkerMessageRequest) (any, error)
	RerunIntent(id string, intentID int64) (any, error)
	RerunBlockedIntents(id string) (any, error)

	ListTaskScope(id string) (any, error)
	AddTaskScope(id string, req TaskScopeRequest) (any, error)
	DeleteTaskScope(id string, scopeID int64) error

	CheckTaskExists(id string) error
	ListGoals(id string) (any, error)
	AddGoal(id string, req GoalRequest) (any, error)
	EditGoal(id string, goalID int64, req GoalRequest) (any, error)
	DeleteGoal(id string, goalID int64) error

	ListConstraints(id string) (any, error)
	AddConstraint(id string, req ConstraintRequest) (any, error)
	EditConstraint(id string, constraintID int64, req ConstraintRequest) (any, error)
	DeleteConstraint(id string, constraintID int64) error
}

// CreateTaskRequest carries options for creating and launching a task.
type CreateTaskRequest struct {
	Name                 string                   `json:"name,omitempty"`
	CategoryID           *int64                   `json:"category_id,omitempty"`
	Description          string                   `json:"description"`
	Goal                 string                   `json:"goal"`
	LLMProfileID         *int64                   `json:"llm_profile_id,omitempty"`
	LLMProfileIDs        []int64                  `json:"llm_profile_ids,omitempty"`
	LLMRotate            bool                     `json:"llm_rotate,omitempty"`
	SourceTaskIDs        []string                 `json:"source_task_ids,omitempty"`
	CompanyIDs           []int64                  `json:"company_ids,omitempty"`
	TimeoutSeconds       int                      `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                      `json:"plan_heartbeat_seconds"`
	SeedFirstIntent      *bool                    `json:"seed_first_intent,omitempty"`
	CoverageEnabled      *bool                    `json:"coverage_enabled,omitempty"`
	InterceptRules       []TaskInterceptRuleInput `json:"intercept_rules,omitempty"`
	TargetGate           json.RawMessage          `json:"target_gate,omitempty"`
	Turbo                bool                     `json:"turbo,omitempty"`
	OperatorUsername     string                   `json:"-"`
	ClientIP             string                   `json:"-"`
}

// ParseTargetGateMode normalizes a target_gate JSON value to auto, on or off.
// It accepts auto/on/off strings (including true/false and enabled/disabled)
// and JSON booleans.
func ParseTargetGateMode(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "auto", nil
	}
	var enabled bool
	if err := json.Unmarshal(trimmed, &enabled); err == nil {
		if enabled {
			return "on", nil
		}
		return "off", nil
	}
	var text string
	if err := json.Unmarshal(trimmed, &text); err == nil {
		switch strings.ToLower(strings.TrimSpace(text)) {
		case "auto":
			return "auto", nil
		case "on", "true", "enabled":
			return "on", nil
		case "off", "false", "disabled":
			return "off", nil
		}
	}
	return "", fmt.Errorf("target_gate must be auto, true or false")
}

// requestActor returns the operator username and client IP for audit entries.
func requestActor(ginCtx *gin.Context) (string, string) {
	username := "unknown"
	if principal, ok := PrincipalFromContext(ginCtx); ok && strings.TrimSpace(principal.Username) != "" {
		username = principal.Username
	}
	clientIP := ""
	if ginCtx != nil && ginCtx.Request != nil {
		clientIP = remoteClientIP(ginCtx.Request)
	}
	return username, clientIP
}

// TaskInterceptRuleInput defines a task-scoped asset allow/block rule on task creation.
type TaskInterceptRuleInput struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

// DeleteTaskOptions controls cleanup of data outside the task's exploration graph.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// BatchTaskControlRequest pauses or resumes multiple tasks at once.
type BatchTaskControlRequest struct {
	TaskIDs []string `json:"task_ids"`
	Action  string   `json:"action"`
}

// UpdateTaskLLMProfilesRequest updates a task's ordered LLM profile chain.
type UpdateTaskLLMProfilesRequest struct {
	LLMProfileIDs      []int64 `json:"llm_profile_ids"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
	LLMRotate          *bool   `json:"llm_rotate,omitempty"`
}

// IntentControlRequest pauses, resumes, or cancels one worker intent.
type IntentControlRequest struct {
	Action string `json:"action"`
	Reason string `json:"reason"`
	Mode   string `json:"mode"`
}

// WorkerMessageRequest sends a human-authored continuation message to a paused worker.
type WorkerMessageRequest struct {
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

// TaskScopeRequest adds a manual scope target to a task.
type TaskScopeRequest struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// TaskScopeApproveRequest promotes selected pending scope IDs, or every pending row
// when ApproveAll is true, to operator-approved.
type TaskScopeApproveRequest struct {
	ScopeIDs   []int64 `json:"scope_ids,omitempty"`
	ScopeID    int64   `json:"scope_id,omitempty"`
	IDs        []int64 `json:"ids,omitempty"`
	ID         int64   `json:"id,omitempty"`
	ApproveAll bool    `json:"approve_all,omitempty"`
}

// TaskScopeApprovalService extends TaskService with operator scope approval so
// lightweight TaskService stubs remain valid.
type TaskScopeApprovalService interface {
	ApproveTaskScope(id string, req TaskScopeApproveRequest) (any, error)
}

// TaskEgressService extends TaskService with the task egress allowlist and audit view.
type TaskEgressService interface {
	TaskEgress(id string) (any, error)
}

// GoalRequest creates or updates a manual task goal.
type GoalRequest struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// ConstraintRequest creates or updates a task operating constraint.
type ConstraintRequest struct {
	Text string `json:"text"`
	Kind string `json:"kind"`
}

// TaskCredentialService extends TaskService with the per-task credential vault.
// It is kept as a separate interface so lightweight TaskService stubs stay valid.
type TaskCredentialService interface {
	ListTaskCredentials(id string, reveal bool) (any, error)
	AddTaskCredential(id string, req TaskCredentialRequest) (any, error)
	DeleteTaskCredential(id string, credentialID int64) error
}

// TaskCompanyFilterService extends TaskService with server-side company filtering.
type TaskCompanyFilterService interface {
	ListTasksForCompany(companyID int64) (any, string, error)
}

// TaskCredentialRequest creates a credential row in a task's vault.
type TaskCredentialRequest struct {
	Label    string `json:"label"`
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Notes    string `json:"notes"`
}

// TaskHandler adapts Gin task, intent, scope, goal, and constraint requests to TaskService.
type TaskHandler struct {
	service TaskService
}

// NewTaskHandler constructs a TaskHandler backed by service.
func NewTaskHandler(service TaskService) *TaskHandler {
	return &TaskHandler{service: service}
}

// RegisterRoutes mounts the task lifecycle, control, intent, scope, goal, and constraint routes.
func (handler *TaskHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/tasks", handler.listTasks)
	engine.POST("/api/tasks", handler.createTask)
	engine.POST("/api/tasks/control/batch", handler.controlTasksBatch)
	engine.POST("/api/active", handler.setActive)

	engine.GET("/api/tasks/:id", handler.getTask)
	engine.DELETE("/api/tasks/:id", handler.deleteTask)
	engine.POST("/api/tasks/:id/control", handler.controlTask)
	engine.PUT("/api/tasks/:id/llm", handler.updateTaskLLMProfiles)
	engine.GET("/api/tasks/:id/coverage", handler.taskCoverage)
	engine.GET("/api/tasks/:id/coverage-graph", handler.taskCoverageGraph)
	engine.GET("/api/tasks/:id/asset-refs", handler.taskAssetRefs)
	engine.GET("/api/tasks/:id/egress", handler.taskEgress)

	engine.POST("/api/tasks/:id/intents/rerun-blocked", handler.rerunBlockedIntents)
	engine.POST("/api/tasks/:id/intents/:iid/control", handler.controlIntent)
	engine.POST("/api/tasks/:id/intents/:iid/messages", handler.sendWorkerMessage)
	engine.POST("/api/tasks/:id/intents/:iid/rerun", handler.rerunIntent)

	engine.GET("/api/tasks/:id/scope", handler.listTaskScope)
	engine.POST("/api/tasks/:id/scope", handler.addTaskScope)
	engine.POST("/api/tasks/:id/scope/approve", handler.approveTaskScope)
	engine.DELETE("/api/tasks/:id/scope/:sid", handler.deleteTaskScope)

	engine.GET("/api/tasks/:id/goals", handler.listGoals)
	engine.POST("/api/tasks/:id/goals", handler.addGoal)
	engine.PATCH("/api/tasks/:id/goals/:gid", handler.editGoal)
	engine.DELETE("/api/tasks/:id/goals/:gid", handler.deleteGoal)

	engine.GET("/api/tasks/:id/constraints", handler.listConstraints)
	engine.POST("/api/tasks/:id/constraints", handler.addConstraint)
	engine.PATCH("/api/tasks/:id/constraints/:cid", handler.editConstraint)
	engine.DELETE("/api/tasks/:id/constraints/:cid", handler.deleteConstraint)

	engine.GET("/api/tasks/:id/credentials", handler.listTaskCredentials)
	engine.POST("/api/tasks/:id/credentials", handler.addTaskCredential)
	engine.DELETE("/api/tasks/:id/credentials", handler.deleteTaskCredentialFromRequest)
	engine.DELETE("/api/tasks/:id/credentials/:cid", handler.deleteTaskCredential)
}

func (handler *TaskHandler) listTasks(ginCtx *gin.Context) {
	company := parseCompanyQuery(ginCtx)
	if company.Provided {
		if !company.Valid {
			WriteJSON(ginCtx, http.StatusOK, map[string]any{"tasks": []any{}, "active": ""})
			return
		}
		filtered, ok := handler.service.(TaskCompanyFilterService)
		if !ok {
			WriteJSON(ginCtx, http.StatusOK, map[string]any{"tasks": []any{}, "active": ""})
			return
		}
		tasks, active, err := filtered.ListTasksForCompany(company.ID)
		if err != nil {
			WriteError(ginCtx, err)
			return
		}
		WriteJSON(ginCtx, http.StatusOK, map[string]any{"tasks": tasks, "active": active})
		return
	}
	tasks, active, err := handler.service.ListTasks()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"tasks": tasks, "active": active})
}

func (handler *TaskHandler) createTask(ginCtx *gin.Context) {
	var req CreateTaskRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	req.OperatorUsername, req.ClientIP = requestActor(ginCtx)
	task, err := handler.service.CreateTask(req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusCreated, task)
}

func (handler *TaskHandler) getTask(ginCtx *gin.Context) {
	task, err := handler.service.GetTask(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, task)
}

func (handler *TaskHandler) deleteTask(ginCtx *gin.Context) {
	var opts DeleteTaskOptions
	if err := BindJSON(ginCtx, 0, &opts, AllowEmptyBody()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.DeleteTask(ginCtx.Request.Context(), ginCtx.Param("id"), opts)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskHandler) controlTasksBatch(ginCtx *gin.Context) {
	var req BatchTaskControlRequest
	if err := BindJSON(ginCtx, maxBatchTaskControlBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ControlTasksBatch(req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"items": result})
}

func (handler *TaskHandler) controlTask(ginCtx *gin.Context) {
	var req struct {
		Action string `json:"action"`
	}
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ControlTask(ginCtx.Param("id"), req.Action)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskHandler) updateTaskLLMProfiles(ginCtx *gin.Context) {
	var req UpdateTaskLLMProfilesRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.UpdateTaskLLMProfiles(ginCtx.Param("id"), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskHandler) setActive(ginCtx *gin.Context) {
	var req struct {
		ID string `json:"id"`
	}
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if err := handler.service.SetActiveTask(req.ID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"active": req.ID})
}

func (handler *TaskHandler) taskCoverage(ginCtx *gin.Context) {
	coverage, err := handler.service.TaskCoverage(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, coverage)
}

func (handler *TaskHandler) taskCoverageGraph(ginCtx *gin.Context) {
	graph, err := handler.service.TaskCoverageGraph(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, graph)
}

func (handler *TaskHandler) taskEgress(ginCtx *gin.Context) {
	service, ok := handler.service.(TaskEgressService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "task egress is unavailable"})
		return
	}
	payload, err := service.TaskEgress(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *TaskHandler) taskAssetRefs(ginCtx *gin.Context) {
	assetID, err := strconv.ParseInt(ginCtx.Query("asset_id"), 10, 64)
	if err != nil || assetID <= 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "asset_id is required"})
		return
	}
	intents, facts, findings, err := handler.service.TaskAssetRefs(ginCtx.Param("id"), assetID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{
		"intents":  intents,
		"facts":    facts,
		"findings": findings,
	})
}

func (handler *TaskHandler) controlIntent(ginCtx *gin.Context) {
	intentID, ok := parsePositivePathInt64(ginCtx, "iid", "bad intent id")
	if !ok {
		return
	}
	var req IntentControlRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ControlIntent(ginCtx.Request.Context(), ginCtx.Param("id"), intentID, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskHandler) sendWorkerMessage(ginCtx *gin.Context) {
	intentID, ok := parsePositivePathInt64(ginCtx, "iid", "bad intent id")
	if !ok {
		return
	}
	var req WorkerMessageRequest
	if err := BindJSON(ginCtx, maxWorkerMessageBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SendWorkerMessage(ginCtx.Param("id"), intentID, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskHandler) rerunIntent(ginCtx *gin.Context) {
	intentID, ok := parsePositivePathInt64(ginCtx, "iid", "bad intent id")
	if !ok {
		return
	}
	result, err := handler.service.RerunIntent(ginCtx.Param("id"), intentID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskHandler) rerunBlockedIntents(ginCtx *gin.Context) {
	result, err := handler.service.RerunBlockedIntents(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskHandler) listTaskScope(ginCtx *gin.Context) {
	scope, err := handler.service.ListTaskScope(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"scope": scope})
}

func (handler *TaskHandler) addTaskScope(ginCtx *gin.Context) {
	var req TaskScopeRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	entry, err := handler.service.AddTaskScope(ginCtx.Param("id"), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, entry)
}

func (handler *TaskHandler) approveTaskScope(ginCtx *gin.Context) {
	service, ok := handler.service.(TaskScopeApprovalService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "task scope approval is unavailable"})
		return
	}
	var req TaskScopeApproveRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := service.ApproveTaskScope(ginCtx.Param("id"), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskHandler) deleteTaskScope(ginCtx *gin.Context) {
	scopeID, ok := parsePositivePathInt64(ginCtx, "sid", "invalid scope id")
	if !ok {
		return
	}
	if err := handler.service.DeleteTaskScope(ginCtx.Param("id"), scopeID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]bool{"ok": true})
}

func (handler *TaskHandler) listGoals(ginCtx *gin.Context) {
	goals, err := handler.service.ListGoals(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"goals": goals})
}

func (handler *TaskHandler) addGoal(ginCtx *gin.Context) {
	taskID := ginCtx.Param("id")
	if err := handler.service.CheckTaskExists(taskID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var req GoalRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	goal, err := handler.service.AddGoal(taskID, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, goal)
}

func (handler *TaskHandler) editGoal(ginCtx *gin.Context) {
	taskID := ginCtx.Param("id")
	if err := handler.service.CheckTaskExists(taskID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	goalID, ok := parsePositivePathInt64(ginCtx, "gid", "bad goal id")
	if !ok {
		return
	}
	var req GoalRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	goal, err := handler.service.EditGoal(taskID, goalID, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, goal)
}

func (handler *TaskHandler) deleteGoal(ginCtx *gin.Context) {
	goalID, ok := parsePositivePathInt64(ginCtx, "gid", "bad goal id")
	if !ok {
		return
	}
	if err := handler.service.DeleteGoal(ginCtx.Param("id"), goalID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]bool{"ok": true})
}

func (handler *TaskHandler) listConstraints(ginCtx *gin.Context) {
	constraints, err := handler.service.ListConstraints(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"constraints": constraints})
}

func (handler *TaskHandler) addConstraint(ginCtx *gin.Context) {
	taskID := ginCtx.Param("id")
	if err := handler.service.CheckTaskExists(taskID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var req ConstraintRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	constraint, err := handler.service.AddConstraint(taskID, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, constraint)
}

func (handler *TaskHandler) editConstraint(ginCtx *gin.Context) {
	taskID := ginCtx.Param("id")
	if err := handler.service.CheckTaskExists(taskID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	constraintID, ok := parsePositivePathInt64(ginCtx, "cid", "bad constraint id")
	if !ok {
		return
	}
	var req ConstraintRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	constraint, err := handler.service.EditConstraint(taskID, constraintID, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, constraint)
}

func (handler *TaskHandler) deleteConstraint(ginCtx *gin.Context) {
	constraintID, ok := parsePositivePathInt64(ginCtx, "cid", "bad constraint id")
	if !ok {
		return
	}
	if err := handler.service.DeleteConstraint(ginCtx.Param("id"), constraintID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]bool{"ok": true})
}

func (handler *TaskHandler) listTaskCredentials(ginCtx *gin.Context) {
	service, ok := handler.service.(TaskCredentialService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "task credentials are unavailable"})
		return
	}
	reveal := ginCtx.Query("reveal")
	revealPasswords := reveal == "1" || strings.EqualFold(reveal, "true")
	credentials, err := service.ListTaskCredentials(ginCtx.Param("id"), revealPasswords)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"credentials": credentials})
}

func (handler *TaskHandler) addTaskCredential(ginCtx *gin.Context) {
	service, ok := handler.service.(TaskCredentialService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "task credentials are unavailable"})
		return
	}
	var req TaskCredentialRequest
	if err := BindJSON(ginCtx, maxTaskCredentialBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	credential, err := service.AddTaskCredential(ginCtx.Param("id"), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, credential)
}

func (handler *TaskHandler) deleteTaskCredential(ginCtx *gin.Context) {
	service, ok := handler.service.(TaskCredentialService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "task credentials are unavailable"})
		return
	}
	credentialID, ok := parsePositivePathInt64(ginCtx, "cid", "bad credential id")
	if !ok {
		return
	}
	if err := service.DeleteTaskCredential(ginCtx.Param("id"), credentialID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]bool{"ok": true})
}

func (handler *TaskHandler) deleteTaskCredentialFromRequest(ginCtx *gin.Context) {
	service, ok := handler.service.(TaskCredentialService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "task credentials are unavailable"})
		return
	}
	var req struct {
		ID           int64 `json:"id"`
		CredentialID int64 `json:"credential_id"`
	}
	if err := BindJSON(ginCtx, maxTaskCredentialBytes, &req, AllowEmptyBody()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	credentialID := req.CredentialID
	if credentialID == 0 {
		credentialID = req.ID
	}
	if credentialID == 0 {
		if parsed, err := strconv.ParseInt(ginCtx.Query("credential_id"), 10, 64); err == nil {
			credentialID = parsed
		} else if parsed, err := strconv.ParseInt(ginCtx.Query("id"), 10, 64); err == nil {
			credentialID = parsed
		}
	}
	if credentialID <= 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad credential id"})
		return
	}
	if err := service.DeleteTaskCredential(ginCtx.Param("id"), credentialID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]bool{"ok": true})
}
