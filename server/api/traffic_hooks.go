package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/traffic/hookvm"
	"github.com/gin-gonic/gin"
)

const maxTrafficHookBodyBytes int64 = 4 << 20

// TrafficHookRequest is the create/update payload for one tampering hook.
// Pointer fields distinguish an omitted update value from an empty one. Enabled
// is ignored on create because newly created hooks always start disabled.
type TrafficHookRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Phase       *string `json:"phase,omitempty"`
	Source      *string `json:"source,omitempty"`
	Enabled     *bool   `json:"enabled,omitempty"`
}

type TrafficHookToggleRequest struct {
	Enabled *bool `json:"enabled,omitempty"`
}

type TrafficHookRollbackRequest struct {
	Version int `json:"version"`
}

// TrafficHookDryRunRequest runs a hook against a captured exchange id or a
// synthetic request/response pair. Source optionally previews unsaved code.
type TrafficHookDryRunRequest struct {
	ExchangeID string               `json:"exchange_id,omitempty"`
	ID         string               `json:"id,omitempty"`
	Phase      string               `json:"phase,omitempty"`
	Source     *string              `json:"source,omitempty"`
	Request    *hookvm.HookRequest  `json:"request,omitempty"`
	Response   *hookvm.HookResponse `json:"response,omitempty"`
}

// TrafficHookService implements hook CRUD, toggle, version history, rollback,
// and bounded dry-run execution.
type TrafficHookService interface {
	ListTrafficHooks(ctx context.Context) (any, error)
	GetTrafficHook(ctx context.Context, id int64) (any, error)
	CreateTrafficHook(ctx context.Context, request TrafficHookRequest) (any, error)
	UpdateTrafficHook(ctx context.Context, id int64, request TrafficHookRequest) (any, error)
	DeleteTrafficHook(ctx context.Context, id int64) error
	ToggleTrafficHook(ctx context.Context, id int64, enabled *bool) (any, error)
	ListTrafficHookVersions(ctx context.Context, id int64) (any, error)
	RollbackTrafficHook(ctx context.Context, id int64, version int) (any, error)
	DryRunTrafficHook(ctx context.Context, id int64, request TrafficHookDryRunRequest) (any, error)
}

type TrafficHookHandler struct {
	service TrafficHookService
}

func NewTrafficHookHandler(service TrafficHookService) *TrafficHookHandler {
	return &TrafficHookHandler{service: service}
}

func (handler *TrafficHookHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/traffic/hooks", handler.listHooks)
	engine.POST("/api/traffic/hooks", handler.createHook)
	engine.GET("/api/traffic/hooks/:id", handler.getHook)
	engine.PUT("/api/traffic/hooks/:id", handler.updateHook)
	engine.PATCH("/api/traffic/hooks/:id", handler.updateHook)
	engine.DELETE("/api/traffic/hooks/:id", handler.deleteHook)
	engine.POST("/api/traffic/hooks/:id/toggle", handler.toggleHook)
	engine.PATCH("/api/traffic/hooks/:id/toggle", handler.toggleHook)
	engine.GET("/api/traffic/hooks/:id/versions", handler.listVersions)
	engine.POST("/api/traffic/hooks/:id/rollback", handler.rollbackHook)
	engine.POST("/api/traffic/hooks/:id/versions/:version/rollback", handler.rollbackHookVersion)
	engine.POST("/api/traffic/hooks/:id/dry-run", handler.dryRunHook)
}

func (handler *TrafficHookHandler) listHooks(ginCtx *gin.Context) {
	payload, err := handler.service.ListTrafficHooks(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *TrafficHookHandler) getHook(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic hook id")
	if !ok {
		return
	}
	hook, err := handler.service.GetTrafficHook(ginCtx.Request.Context(), id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, hook)
}

func (handler *TrafficHookHandler) createHook(ginCtx *gin.Context) {
	var request TrafficHookRequest
	if err := BindJSON(ginCtx, maxTrafficHookBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	hook, err := handler.service.CreateTrafficHook(ginCtx.Request.Context(), request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, hook)
}

func (handler *TrafficHookHandler) updateHook(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic hook id")
	if !ok {
		return
	}
	var request TrafficHookRequest
	if err := BindJSON(ginCtx, maxTrafficHookBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	hook, err := handler.service.UpdateTrafficHook(ginCtx.Request.Context(), id, request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, hook)
}

func (handler *TrafficHookHandler) deleteHook(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic hook id")
	if !ok {
		return
	}
	if err := handler.service.DeleteTrafficHook(ginCtx.Request.Context(), id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

func (handler *TrafficHookHandler) toggleHook(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic hook id")
	if !ok {
		return
	}
	var request TrafficHookToggleRequest
	if err := BindJSON(ginCtx, maxTrafficHookBodyBytes, &request, AllowEmptyBody()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	hook, err := handler.service.ToggleTrafficHook(ginCtx.Request.Context(), id, request.Enabled)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, hook)
}

func (handler *TrafficHookHandler) listVersions(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic hook id")
	if !ok {
		return
	}
	payload, err := handler.service.ListTrafficHookVersions(ginCtx.Request.Context(), id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *TrafficHookHandler) rollbackHook(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic hook id")
	if !ok {
		return
	}
	var request TrafficHookRollbackRequest
	if err := BindJSON(ginCtx, maxTrafficHookBodyBytes, &request, AllowEmptyBody()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	version := request.Version
	if version == 0 {
		version, _ = strconv.Atoi(strings.TrimSpace(ginCtx.Query("version")))
	}
	if version <= 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "hook version must be a positive integer"})
		return
	}
	hook, err := handler.service.RollbackTrafficHook(ginCtx.Request.Context(), id, version)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, hook)
}

func (handler *TrafficHookHandler) rollbackHookVersion(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic hook id")
	if !ok {
		return
	}
	version, ok := parsePositivePathInt64(ginCtx, "version", "invalid hook version")
	if !ok {
		return
	}
	hook, err := handler.service.RollbackTrafficHook(ginCtx.Request.Context(), id, int(version))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, hook)
}

func (handler *TrafficHookHandler) dryRunHook(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic hook id")
	if !ok {
		return
	}
	var request TrafficHookDryRunRequest
	if err := BindJSON(ginCtx, maxTrafficHookBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.DryRunTrafficHook(ginCtx.Request.Context(), id, request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}
