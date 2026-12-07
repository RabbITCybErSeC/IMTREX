package api

import (
	"context"
	"net/http"
	"strconv"

	"github.com/RabbITCybErSeC/IMTREX/notify"
	"github.com/gin-gonic/gin"
)

// NotifyService defines the business operations for notification channels and
// delivery history.
type NotifyService interface {
	Meta(ctx context.Context) (map[string]any, error)
	ListChannels(ctx context.Context) (any, error)
	CreateChannel(ctx context.Context, req NotifyChannelRequest) (int64, error)
	UpdateChannel(ctx context.Context, id int64, req NotifyChannelRequest) (int64, error)
	DeleteChannel(ctx context.Context, id int64) error
	TestChannel(ctx context.Context, id int64) (int64, error)
	ListDeliveries(ctx context.Context, state string, eventKind string, channelID int64, page int, pageSize int) (any, int64, error)
	RetryDelivery(ctx context.Context, id int64) error
}

// NotifyChannelRequest carries fields for creating or patching a notification channel.
type NotifyChannelRequest struct {
	Name       *string        `json:"name"`
	Kind       *string        `json:"kind"`
	Enabled    *bool          `json:"enabled"`
	Mode       *string        `json:"mode"`
	Config     map[string]any `json:"config"`
	Filter     *notify.Filter `json:"filter"`
	RatePerMin *int           `json:"rate_per_min"`
}

// NotifyHandler adapts Gin requests to NotifyService.
type NotifyHandler struct {
	service NotifyService
}

// NewNotifyHandler creates a NotifyHandler.
func NewNotifyHandler(service NotifyService) *NotifyHandler {
	return &NotifyHandler{service: service}
}

// RegisterNotifyRoutes mounts the 8 notification routes onto engine.
func RegisterNotifyRoutes(engine *gin.Engine, service NotifyService) {
	handler := NewNotifyHandler(service)

	engine.GET("/api/notify/meta", handler.meta)
	engine.GET("/api/notify/channels", handler.listChannels)
	engine.POST("/api/notify/channels", handler.createChannel)
	engine.PATCH("/api/notify/channels/:id", handler.updateChannel)
	engine.DELETE("/api/notify/channels/:id", handler.deleteChannel)
	engine.POST("/api/notify/channels/:id/test", handler.testChannel)
	engine.GET("/api/notify/deliveries", handler.listDeliveries)
	engine.POST("/api/notify/deliveries/:id/retry", handler.retryDelivery)
}

func (handler *NotifyHandler) meta(ginCtx *gin.Context) {
	payload, err := handler.service.Meta(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *NotifyHandler) listChannels(ginCtx *gin.Context) {
	channels, err := handler.service.ListChannels(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"channels": channels})
}

func (handler *NotifyHandler) createChannel(ginCtx *gin.Context) {
	var req NotifyChannelRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	id, err := handler.service.CreateChannel(ginCtx.Request.Context(), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"id": id})
}

func (handler *NotifyHandler) updateChannel(ginCtx *gin.Context) {
	id, ok := parsePathInt64(ginCtx, "id", "invalid channel id")
	if !ok {
		return
	}
	var req NotifyChannelRequest
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	updatedID, err := handler.service.UpdateChannel(ginCtx.Request.Context(), id, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"id": updatedID})
}

func (handler *NotifyHandler) deleteChannel(ginCtx *gin.Context) {
	id, ok := parsePathInt64(ginCtx, "id", "invalid channel id")
	if !ok {
		return
	}
	if err := handler.service.DeleteChannel(ginCtx.Request.Context(), id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

func (handler *NotifyHandler) testChannel(ginCtx *gin.Context) {
	id, ok := parsePathInt64(ginCtx, "id", "invalid channel id")
	if !ok {
		return
	}
	latencyMs, err := handler.service.TestChannel(ginCtx.Request.Context(), id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "latency_ms": latencyMs})
}

func (handler *NotifyHandler) listDeliveries(ginCtx *gin.Context) {
	var channelID int64
	if raw := ginCtx.Query("channel_id"); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil {
			channelID = parsed
		}
	}
	page := queryPositiveIntDefault(ginCtx, "page", 1)
	pageSize := queryPositiveIntDefault(ginCtx, "page_size", 50)
	deliveries, total, err := handler.service.ListDeliveries(
		ginCtx.Request.Context(),
		ginCtx.Query("state"),
		ginCtx.Query("event_kind"),
		channelID,
		page,
		pageSize,
	)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{
		"deliveries": deliveries,
		"total":      total,
		"page":       page,
		"page_size":  pageSize,
	})
}

func (handler *NotifyHandler) retryDelivery(ginCtx *gin.Context) {
	id, ok := parsePathInt64(ginCtx, "id", "invalid delivery id")
	if !ok {
		return
	}
	if err := handler.service.RetryDelivery(ginCtx.Request.Context(), id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

func parsePathInt64(ginCtx *gin.Context, param string, invalidMsg string) (int64, bool) {
	id, err := strconv.ParseInt(ginCtx.Param(param), 10, 64)
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: invalidMsg})
		return 0, false
	}
	return id, true
}

func queryPositiveIntDefault(ginCtx *gin.Context, key string, fallback int) int {
	raw := ginCtx.Query(key)
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
