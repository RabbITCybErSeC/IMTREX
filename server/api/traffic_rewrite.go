package api

import (
	"context"
	"net/http"

	"github.com/RabbITCybErSeC/IMTREX/traffic"
	"github.com/gin-gonic/gin"
)

const maxTrafficRewriteBodyBytes int64 = 256 << 10

// TrafficRewriteRuleRequest is the create/update payload for one rewrite rule.
// Pointer fields distinguish an omitted update value from an empty one. Enabled
// is ignored on create because new rules always start disabled.
type TrafficRewriteRuleRequest struct {
	Name     *string            `json:"name,omitempty"`
	Enabled  *bool              `json:"enabled,omitempty"`
	Priority *int               `json:"priority,omitempty"`
	Phase    *string            `json:"phase,omitempty"`
	Matchers *[]traffic.Matcher `json:"matchers,omitempty"`
	Actions  *[]traffic.Action  `json:"actions,omitempty"`
}

type TrafficRewriteToggleRequest struct {
	Enabled *bool `json:"enabled,omitempty"`
}

// TrafficRewriteService implements rewrite-rule CRUD, toggle and the rewritten
// traffic listing enhancement.
type TrafficRewriteService interface {
	ListTrafficRewriteRules(ctx context.Context) (any, error)
	GetTrafficRewriteRule(ctx context.Context, id int64) (any, error)
	CreateTrafficRewriteRule(ctx context.Context, request TrafficRewriteRuleRequest) (any, error)
	UpdateTrafficRewriteRule(ctx context.Context, id int64, request TrafficRewriteRuleRequest) (any, error)
	DeleteTrafficRewriteRule(ctx context.Context, id int64) error
	ToggleTrafficRewriteRule(ctx context.Context, id int64, enabled *bool) (any, error)
	GetTrafficWithRewrite(ctx context.Context, query TrafficPageQuery, rewritten string) (map[string]any, error)
}

type TrafficRewriteHandler struct {
	service TrafficRewriteService
}

func NewTrafficRewriteHandler(service TrafficRewriteService) *TrafficRewriteHandler {
	return &TrafficRewriteHandler{service: service}
}

// RegisterRoutes installs the rewrite-rule routes and the GET /api/traffic
// middleware that adds rewrite counters and the rewritten=all|rewritten|original
// filter. It must be registered before the exploration handler so the
// middleware wraps the traffic route.
func (handler *TrafficRewriteHandler) RegisterRoutes(engine *gin.Engine) {
	engine.Use(handler.rewrittenTrafficMiddleware())
	engine.GET("/api/traffic/rewrite-rules", handler.listRules)
	engine.POST("/api/traffic/rewrite-rules", handler.createRule)
	engine.GET("/api/traffic/rewrite-rules/:id", handler.getRule)
	engine.PUT("/api/traffic/rewrite-rules/:id", handler.updateRule)
	engine.PATCH("/api/traffic/rewrite-rules/:id", handler.updateRule)
	engine.DELETE("/api/traffic/rewrite-rules/:id", handler.deleteRule)
	engine.POST("/api/traffic/rewrite-rules/:id/toggle", handler.toggleRule)
	engine.PATCH("/api/traffic/rewrite-rules/:id/toggle", handler.toggleRule)
}

func (handler *TrafficRewriteHandler) rewrittenTrafficMiddleware() gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		request := ginCtx.Request
		if request == nil || request.URL == nil || request.Method != http.MethodGet || request.URL.Path != "/api/traffic" {
			ginCtx.Next()
			return
		}
		query := TrafficPageQuery{
			Page:    queryIntDefault(ginCtx, "page", 0),
			Size:    queryIntDefault(ginCtx, "size", 100),
			Host:    ginCtx.Query("host"),
			Method:  ginCtx.Query("method"),
			Keyword: ginCtx.Query("q"),
			Body:    ginCtx.Query("body"),
			Path:    ginCtx.Query("path"),
			Status:  ginCtx.Query("status"),
			RespMin: int64(queryIntDefault(ginCtx, "resp_min", -1)),
			RespMax: int64(queryIntDefault(ginCtx, "resp_max", -1)),
			Sort:    ginCtx.Query("sort"),
			Order:   ginCtx.Query("order"),
			TaskID:  ginCtx.Query("task_id"),
			Company: ginCtx.Query("company"),
		}
		payload, err := handler.service.GetTrafficWithRewrite(request.Context(), query, ginCtx.Query("rewritten"))
		if err != nil {
			WriteError(ginCtx, err)
			ginCtx.Abort()
			return
		}
		WriteJSON(ginCtx, http.StatusOK, payload)
		ginCtx.Abort()
	}
}

func (handler *TrafficRewriteHandler) listRules(ginCtx *gin.Context) {
	payload, err := handler.service.ListTrafficRewriteRules(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *TrafficRewriteHandler) getRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic rewrite rule id")
	if !ok {
		return
	}
	rule, err := handler.service.GetTrafficRewriteRule(ginCtx.Request.Context(), id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *TrafficRewriteHandler) createRule(ginCtx *gin.Context) {
	var request TrafficRewriteRuleRequest
	if err := BindJSON(ginCtx, maxTrafficRewriteBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.CreateTrafficRewriteRule(ginCtx.Request.Context(), request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *TrafficRewriteHandler) updateRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic rewrite rule id")
	if !ok {
		return
	}
	var request TrafficRewriteRuleRequest
	if err := BindJSON(ginCtx, maxTrafficRewriteBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.UpdateTrafficRewriteRule(ginCtx.Request.Context(), id, request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}

func (handler *TrafficRewriteHandler) deleteRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic rewrite rule id")
	if !ok {
		return
	}
	if err := handler.service.DeleteTrafficRewriteRule(ginCtx.Request.Context(), id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

func (handler *TrafficRewriteHandler) toggleRule(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid traffic rewrite rule id")
	if !ok {
		return
	}
	var request TrafficRewriteToggleRequest
	if err := BindJSON(ginCtx, maxTrafficRewriteBodyBytes, &request, AllowEmptyBody()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	rule, err := handler.service.ToggleTrafficRewriteRule(ginCtx.Request.Context(), id, request.Enabled)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rule)
}
