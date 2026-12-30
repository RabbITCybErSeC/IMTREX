package api

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
)

const maxProxyPoolBodyBytes int64 = 32 << 10

type ProxyPoolService interface {
	ListProxyPool(ctx context.Context) (any, error)
	CreateProxyPool(ctx context.Context, req ProxyPoolRequest) (any, error)
	UpdateProxyPool(ctx context.Context, id int64, req ProxyPoolRequest) (any, error)
	DeleteProxyPool(ctx context.Context, id int64) error
	ActivateProxyPool(ctx context.Context, id int64) (any, error)
	CheckProxyPool(ctx context.Context, id int64) (any, error)
}

type ProxyPoolRequest struct {
	Label   *string `json:"label"`
	Address *string `json:"address"`
	Enabled *bool   `json:"enabled"`
}

type ProxyPoolHandler struct {
	service ProxyPoolService
}

func NewProxyPoolHandler(service ProxyPoolService) *ProxyPoolHandler {
	return &ProxyPoolHandler{service: service}
}

func (handler *ProxyPoolHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/proxy-pool", handler.listProxyPool)
	engine.POST("/api/proxy-pool", handler.createProxyPool)
	engine.PATCH("/api/proxy-pool/:id", handler.updateProxyPool)
	engine.DELETE("/api/proxy-pool/:id", handler.deleteProxyPool)
	engine.POST("/api/proxy-pool/:id/activate", handler.activateProxyPool)
	engine.POST("/api/proxy-pool/:id/check", handler.checkProxyPool)
}

func (handler *ProxyPoolHandler) listProxyPool(ginCtx *gin.Context) {
	entries, err := handler.service.ListProxyPool(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"proxies": entries, "entries": entries})
}

func (handler *ProxyPoolHandler) createProxyPool(ginCtx *gin.Context) {
	var req ProxyPoolRequest
	if err := BindJSON(ginCtx, maxProxyPoolBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	entry, err := handler.service.CreateProxyPool(ginCtx.Request.Context(), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, entry)
}

func (handler *ProxyPoolHandler) updateProxyPool(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid proxy pool id")
	if !ok {
		return
	}
	var req ProxyPoolRequest
	if err := BindJSON(ginCtx, maxProxyPoolBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	entry, err := handler.service.UpdateProxyPool(ginCtx.Request.Context(), id, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, entry)
}

func (handler *ProxyPoolHandler) deleteProxyPool(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid proxy pool id")
	if !ok {
		return
	}
	if err := handler.service.DeleteProxyPool(ginCtx.Request.Context(), id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

func (handler *ProxyPoolHandler) activateProxyPool(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid proxy pool id")
	if !ok {
		return
	}
	report, err := handler.service.ActivateProxyPool(ginCtx.Request.Context(), id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, report)
}

func (handler *ProxyPoolHandler) checkProxyPool(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid proxy pool id")
	if !ok {
		return
	}
	result, err := handler.service.CheckProxyPool(ginCtx.Request.Context(), id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}
