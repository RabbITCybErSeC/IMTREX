package api

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
)

const maxChatBridgeBodyBytes = 64 << 10

// ChatBridgeService defines chat bridge configuration operations.
type ChatBridgeService interface {
	ListBridges(ctx context.Context) (any, error)
	CreateBridge(ctx context.Context, req ChatBridgeRequest) (any, error)
	UpdateBridge(ctx context.Context, id string, req ChatBridgeRequest) (any, error)
	DeleteBridge(ctx context.Context, id string) error
}

// ChatBridgeRequest carries fields for creating or patching a chat bridge.
// Omitted pointer fields keep their stored value on update.
type ChatBridgeRequest struct {
	Kind           string    `json:"kind,omitempty"`
	Name           *string   `json:"name,omitempty"`
	Enabled        *bool     `json:"enabled,omitempty"`
	BotToken       *string   `json:"bot_token,omitempty"`
	AllowedChatIDs *[]string `json:"allowed_chat_ids,omitempty"`
	AllowedUserIDs *[]string `json:"allowed_user_ids,omitempty"`
	ShareText      *bool     `json:"share_text,omitempty"`
}

// ChatBridgeHandler adapts Gin requests to ChatBridgeService.
type ChatBridgeHandler struct {
	service ChatBridgeService
}

func NewChatBridgeHandler(service ChatBridgeService) *ChatBridgeHandler {
	return &ChatBridgeHandler{service: service}
}

// RegisterRoutes mounts the chat bridge management routes onto engine.
func (handler *ChatBridgeHandler) RegisterRoutes(engine *gin.Engine) {
	// Chat bridges are managed directly through PocketBase; no Gin CRUD routes remain.
}

// RegisterChatBridgeRoutes mounts the chat bridge management routes for the
// server wiring without exposing the handler type.
func RegisterChatBridgeRoutes(engine *gin.Engine, service ChatBridgeService) {
	NewChatBridgeHandler(service).RegisterRoutes(engine)
}

func (handler *ChatBridgeHandler) listBridges(ginCtx *gin.Context) {
	bridges, err := handler.service.ListBridges(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"bridges": bridges})
}

func (handler *ChatBridgeHandler) createBridge(ginCtx *gin.Context) {
	var req ChatBridgeRequest
	if err := BindJSON(ginCtx, maxChatBridgeBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	bridge, err := handler.service.CreateBridge(ginCtx.Request.Context(), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, bridge)
}

func (handler *ChatBridgeHandler) updateBridge(ginCtx *gin.Context) {
	id, ok := parsePathID(ginCtx, "id", "invalid chat bridge id")
	if !ok {
		return
	}
	var req ChatBridgeRequest
	if err := BindJSON(ginCtx, maxChatBridgeBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	bridge, err := handler.service.UpdateBridge(ginCtx.Request.Context(), id, req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, bridge)
}

func (handler *ChatBridgeHandler) deleteBridge(ginCtx *gin.Context) {
	id, ok := parsePathID(ginCtx, "id", "invalid chat bridge id")
	if !ok {
		return
	}
	if err := handler.service.DeleteBridge(ginCtx.Request.Context(), id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}
