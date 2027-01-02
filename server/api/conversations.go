package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/gin-gonic/gin"
)

const maxConversationBodyBytes = 64 << 10

type ConversationService interface {
	CheckReady() error
	CheckTaskChatReady(taskID string) error
	CheckConversationExists(id string) error
	SearchMentions(ctx context.Context, kind, query, cursor string) (any, error)
	SendTaskChat(taskID string, request TaskChatRequest) (TaskChatResult, error)
	TaskChatRunning(taskID string) (bool, error)
	StopTaskChat(taskID string) (string, error)
	ListConversations() (any, error)
	CreateConversation(request CreateConversationRequest) (*db.Conversation, error)
	DeleteConversations(request DeleteConversationsRequest) (any, error)
	RenameConversation(id string, request RenameConversationRequest) (*db.Conversation, error)
	UpdateConversationProfile(id string, request ConversationProfileRequest) error
	DeleteConversation(id string) (string, error)
	ConversationMessages(id, rawLimit, since, before string) (any, error)
	SendConversationMessage(id string, request ConversationMessageRequest) error
	StopConversation(id string) (string, error)
	ConversationMessageDetail(id, seq string) (string, error)
}

type SideQuestionService interface {
	CheckSideQuestionParent(parent SideQuestionParent) error
	ListSideQuestions(ctx context.Context, parent SideQuestionParent, before string) (any, error)
	AskSideQuestion(ctx context.Context, parent SideQuestionParent, request SideQuestionRequest) (SideQuestionResult, error)
	ClearSideQuestions(ctx context.Context, parent SideQuestionParent) error
	CancelSideQuestion(ctx context.Context, requestID string) error
	OpenSideEvents(ctx context.Context, requestID string) (SideEventStream, error)
}

type SideQuestionParent struct {
	Kind     string
	ID       string
	IntentID string
}

type SideQuestionRequest struct {
	Question string `json:"question"`
	ClientID string `json:"client_request_id"`
}

type SideQuestionResult struct {
	Exchange any
	Accepted bool
}

type SideEvent struct {
	Sequence int64
	Running  bool
	Exchange any
}

type SideEventStream struct {
	First *SideEvent
	Poll  func(context.Context) (*SideEvent, error)
	Done  <-chan struct{}
}

type ConversationMessageRequest struct {
	Message     string           `json:"message"`
	Attachments []ChatAttachment `json:"attachments,omitempty"`
}

type TaskChatRequest struct {
	Message     string           `json:"message"`
	Attachments []ChatAttachment `json:"attachments,omitempty"`
	Seg         *int             `json:"seg,omitempty"`
}

type TaskChatResult struct {
	Accepted bool
	Reply    string
}

type CreateConversationRequest struct {
	AgentKey     string  `json:"agent_key"`
	Title        string  `json:"title"`
	LLMProfileID *string `json:"llm_profile_id"`
}

type ConversationProfileRequest struct {
	LLMProfileID *string `json:"llm_profile_id"`
}

type RenameConversationRequest struct {
	Title  *string `json:"title"`
	Pinned *bool   `json:"pinned"`
}

type DeleteConversationsRequest struct {
	IDs []string `json:"ids"`
}

type ConversationHandler struct {
	service ConversationService
	side    SideQuestionService
}

func NewConversationHandler(service ConversationService, side SideQuestionService) *ConversationHandler {
	return &ConversationHandler{service: service, side: side}
}

func (handler *ConversationHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/chat/mentions", handler.searchMentions)
	engine.POST("/api/chat", handler.sendTaskChat)
	engine.GET("/api/tasks/:id/chat/status", handler.taskChatStatus)
	engine.POST("/api/tasks/:id/chat/stop", handler.stopTaskChat)
	engine.GET("/api/conversations", handler.listConversations)
	engine.POST("/api/conversations", handler.createConversation)
	engine.POST("/api/conversations/delete/batch", handler.deleteConversations)
	engine.PATCH("/api/conversations/:id", handler.renameConversation)
	engine.PATCH("/api/conversations/:id/profile", handler.updateConversationProfile)
	engine.DELETE("/api/conversations/:id", handler.deleteConversation)
	engine.GET("/api/conversations/:id/messages", handler.conversationMessages)
	engine.POST("/api/conversations/:id/messages", handler.sendConversationMessage)
	engine.POST("/api/conversations/:id/stop", handler.stopConversation)
	engine.GET("/api/conversations/:id/messages/:seq", handler.conversationMessageDetail)

	for _, route := range []struct{ path, kind string }{
		{"/api/conversations/:id/side-questions", "conversation"},
		{"/api/tasks/:id/chat/side-questions", "main"},
		{"/api/tasks/:id/intents/:iid/side-questions", "worker"},
	} {
		engine.GET(route.path, handler.listSideQuestions(route.kind))
		engine.POST(route.path, handler.askSideQuestion(route.kind))
		engine.DELETE(route.path, handler.clearSideQuestions(route.kind))
	}
	engine.GET("/api/side-questions/:requestID/events", handler.sideEvents)
	engine.POST("/api/side-questions/:requestID/cancel", handler.cancelSideQuestion)
}

func (handler *ConversationHandler) searchMentions(ginCtx *gin.Context) {
	result, err := handler.service.SearchMentions(ginCtx.Request.Context(), ginCtx.Query("kind"), ginCtx.Query("q"), ginCtx.Query("cursor"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *ConversationHandler) sendTaskChat(ginCtx *gin.Context) {
	taskID := ginCtx.Query("task")
	if err := handler.service.CheckTaskChatReady(taskID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request TaskChatRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.SendTaskChat(taskID, request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	if result.Accepted {
		WriteJSON(ginCtx, http.StatusAccepted, gin.H{"status": "accepted", "mode": "llm"})
		return
	}
	WriteJSON(ginCtx, http.StatusOK, gin.H{"reply": result.Reply, "mode": "rule"})
}

func (handler *ConversationHandler) taskChatStatus(ginCtx *gin.Context) {
	running, err := handler.service.TaskChatRunning(ginCtx.Param("id"))
	writeResult(ginCtx, http.StatusOK, gin.H{"running": running}, err)
}

func (handler *ConversationHandler) stopTaskChat(ginCtx *gin.Context) {
	status, err := handler.service.StopTaskChat(ginCtx.Param("id"))
	writeResult(ginCtx, http.StatusOK, gin.H{"status": status}, err)
}

func (handler *ConversationHandler) listConversations(ginCtx *gin.Context) {
	items, err := handler.service.ListConversations()
	writeResult(ginCtx, http.StatusOK, gin.H{"conversations": items}, err)
}

func (handler *ConversationHandler) createConversation(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request CreateConversationRequest
	if err := BindJSON(ginCtx, maxConversationBodyBytes, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.CreateConversation(request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *ConversationHandler) deleteConversations(ginCtx *gin.Context) {
	if err := handler.service.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request DeleteConversationsRequest
	if err := BindJSON(ginCtx, maxConversationBodyBytes, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	items, err := handler.service.DeleteConversations(request)
	writeResult(ginCtx, http.StatusOK, gin.H{"items": items}, err)
}

func (handler *ConversationHandler) renameConversation(ginCtx *gin.Context) {
	id := ginCtx.Param("id")
	if err := handler.service.CheckConversationExists(id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request RenameConversationRequest
	if err := BindJSON(ginCtx, maxConversationBodyBytes, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.RenameConversation(id, request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *ConversationHandler) updateConversationProfile(ginCtx *gin.Context) {
	id := ginCtx.Param("id")
	if err := handler.service.CheckConversationExists(id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request ConversationProfileRequest
	if err := BindJSON(ginCtx, maxConversationBodyBytes, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	err := handler.service.UpdateConversationProfile(id, request)
	writeResult(ginCtx, http.StatusOK, gin.H{"ok": true}, err)
}

func (handler *ConversationHandler) deleteConversation(ginCtx *gin.Context) {
	id, err := handler.service.DeleteConversation(ginCtx.Param("id"))
	writeResult(ginCtx, http.StatusOK, gin.H{"deleted": id}, err)
}

func (handler *ConversationHandler) conversationMessages(ginCtx *gin.Context) {
	result, err := handler.service.ConversationMessages(ginCtx.Param("id"), ginCtx.Query("limit"), ginCtx.Query("since"), ginCtx.Query("before"))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *ConversationHandler) sendConversationMessage(ginCtx *gin.Context) {
	id := ginCtx.Param("id")
	if err := handler.service.CheckConversationExists(id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request ConversationMessageRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if err := handler.service.SendConversationMessage(id, request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, gin.H{"status": "accepted"})
}

func (handler *ConversationHandler) stopConversation(ginCtx *gin.Context) {
	status, err := handler.service.StopConversation(ginCtx.Param("id"))
	writeResult(ginCtx, http.StatusOK, gin.H{"status": status}, err)
}

func (handler *ConversationHandler) conversationMessageDetail(ginCtx *gin.Context) {
	detail, err := handler.service.ConversationMessageDetail(ginCtx.Param("id"), ginCtx.Param("seq"))
	writeResult(ginCtx, http.StatusOK, gin.H{"detail": detail}, err)
}

func (handler *ConversationHandler) listSideQuestions(kind string) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		result, err := handler.side.ListSideQuestions(ginCtx.Request.Context(), sideQuestionParent(ginCtx, kind), ginCtx.Query("before"))
		writeResult(ginCtx, http.StatusOK, result, err)
	}
}

func (handler *ConversationHandler) askSideQuestion(kind string) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		parent := sideQuestionParent(ginCtx, kind)
		if err := handler.side.CheckSideQuestionParent(parent); err != nil {
			WriteError(ginCtx, err)
			return
		}
		var request SideQuestionRequest
		if err := BindJSON(ginCtx, 32<<10, &request, AllowTrailing(), InvalidMessage("bad json")); err != nil {
			WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad json", Cause: err})
			return
		}
		result, err := handler.side.AskSideQuestion(ginCtx.Request.Context(), parent, request)
		if err != nil {
			WriteError(ginCtx, err)
			return
		}
		status := http.StatusOK
		if result.Accepted {
			status = http.StatusAccepted
		}
		WriteJSON(ginCtx, status, result.Exchange)
	}
}

func (handler *ConversationHandler) clearSideQuestions(kind string) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		err := handler.side.ClearSideQuestions(ginCtx.Request.Context(), sideQuestionParent(ginCtx, kind))
		writeResult(ginCtx, http.StatusOK, gin.H{"cleared": true}, err)
	}
}

func (handler *ConversationHandler) cancelSideQuestion(ginCtx *gin.Context) {
	err := handler.side.CancelSideQuestion(ginCtx.Request.Context(), ginCtx.Param("requestID"))
	writeResult(ginCtx, http.StatusOK, gin.H{"cancelled": true}, err)
}

func (handler *ConversationHandler) sideEvents(ginCtx *gin.Context) {
	writer := ginCtx.Writer
	// Gin advertises Flush even when the underlying writer cannot flush.
	if wrapper, ok := writer.(interface{ Unwrap() http.ResponseWriter }); ok {
		if _, ok := wrapper.Unwrap().(http.Flusher); !ok {
			WriteError(ginCtx, &ServiceError{Message: "streaming unavailable"})
			return
		}
	}
	ctx := ginCtx.Request.Context()
	stream, err := handler.side.OpenSideEvents(ctx, ginCtx.Param("requestID"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	ginCtx.Header("Content-Type", "text/event-stream")
	ginCtx.Header("Cache-Control", "no-cache")
	ginCtx.Header("X-Accel-Buffering", "no")
	sequence := int64(-1)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for event := stream.First; ; {
		if event == nil {
			_, _ = fmt.Fprint(writer, "event: cleared\ndata: {}\n\n")
			writer.Flush()
			return
		}
		if event.Sequence > sequence {
			encoded, _ := json.Marshal(event.Exchange)
			_, _ = fmt.Fprintf(writer, "id: %d\nevent: snapshot\ndata: %s\n\n", event.Sequence, encoded)
			writer.Flush()
			sequence = event.Sequence
		}
		if !event.Running {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-stream.Done:
			return
		case <-tick.C:
		case <-heartbeat.C:
			_, _ = fmt.Fprint(writer, ": keepalive\n\n")
			writer.Flush()
		}
		event, err = stream.Poll(ctx)
		if err != nil {
			return
		}
	}
}

func sideQuestionParent(ginCtx *gin.Context, kind string) SideQuestionParent {
	return SideQuestionParent{Kind: kind, ID: ginCtx.Param("id"), IntentID: ginCtx.Param("iid")}
}
