package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

type fakeConversationService struct {
	ConversationService
	testing *testing.T
}

type fakeSideQuestionService struct {
	SideQuestionService
	testing *testing.T
}

type nonFlushingWriter struct{ http.ResponseWriter }

func (service fakeConversationService) SearchMentions(_ context.Context, kind, query, cursor string) (any, error) {
	if kind != "asset" || query != "x y" || cursor != "abc+1" {
		service.testing.Fatalf("search inputs = %q, %q, %q", kind, query, cursor)
	}
	return map[string]any{"items": []any{}}, nil
}

func (service fakeConversationService) CheckReady() error { return nil }

func (service fakeConversationService) CheckTaskChatReady(id string) error {
	if id == "deleting" {
		return &ServiceError{Kind: ErrConflict, Message: "the task is being deleted, so a new message cannot be sent"}
	}
	return nil
}

func (service fakeConversationService) CheckConversationExists(string) error { return nil }

func (service fakeConversationService) CreateConversation(request CreateConversationRequest) (*db.Conversation, error) {
	return &db.Conversation{AgentKey: request.AgentKey, Title: request.Title, LLMProfileID: request.LLMProfileID}, nil
}

func (service fakeConversationService) DeleteConversations(request DeleteConversationsRequest) (any, error) {
	return request.IDs, nil
}

func (service fakeConversationService) SendTaskChat(id string, request TaskChatRequest) (TaskChatResult, error) {
	if id != "active" || request.Seg == nil || *request.Seg != 0 || request.Message != "hello" || len(request.Attachments) != 1 || request.Attachments[0].Path != "uploads/test.txt" {
		service.testing.Fatalf("task %q body = %+v", id, request)
	}
	return TaskChatResult{Accepted: true}, nil
}

func (service fakeConversationService) SendConversationMessage(id string, request ConversationMessageRequest) error {
	if id != "7" {
		service.testing.Fatalf("conversation ID = %q", id)
	}
	if len(request.Message) <= maxConversationBodyBytes {
		service.testing.Fatal("missing message over the create limit")
	}
	return nil
}

func (service fakeConversationService) StopConversation(id string) (string, error) {
	if id != "delete" {
		service.testing.Fatalf("conversation ID = %q", id)
	}
	return "", &ServiceError{Kind: ErrValidation, Message: "bad conversation id"}
}

func (service fakeConversationService) ConversationMessageDetail(id, seq string) (string, error) {
	return id + "/" + seq, nil
}

func (service fakeSideQuestionService) ListSideQuestions(_ context.Context, parent SideQuestionParent, before string) (any, error) {
	return map[string]string{"kind": parent.Kind, "id": parent.ID, "intent": parent.IntentID, "before": before}, nil
}

func (service fakeSideQuestionService) CheckSideQuestionParent(SideQuestionParent) error {
	return nil
}

func (service fakeSideQuestionService) AskSideQuestion(_ context.Context, parent SideQuestionParent, request SideQuestionRequest) (SideQuestionResult, error) {
	if parent != (SideQuestionParent{Kind: "conversation", ID: "3"}) || request.Question != "why?" {
		service.testing.Fatalf("parent = %+v, body = %+v", parent, request)
	}
	return SideQuestionResult{Exchange: request, Accepted: request.ClientID == "new"}, nil
}

func (service fakeSideQuestionService) OpenSideEvents(_ context.Context, id string) (SideEventStream, error) {
	if id == "missing" {
		return SideEventStream{}, &ServiceError{Kind: ErrNotFound, Message: "side question not found"}
	}
	return SideEventStream{
		First: &SideEvent{Sequence: 4, Running: id == "cleared", Exchange: map[string]string{"id": id}},
		Poll:  func(context.Context) (*SideEvent, error) { return nil, nil },
	}, nil
}

func TestConversationHandlerWireContract(t *testing.T) {
	for _, test := range []struct {
		name, method, target, body string
		status                     int
		response                   string
	}{
		{"mention query", "GET", "/api/chat/mentions?kind=asset&q=x+y&cursor=abc%2B1", "", 200, `{"items":[]}`},
		{"batch route", "POST", "/api/conversations/delete/batch", `{"ids":["7","8"]}`, 200, `{"items":["7","8"]}`},
		{"wildcard beside batch", "POST", "/api/conversations/delete/stop", "", 400, `{"error":"bad conversation id"}`},
		{"nested message params", "GET", "/api/conversations/7/messages/-2", "", 200, `{"detail":"7/-2"}`},
		{"conversation limit", "POST", "/api/conversations", `{"title":"` + strings.Repeat("a", maxConversationBodyBytes) + `"}`, 413, `{"error":"the request body is too large"}`},
		{"first JSON value only", "POST", "/api/conversations", `{"agent_key":"demo"} {}`, 200, `{"id":"","agent_key":"demo","title":"","pinned":false,"created_at":"0001-01-01T00:00:00Z","updated_at":"0001-01-01T00:00:00Z"}`},
		{"empty body error", "POST", "/api/conversations", "", 400, `{"error":"EOF"}`},
		{"wrong title type", "POST", "/api/conversations", `{"title":1}`, 400, `{"error":"json: cannot unmarshal number into Go struct field CreateConversationRequest.title of type string"}`},
		{"wrong attachment type", "POST", "/api/chat?task=active", `{"attachments":{}}`, 400, `{"error":"json: cannot unmarshal object into Go struct field TaskChatRequest.attachments of type []api.ChatAttachment"}`},
		{"wrong message type", "POST", "/api/chat?task=active", `{"message":1}`, 400, `{"error":"json: cannot unmarshal number into Go struct field TaskChatRequest.message of type string"}`},
		{"task chat segment and attachment", "POST", "/api/chat?task=active", `{"message":"hello","seg":0,"attachments":[{"path":"uploads/test.txt"}]}`, 202, `{"mode":"llm","status":"accepted"}`},
		{"admission before JSON", "POST", "/api/chat?task=deleting", `{`, 409, `{"error":"the task is being deleted, so a new message cannot be sent"}`},
		{"send does not inherit create body cap", "POST", "/api/conversations/7/messages", `{"message":"` + strings.Repeat("a", maxConversationBodyBytes+1) + `"}`, 202, `{"status":"accepted"}`},
		{"worker parent and cursor", "GET", "/api/tasks/10/intents/23/side-questions?before=45", "", 200, `{"before":"45","id":"10","intent":"23","kind":"worker"}`},
		{"main parent", "GET", "/api/tasks/10/chat/side-questions", "", 200, `{"before":"","id":"10","intent":"","kind":"main"}`},
		{"accepted question", "POST", "/api/conversations/3/side-questions", `{"question":"why?","client_request_id":"new"}`, 202, `{"question":"why?","client_request_id":"new"}`},
		{"existing question", "POST", "/api/conversations/3/side-questions", `{"question":"why?","client_request_id":"old"}`, 200, `{"question":"why?","client_request_id":"old"}`},
		{"side cap is bad JSON", "POST", "/api/conversations/3/side-questions", `{"question":"` + strings.Repeat("a", 32<<10) + `"}`, 400, `{"error":"bad json"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine := NewEngine()
			NewConversationHandler(fakeConversationService{testing: t}, fakeSideQuestionService{testing: t}).RegisterRoutes(engine)
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, httptest.NewRequest(test.method, test.target, strings.NewReader(test.body)))
			if response.Code != test.status || response.Body.String() != test.response {
				t.Fatalf("got %d %s; want %d %s", response.Code, response.Body, test.status, test.response)
			}
		})
	}
}

func TestConversationHandlerSideEventsRequiresFlusher(t *testing.T) {
	engine := NewEngine()
	NewConversationHandler(nil, nil).RegisterRoutes(engine)
	response := httptest.NewRecorder()
	engine.ServeHTTP(nonFlushingWriter{response}, httptest.NewRequest(http.MethodGet, "/api/side-questions/done/events", nil))
	if response.Code != http.StatusInternalServerError || response.Body.String() != `{"error":"streaming unavailable"}` {
		t.Fatalf("got %d %q", response.Code, response.Body.String())
	}
}

func TestConversationHandlerSideEventsFraming(t *testing.T) {
	engine := NewEngine()
	NewConversationHandler(nil, fakeSideQuestionService{testing: t}).RegisterRoutes(engine)
	for _, test := range []struct {
		id, contentType, body string
		status                int
		flushed               bool
	}{
		{"done", "text/event-stream", "id: 4\nevent: snapshot\ndata: {\"id\":\"done\"}\n\n", 200, true},
		{"cleared", "text/event-stream", "id: 4\nevent: snapshot\ndata: {\"id\":\"cleared\"}\n\nevent: cleared\ndata: {}\n\n", 200, true},
		{"missing", "application/json; charset=utf-8", `{"error":"side question not found"}`, 404, false},
	} {
		t.Run(test.id, func(t *testing.T) {
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/side-questions/"+test.id+"/events", nil))
			headers := response.Result().Header
			if response.Code != test.status || response.Body.String() != test.body || response.Flushed != test.flushed || headers.Get("Content-Type") != test.contentType {
				t.Fatalf("got %d %v flushed=%v body=%q", response.Code, headers, response.Flushed, response.Body.String())
			}
			if test.flushed && (headers.Get("Cache-Control") != "no-cache" || headers.Get("X-Accel-Buffering") != "no") {
				t.Fatalf("buffering headers changed: %v", headers)
			}
		})
	}
}
