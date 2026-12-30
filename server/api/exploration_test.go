package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

type mockExplorationService struct {
	streamActivityFn func(task string, intentID *int64) (*ActivityStreamSession, error)
	getTrafficBlobFn func(hash string) (io.ReadCloser, int64, error)
}

func (mock *mockExplorationService) Frontier(string, int) any {
	return []map[string]any{{"id": 1}}
}
func (mock *mockExplorationService) Intents(string, int, int64, bool, bool) (any, error) {
	return []map[string]any{{"id": 2}}, nil
}
func (mock *mockExplorationService) Graph(string) (map[string]any, error) {
	return map[string]any{"nodes": []any{}, "edges": []any{}}, nil
}
func (mock *mockExplorationService) Nodes(query ExplorationNodesQuery) (map[string]any, error) {
	return map[string]any{"items": []any{}, "total": 0, "page": query.Page, "size": query.Size}, nil
}
func (mock *mockExplorationService) Activity(string, int64, int, *int64) (any, int64, error) {
	return []map[string]any{{"id": 3}}, 3, nil
}
func (mock *mockExplorationService) ActivityHistory(string, string, int64, int) (map[string]any, error) {
	return map[string]any{"items": []any{}, "snapshot_cursor": 5, "earliest_cursor": 1, "has_more": false}, nil
}
func (mock *mockExplorationService) MainSessions(string) (any, int, error) {
	return []map[string]any{{"seq": 1}}, 1, nil
}
func (mock *mockExplorationService) NewMainSession(string) (map[string]any, error) {
	return map[string]any{"seq": 2, "current": 2}, nil
}
func (mock *mockExplorationService) StreamActivity(task string, intentID *int64) (*ActivityStreamSession, error) {
	if mock.streamActivityFn != nil {
		return mock.streamActivityFn(task, intentID)
	}
	updates := make(chan db.Activity)
	close(updates)
	return &ActivityStreamSession{Updates: updates}, nil
}
func (mock *mockExplorationService) ActivityDetail(_ string, seq int64) (string, error) {
	return "detail-" + string(rune('0'+seq)), nil
}
func (mock *mockExplorationService) TokenStats(string) (map[string]any, error) {
	return map[string]any{"workers": []any{}, "sessions": []any{}, "total": map[string]any{}}, nil
}
func (mock *mockExplorationService) TokenDailyStats(int) (any, error) {
	return []map[string]any{{"date": "2026-12-01", "tokens": 100}}, nil
}
func (mock *mockExplorationService) ConversationTokens() (any, error) {
	return []map[string]any{{"conversation_id": 1}}, nil
}
func (mock *mockExplorationService) GetTraffic(TrafficPageQuery) map[string]any {
	return map[string]any{"enabled": true, "exchanges": []any{}}
}
func (mock *mockExplorationService) GetTrafficHosts() (any, error) {
	return []string{"example.com"}, nil
}
func (mock *mockExplorationService) DeleteTraffic(host string) (int64, error) {
	if host == "" {
		return 0, &ServiceError{Kind: ErrValidation, Message: "missing host"}
	}
	return 2, nil
}
func (mock *mockExplorationService) DeleteTrafficHosts(hosts []string) (int64, error) {
	if len(hosts) == 0 {
		return 0, &ServiceError{Kind: ErrValidation, Message: "missing hosts"}
	}
	return int64(len(hosts)), nil
}
func (mock *mockExplorationService) DeleteAllTraffic() (int64, int64, error) {
	return 5, 1024, nil
}
func (mock *mockExplorationService) GetTrafficExchange(id string) (any, any, error) {
	if id == "" {
		return nil, nil, &ServiceError{Kind: ErrValidation, Message: "missing id"}
	}
	return "GET / HTTP/1.1", "HTTP/1.1 200 OK", nil
}
func (mock *mockExplorationService) GetTrafficBlob(hash string) (io.ReadCloser, int64, error) {
	if mock.getTrafficBlobFn != nil {
		return mock.getTrafficBlobFn(hash)
	}
	payload := []byte("blob-bytes")
	return io.NopCloser(bytes.NewReader(payload)), int64(len(payload)), nil
}

func TestExplorationAndTrafficRoutes(t *testing.T) {
	service := &mockExplorationService{}
	engine := NewRouter(RouterConfig{AuthVerifier: alwaysAllowAuth{}})
	NewExplorationHandler(service).RegisterRoutes(engine)

	jsonCases := []struct {
		name       string
		method     string
		target     string
		body       string
		wantStatus int
		wantCheck  string
	}{
		{name: "frontier", method: http.MethodGet, target: "/api/exploration/frontier?task=1", wantStatus: http.StatusOK, wantCheck: `"id":1`},
		{name: "intents", method: http.MethodGet, target: "/api/exploration/intents?task=1", wantStatus: http.StatusOK, wantCheck: `"id":2`},
		{name: "graph", method: http.MethodGet, target: "/api/exploration/graph?task=1", wantStatus: http.StatusOK, wantCheck: `"nodes"`},
		{name: "nodes", method: http.MethodGet, target: "/api/exploration/nodes?task=1", wantStatus: http.StatusOK, wantCheck: `"items"`},
		{name: "activity", method: http.MethodGet, target: "/api/exploration/activity?task=1", wantStatus: http.StatusOK, wantCheck: `"cursor":3`},
		{name: "activity history static overlap", method: http.MethodGet, target: "/api/exploration/activity/history?task=1", wantStatus: http.StatusOK, wantCheck: `"snapshot_cursor":5`},
		{name: "activity detail param", method: http.MethodGet, target: "/api/exploration/activity/7?task=1", wantStatus: http.StatusOK, wantCheck: `"detail":"detail-7"`},
		{name: "main sessions", method: http.MethodGet, target: "/api/exploration/main-sessions?task=1", wantStatus: http.StatusOK, wantCheck: `"current":1`},
		{name: "new main session", method: http.MethodPost, target: "/api/exploration/main-session/new?task=1", wantStatus: http.StatusOK, wantCheck: `"seq":2`},
		{name: "exploration tokens", method: http.MethodGet, target: "/api/exploration/tokens?task=1", wantStatus: http.StatusOK, wantCheck: `"workers"`},
		{name: "tokens daily", method: http.MethodGet, target: "/api/tokens/daily", wantStatus: http.StatusOK, wantCheck: `"date":"2026-12-01"`},
		{name: "tokens conversations", method: http.MethodGet, target: "/api/tokens/conversations", wantStatus: http.StatusOK, wantCheck: `"conversation_id":1`},
		{name: "get traffic", method: http.MethodGet, target: "/api/traffic", wantStatus: http.StatusOK, wantCheck: `"exchanges"`},
		{name: "get traffic hosts", method: http.MethodGet, target: "/api/traffic/hosts", wantStatus: http.StatusOK, wantCheck: `"example.com"`},
		{name: "delete traffic", method: http.MethodDelete, target: "/api/traffic?host=example.com", wantStatus: http.StatusOK, wantCheck: `"deleted":2`},
		{name: "delete traffic hosts", method: http.MethodDelete, target: "/api/traffic/hosts", body: `{"hosts":["a.com","b.com"]}`, wantStatus: http.StatusOK, wantCheck: `"deleted":2`},
		{name: "delete all traffic", method: http.MethodDelete, target: "/api/traffic/all", wantStatus: http.StatusOK, wantCheck: `"reclaimed":1024`},
		{name: "get traffic exchange", method: http.MethodGet, target: "/api/traffic/exchange?id=ex1", wantStatus: http.StatusOK, wantCheck: `"req"`},
	}

	for _, testCase := range jsonCases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(testCase.method, testCase.target, bytes.NewBufferString(testCase.body))
			req.Header.Set("Authorization", "Bearer valid")
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, req)

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if !strings.Contains(recorder.Body.String(), testCase.wantCheck) {
				t.Fatalf("body=%s missing %q", recorder.Body.String(), testCase.wantCheck)
			}
		})
	}

	t.Run("activity stream SSE replay and live updates", func(t *testing.T) {
		unsubscribed := false
		updates := make(chan db.Activity, 2)
		updates <- db.Activity{ID: 10, Summary: "already-replayed"}
		updates <- db.Activity{ID: 11, Summary: "live"}
		close(updates)

		sseService := &mockExplorationService{
			streamActivityFn: func(_ string, _ *int64) (*ActivityStreamSession, error) {
				return &ActivityStreamSession{
					ReplayBatch: func(since int64, _ int) ([]ActivitySSEEvent, int64, error) {
						if since != 9 {
							t.Fatalf("expected Last-Event-ID since=9, got %d", since)
						}
						return []ActivitySSEEvent{{ID: 10, Data: []byte(`{"id":10,"msg":"replay"}`)}}, 10, nil
					},
					Updates: updates,
					Format: func(item db.Activity) (ActivitySSEEvent, bool) {
						data, _ := json.Marshal(map[string]any{"id": item.ID, "msg": item.Summary})
						return ActivitySSEEvent{ID: item.ID, Data: data}, true
					},
					Unsubscribe: func() { unsubscribed = true },
				}, nil
			},
		}
		sseEngine := NewRouter(RouterConfig{AuthVerifier: alwaysAllowAuth{}})
		NewExplorationHandler(sseService).RegisterRoutes(sseEngine)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := httptest.NewRequest(http.MethodGet, "/api/exploration/activity/stream?task=1", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer valid")
		req.Header.Set("Last-Event-ID", "9")
		recorder := httptest.NewRecorder()
		sseEngine.ServeHTTP(recorder, req)

		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
		if contentType := recorder.Header().Get("Content-Type"); contentType != "text/event-stream" {
			t.Fatalf("Content-Type=%q", contentType)
		}
		if cacheControl := recorder.Header().Get("Cache-Control"); cacheControl != "no-cache" {
			t.Fatalf("Cache-Control=%q", cacheControl)
		}
		if accel := recorder.Header().Get("X-Accel-Buffering"); accel != "no" {
			t.Fatalf("X-Accel-Buffering=%q", accel)
		}
		body := recorder.Body.String()
		if !strings.Contains(body, "id: 10\ndata: {\"id\":10,\"msg\":\"replay\"}\n\n") {
			t.Fatalf("missing replay event in %q", body)
		}
		if !strings.Contains(body, "id: 11\ndata: {\"id\":11,\"msg\":\"live\"}\n\n") {
			t.Fatalf("missing live event in %q", body)
		}
		if strings.Contains(body, "already-replayed") {
			t.Fatalf("expected duplicate id=10 to be skipped, got %q", body)
		}
		if !unsubscribed {
			t.Fatal("expected Unsubscribe to be called")
		}
	})

	t.Run("traffic blob binary download", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/traffic/blob?hash=abc123", nil)
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, req)

		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
		if recorder.Header().Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("Content-Type=%q", recorder.Header().Get("Content-Type"))
		}
		if recorder.Header().Get("Content-Disposition") != `attachment; filename="abc123.bin"` {
			t.Fatalf("Content-Disposition=%q", recorder.Header().Get("Content-Disposition"))
		}
		if recorder.Header().Get("Content-Length") != "10" {
			t.Fatalf("Content-Length=%q", recorder.Header().Get("Content-Length"))
		}
		if recorder.Body.String() != "blob-bytes" {
			t.Fatalf("body=%q", recorder.Body.String())
		}
	})

	t.Run("delete traffic hosts invalid body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/api/traffic/hosts", bytes.NewBufferString(`{bad`))
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=400 body=%s", recorder.Code, recorder.Body.String())
		}
		var decoded map[string]string
		_ = json.Unmarshal(recorder.Body.Bytes(), &decoded)
		if decoded["error"] != "invalid body" {
			t.Fatalf("error=%q want='invalid body'", decoded["error"])
		}
	})
}
