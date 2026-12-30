package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stubSystemService struct {
	healthFn         func(token string) HealthResponse
	statsFn          func(taskID string) (map[string]any, error)
	logsFn           func(since int64, limit int) LogsResponse
	logsHistoryFn    func(before int64, limit int) (LogsHistoryResponse, error)
	streamLogsFn     func(since int64) ([]LogLine, int64, <-chan LogLine, func())
	auditFn          func(taskID string) (*AuditResponse, error)
	runGCFn          func() int
	reportFn         func(taskID string) (string, error)
	checkUpdateFn    func(ctx context.Context, force bool) UpdateCheckResponse
	applyUpdateFn    func(ctx context.Context) (string, error)
	rollbackUpdateFn func() error
	streamUpdateFn   func() (UpdateProgress, <-chan UpdateProgress, func())
}

func (stub *stubSystemService) Health(token string) HealthResponse {
	if stub.healthFn != nil {
		return stub.healthFn(token)
	}
	return HealthResponse{OK: true}
}

func (stub *stubSystemService) Stats(taskID string) (map[string]any, error) {
	if stub.statsFn != nil {
		return stub.statsFn(taskID)
	}
	return map[string]any{"engine_mode": "idle", "llm_configured": false}, nil
}

func (stub *stubSystemService) Logs(since int64, limit int) LogsResponse {
	if stub.logsFn != nil {
		return stub.logsFn(since, limit)
	}
	return LogsResponse{}
}

func (stub *stubSystemService) LogsHistory(before int64, limit int) (LogsHistoryResponse, error) {
	if stub.logsHistoryFn != nil {
		return stub.logsHistoryFn(before, limit)
	}
	return LogsHistoryResponse{Items: []LogLine{}}, nil
}

func (stub *stubSystemService) StreamLogs(since int64) ([]LogLine, int64, <-chan LogLine, func()) {
	if stub.streamLogsFn != nil {
		return stub.streamLogsFn(since)
	}
	ch := make(chan LogLine)
	close(ch)
	return nil, 0, ch, func() {}
}

func (stub *stubSystemService) Audit(taskID string) (*AuditResponse, error) {
	if stub.auditFn != nil {
		return stub.auditFn(taskID)
	}
	return nil, nil
}

func (stub *stubSystemService) RunGC() int {
	if stub.runGCFn != nil {
		return stub.runGCFn()
	}
	return 0
}

func (stub *stubSystemService) Report(taskID string) (string, error) {
	if stub.reportFn != nil {
		return stub.reportFn(taskID)
	}
	return "# Report", nil
}

func (stub *stubSystemService) CheckUpdate(ctx context.Context, force bool) UpdateCheckResponse {
	if stub.checkUpdateFn != nil {
		return stub.checkUpdateFn(ctx, force)
	}
	return UpdateCheckResponse{Current: "v1.0.0"}
}

func (stub *stubSystemService) ApplyUpdate(ctx context.Context) (string, error) {
	if stub.applyUpdateFn != nil {
		return stub.applyUpdateFn(ctx)
	}
	return "v1.1.0", nil
}

func (stub *stubSystemService) RollbackUpdate() error {
	if stub.rollbackUpdateFn != nil {
		return stub.rollbackUpdateFn()
	}
	return nil
}

func (stub *stubSystemService) StreamUpdate() (UpdateProgress, <-chan UpdateProgress, func()) {
	if stub.streamUpdateFn != nil {
		return stub.streamUpdateFn()
	}
	ch := make(chan UpdateProgress)
	close(ch)
	return UpdateProgress{Phase: "idle", Percent: -1}, ch, func() {}
}

func newTestSystemRouter(service SystemService) http.Handler {
	engine := NewRouter(RouterConfig{
		AuthVerifier: stubAuthVerifier{validToken: "good-token"},
	})
	NewSystemHandler(service).RegisterRoutes(engine)
	return engine
}

func TestSystemHealthHandler(t *testing.T) {
	service := &stubSystemService{
		healthFn: func(token string) HealthResponse {
			if token == "good-token" {
				return HealthResponse{OK: true, Service: "imtrex", Version: "v1.2.3"}
			}
			return HealthResponse{OK: true}
		},
	}
	router := newTestSystemRouter(service)

	cases := []struct {
		name        string
		authHeader  string
		wantDetails bool
	}{
		{name: "unauthenticated omits service and version", wantDetails: false},
		{name: "invalid token omits service and version", authHeader: "Bearer bad", wantDetails: false},
		{name: "authenticated includes service and version", authHeader: "Bearer good-token", wantDetails: true},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
			if testCase.authHeader != "" {
				req.Header.Set("Authorization", testCase.authHeader)
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", recorder.Code)
			}
			var payload map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode health: %v", err)
			}
			if okVal, _ := payload["ok"].(bool); !okVal {
				t.Fatalf("expected ok=true, got %v", payload)
			}
			_, hasService := payload["service"]
			_, hasVersion := payload["version"]
			if hasService != testCase.wantDetails || hasVersion != testCase.wantDetails {
				t.Fatalf("payload=%v, wantDetails=%v", payload, testCase.wantDetails)
			}
		})
	}
}

func TestSystemEndpoints(t *testing.T) {
	cases := []struct {
		name            string
		method          string
		path            string
		service         *stubSystemService
		wantStatus      int
		wantContentType string
		wantBodyContain string
	}{
		{
			name:   "stats forwards task query",
			method: http.MethodGet,
			path:   "/api/stats?task=task-42",
			service: &stubSystemService{
				statsFn: func(taskID string) (map[string]any, error) {
					if taskID != "task-42" {
						t.Fatalf("taskID = %q, want task-42", taskID)
					}
					return map[string]any{"engine_mode": "exploring", "llm_configured": true}, nil
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"engine_mode":"exploring"`,
		},
		{
			name:   "stats missing task returns 404",
			method: http.MethodGet,
			path:   "/api/stats?task=missing",
			service: &stubSystemService{
				statsFn: func(taskID string) (map[string]any, error) {
					return nil, &ServiceError{Kind: ErrNotFound, Message: "task not found"}
				},
			},
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"task not found"`,
		},
		{
			name:   "logs defaults since and limit",
			method: http.MethodGet,
			path:   "/api/logs",
			service: &stubSystemService{
				logsFn: func(since int64, limit int) LogsResponse {
					if since != 0 || limit != 500 {
						t.Fatalf("got since=%d limit=%d, want 0/500", since, limit)
					}
					return LogsResponse{Items: []LogLine{{Seq: 7, Text: "started"}}, Cursor: 7}
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"cursor":7`,
		},
		{
			name:   "logs history parses before and limit",
			method: http.MethodGet,
			path:   "/api/logs/history?before=99&limit=50",
			service: &stubSystemService{
				logsHistoryFn: func(before int64, limit int) (LogsHistoryResponse, error) {
					if before != 99 || limit != 50 {
						t.Fatalf("got before=%d limit=%d, want 99/50", before, limit)
					}
					return LogsHistoryResponse{Items: []LogLine{{DBID: 98, Text: "older"}}, HasMore: true}, nil
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"has_more":true`,
		},
		{
			name:   "logs history error returns 500",
			method: http.MethodGet,
			path:   "/api/logs/history",
			service: &stubSystemService{
				logsHistoryFn: func(before int64, limit int) (LogsHistoryResponse, error) {
					return LogsHistoryResponse{}, errors.New("db failed")
				},
			},
			wantStatus: http.StatusInternalServerError,
		},
		{
			name:            "audit without task returns empty json array",
			method:          http.MethodGet,
			path:            "/api/audit",
			service:         &stubSystemService{},
			wantStatus:      http.StatusOK,
			wantBodyContain: `[]`,
		},
		{
			name:   "audit with task returns entries and attributions",
			method: http.MethodGet,
			path:   "/api/audit?task=t1",
			service: &stubSystemService{
				auditFn: func(taskID string) (*AuditResponse, error) {
					return &AuditResponse{
						Entries:      []AuditEntry{{TS: 1, Tool: "Bash", Action: "allow"}},
						Attributions: map[string]int{"ok": 1},
					}, nil
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"attributions":{"ok":1}`,
		},
		{
			name:            "gc returns removed count",
			method:          http.MethodPost,
			path:            "/api/gc",
			service:         &stubSystemService{runGCFn: func() int { return 3 }},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"removed":3`,
		},
		{
			name:   "report returns markdown content type",
			method: http.MethodGet,
			path:   "/api/report?task=t1",
			service: &stubSystemService{
				reportFn: func(taskID string) (string, error) {
					if taskID != "t1" {
						t.Fatalf("taskID = %q, want t1", taskID)
					}
					return "# Penetration test report\n", nil
				},
			},
			wantStatus:      http.StatusOK,
			wantContentType: "text/markdown; charset=utf-8",
			wantBodyContain: "# Penetration test report",
		},
		{
			name:   "report without active task returns 404",
			method: http.MethodGet,
			path:   "/api/report",
			service: &stubSystemService{
				reportFn: func(taskID string) (string, error) {
					return "", &ServiceError{Kind: ErrNotFound, Message: "no active task"}
				},
			},
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"no active task"`,
		},
		{
			name:   "update check parses force query parameter",
			method: http.MethodGet,
			path:   "/api/update/check?force=1",
			service: &stubSystemService{
				checkUpdateFn: func(ctx context.Context, force bool) UpdateCheckResponse {
					if !force {
						t.Fatalf("expected force=true")
					}
					latest := "v2.0.0"
					return UpdateCheckResponse{Current: "v1.0.0", Latest: &latest}
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"latest":"v2.0.0"`,
		},
		{
			name:            "update apply returns 202 accepted",
			method:          http.MethodPost,
			path:            "/api/update/apply",
			service:         &stubSystemService{},
			wantStatus:      http.StatusAccepted,
			wantBodyContain: `"target":"v1.1.0"`,
		},
		{
			name:   "update apply conflict returns 409",
			method: http.MethodPost,
			path:   "/api/update/apply",
			service: &stubSystemService{
				applyUpdateFn: func(ctx context.Context) (string, error) {
					return "", &ServiceError{Kind: ErrConflict, Message: "an update is already in progress"}
				},
			},
			wantStatus:      http.StatusConflict,
			wantBodyContain: `"an update is already in progress"`,
		},
		{
			name:   "update apply upstream failure returns 502 with error message",
			method: http.MethodPost,
			path:   "/api/update/apply",
			service: &stubSystemService{
				applyUpdateFn: func(ctx context.Context) (string, error) {
					return "", &ServiceError{Kind: ErrUpstream, Message: "github timeout"}
				},
			},
			wantStatus:      http.StatusBadGateway,
			wantBodyContain: `"github timeout"`,
		},
		{
			name:            "update rollback returns 202 accepted",
			method:          http.MethodPost,
			path:            "/api/update/rollback",
			service:         &stubSystemService{},
			wantStatus:      http.StatusAccepted,
			wantBodyContain: `"ok":true`,
		},
		{
			name:   "update rollback conflict returns 409",
			method: http.MethodPost,
			path:   "/api/update/rollback",
			service: &stubSystemService{
				rollbackUpdateFn: func() error {
					return &ServiceError{Kind: ErrConflict, Message: "an update is in progress, so it cannot roll back"}
				},
			},
			wantStatus:      http.StatusConflict,
			wantBodyContain: `"an update is in progress, so it cannot roll back"`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			router := newTestSystemRouter(testCase.service)
			req := httptest.NewRequest(testCase.method, testCase.path, nil)
			req.Header.Set("Authorization", "Bearer good-token")
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantContentType != "" && recorder.Header().Get("Content-Type") != testCase.wantContentType {
				t.Fatalf("Content-Type = %q, want %q", recorder.Header().Get("Content-Type"), testCase.wantContentType)
			}
			if testCase.wantBodyContain != "" && !strings.Contains(recorder.Body.String(), testCase.wantBodyContain) {
				t.Fatalf("body = %s, want contain %q", recorder.Body.String(), testCase.wantBodyContain)
			}
		})
	}
}

func TestSystemSSEStreams(t *testing.T) {
	t.Run("logs stream writes SSE headers replays initial and deduplicates seq", func(t *testing.T) {
		unsubscribed := false
		updates := make(chan LogLine, 4)
		updates <- LogLine{Seq: 2, Text: "duplicate"}
		updates <- LogLine{Seq: 3, Text: "live-entry"}
		close(updates)

		service := &stubSystemService{
			streamLogsFn: func(since int64) ([]LogLine, int64, <-chan LogLine, func()) {
				if since != 1 {
					t.Fatalf("since = %d, want 1", since)
				}
				return []LogLine{{Seq: 2, Text: "replayed"}}, 2, updates, func() {
					unsubscribed = true
				}
			},
		}

		router := newTestSystemRouter(service)
		req := httptest.NewRequest(http.MethodGet, "/api/logs/stream?since=1", nil)
		req.Header.Set("Authorization", "Bearer good-token")
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, req)

		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", recorder.Code)
		}
		assertSSEHeaders(t, recorder)
		if !unsubscribed {
			t.Fatalf("expected unsubscribe callback to be invoked")
		}
		body := recorder.Body.String()
		if !strings.Contains(body, `data: {"seq":2`) || !strings.Contains(body, `data: {"seq":3`) {
			t.Fatalf("unexpected SSE body: %q", body)
		}
		if strings.Contains(body, `"duplicate"`) {
			t.Fatalf("expected duplicate seq<=cursor to be skipped, got %q", body)
		}
	})

	t.Run("update stream writes SSE headers initial state and live events", func(t *testing.T) {
		unsubscribed := false
		updates := make(chan UpdateProgress, 2)
		updates <- UpdateProgress{Phase: "staged", Percent: 100, Message: "ready", Version: "v1.2.0"}
		close(updates)

		service := &stubSystemService{
			streamUpdateFn: func() (UpdateProgress, <-chan UpdateProgress, func()) {
				return UpdateProgress{Phase: "downloading", Percent: 50, Message: "halfway", Version: "v1.2.0"}, updates, func() {
					unsubscribed = true
				}
			},
		}

		router := newTestSystemRouter(service)
		req := httptest.NewRequest(http.MethodGet, "/api/update/stream", nil)
		req.Header.Set("Authorization", "Bearer good-token")
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, req)

		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", recorder.Code)
		}
		assertSSEHeaders(t, recorder)
		if !unsubscribed {
			t.Fatalf("expected unsubscribe callback to be invoked")
		}
		body := recorder.Body.String()
		if !strings.Contains(body, `"phase":"downloading"`) || !strings.Contains(body, `"phase":"staged"`) {
			t.Fatalf("unexpected update SSE body: %q", body)
		}
	})
}

func assertSSEHeaders(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	wantHeaders := map[string]string{
		"Content-Type":      "text/event-stream",
		"Cache-Control":     "no-cache",
		"Connection":        "keep-alive",
		"X-Accel-Buffering": "no",
	}
	for key, want := range wantHeaders {
		if got := recorder.Header().Get(key); got != want {
			t.Fatalf("header %s = %q, want %q", key, got, want)
		}
	}
}
