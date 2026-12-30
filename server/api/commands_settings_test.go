package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type mockCommandsSettingsService struct {
	listCommandsFn   func(task, keyword string, page, size int) (any, int64, error)
	toolStatsFn      func(task, keyword string) (any, error)
	listLLMRecordsFn func(model, session, task string, page, size int) (any, int64, error)
	deleteLLMFn      func(task string) (int64, error)
	llmTasksFn       func() (any, error)
	tokenByModelFn   func(task string) (any, error)
	getLLMRecordFn   func(id int64) (any, error)
	usageStatsFn     func(days int) (any, any, error)
	getSettingsFn    func() map[string]any
	updateSettingsFn func(req UpdateSettingsRequest) (map[string]any, error)
	testWebSearchFn  func(ctx context.Context, req TestWebSearchRequest) (map[string]any, error)
	detectPythonFn   func() (string, error)
}

func (mock *mockCommandsSettingsService) ListCommands(task, keyword string, page, size int) (any, int64, error) {
	if mock.listCommandsFn != nil {
		return mock.listCommandsFn(task, keyword, page, size)
	}
	return []string{}, 0, nil
}

func (mock *mockCommandsSettingsService) ToolStats(task, keyword string) (any, error) {
	if mock.toolStatsFn != nil {
		return mock.toolStatsFn(task, keyword)
	}
	return []string{}, nil
}

func (mock *mockCommandsSettingsService) ListLLMRecords(model, session, task string, page, size int) (any, int64, error) {
	if mock.listLLMRecordsFn != nil {
		return mock.listLLMRecordsFn(model, session, task, page, size)
	}
	return []string{}, 0, nil
}

func (mock *mockCommandsSettingsService) DeleteLLMRecords(task string) (int64, error) {
	if mock.deleteLLMFn != nil {
		return mock.deleteLLMFn(task)
	}
	return 0, nil
}

func (mock *mockCommandsSettingsService) LLMTasks() (any, error) {
	if mock.llmTasksFn != nil {
		return mock.llmTasksFn()
	}
	return []string{}, nil
}

func (mock *mockCommandsSettingsService) TokenByModel(task string) (any, error) {
	if mock.tokenByModelFn != nil {
		return mock.tokenByModelFn(task)
	}
	return []string{}, nil
}

func (mock *mockCommandsSettingsService) GetLLMRecord(id int64) (any, error) {
	if mock.getLLMRecordFn != nil {
		return mock.getLLMRecordFn(id)
	}
	return map[string]any{"id": id}, nil
}

func (mock *mockCommandsSettingsService) UsageStats(days int) (any, any, error) {
	if mock.usageStatsFn != nil {
		return mock.usageStatsFn(days)
	}
	return []string{}, []string{}, nil
}

func (mock *mockCommandsSettingsService) GetSettings() map[string]any {
	if mock.getSettingsFn != nil {
		return mock.getSettingsFn()
	}
	return map[string]any{"workers": 3}
}

func (mock *mockCommandsSettingsService) UpdateSettings(req UpdateSettingsRequest) (map[string]any, error) {
	if mock.updateSettingsFn != nil {
		return mock.updateSettingsFn(req)
	}
	return map[string]any{"workers": 3}, nil
}

func (mock *mockCommandsSettingsService) TestWebSearch(ctx context.Context, req TestWebSearchRequest) (map[string]any, error) {
	if mock.testWebSearchFn != nil {
		return mock.testWebSearchFn(ctx, req)
	}
	return map[string]any{"ok": true, "count": 1, "backend": "brave-free"}, nil
}

func (mock *mockCommandsSettingsService) DetectPython() (string, error) {
	if mock.detectPythonFn != nil {
		return mock.detectPythonFn()
	}
	return "/usr/bin/python3", nil
}

type alwaysAllowAuth struct{}

func (alwaysAllowAuth) VerifyToken(string) bool { return true }

func newCommandsSettingsTestEngine(service CommandsSettingsService) http.Handler {
	engine := NewRouter(RouterConfig{AuthVerifier: alwaysAllowAuth{}})
	NewCommandsSettingsHandler(service).RegisterRoutes(engine)
	return engine
}

func TestCommandsAndLLMRecordRoutes(t *testing.T) {
	service := &mockCommandsSettingsService{
		listCommandsFn: func(task, keyword string, page, size int) (any, int64, error) {
			if task != "12" || keyword != "nmap" || page != 2 || size != 25 {
				t.Fatalf("unexpected ListCommands args: task=%q keyword=%q page=%d size=%d", task, keyword, page, size)
			}
			return []map[string]any{{"tool": "nmap"}}, 1, nil
		},
		toolStatsFn: func(task, keyword string) (any, error) {
			if task != "12" || keyword != "nmap" {
				t.Fatalf("unexpected ToolStats args: task=%q keyword=%q", task, keyword)
			}
			return []map[string]any{{"tool": "nmap", "count": 4}}, nil
		},
		listLLMRecordsFn: func(model, session, task string, page, size int) (any, int64, error) {
			if model != "gpt-4o" || session != "s1" || task != "t1" || page != 0 || size != 50 {
				t.Fatalf("unexpected ListLLMRecords args: %q %q %q %d %d", model, session, task, page, size)
			}
			return []map[string]any{{"id": 9}}, 1, nil
		},
		deleteLLMFn: func(task string) (int64, error) {
			if task == "" {
				return 0, &ServiceError{Kind: ErrValidation, Message: "missing task"}
			}
			return 3, nil
		},
		llmTasksFn: func() (any, error) {
			return []string{"task-a"}, nil
		},
		tokenByModelFn: func(task string) (any, error) {
			if task == "" {
				return nil, &ServiceError{Kind: ErrValidation, Message: "missing task"}
			}
			return []map[string]any{{"model": "gpt-4o", "tokens": 100}}, nil
		},
		getLLMRecordFn: func(id int64) (any, error) {
			if id == 404 {
				return nil, &ServiceError{Kind: ErrNotFound, Message: "not found"}
			}
			return map[string]any{"id": id, "model": "gpt-4o"}, nil
		},
		usageStatsFn: func(days int) (any, any, error) {
			if days != 365 {
				t.Fatalf("expected default days=365, got %d", days)
			}
			return []string{"p1"}, []string{"d1"}, nil
		},
	}
	handler := newCommandsSettingsTestEngine(service)

	cases := []struct {
		name       string
		method     string
		target     string
		wantStatus int
		wantField  string
	}{
		{name: "list commands", method: http.MethodGet, target: "/api/commands?task=12&q=nmap&page=2&size=25", wantStatus: http.StatusOK, wantField: "commands"},
		{name: "command stats", method: http.MethodGet, target: "/api/commands/stats?task=12&q=nmap", wantStatus: http.StatusOK, wantField: "stats"},
		{name: "list llm records", method: http.MethodGet, target: "/api/llm/records?model=gpt-4o&session=s1&task=t1", wantStatus: http.StatusOK, wantField: "records"},
		{name: "delete llm records missing task", method: http.MethodDelete, target: "/api/llm/records", wantStatus: http.StatusBadRequest, wantField: "error"},
		{name: "delete llm records ok", method: http.MethodDelete, target: "/api/llm/records?task=t1", wantStatus: http.StatusOK, wantField: "deleted"},
		{name: "llm tasks static route", method: http.MethodGet, target: "/api/llm/records/tasks", wantStatus: http.StatusOK, wantField: "tasks"},
		{name: "llm by-model static route", method: http.MethodGet, target: "/api/llm/records/by-model?task=t1", wantStatus: http.StatusOK, wantField: "models"},
		{name: "llm record by id ok", method: http.MethodGet, target: "/api/llm/records/42", wantStatus: http.StatusOK, wantField: "model"},
		{name: "llm record invalid id", method: http.MethodGet, target: "/api/llm/records/abc", wantStatus: http.StatusBadRequest, wantField: "error"},
		{name: "llm record not found", method: http.MethodGet, target: "/api/llm/records/404", wantStatus: http.StatusNotFound, wantField: "error"},
		{name: "tokens usage", method: http.MethodGet, target: "/api/tokens/usage", wantStatus: http.StatusOK, wantField: "by_profile"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(testCase.method, testCase.target, nil)
			req.Header.Set("Authorization", "Bearer valid")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			var decoded map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("decode json: %v", err)
			}
			if _, ok := decoded[testCase.wantField]; !ok {
				t.Fatalf("missing field %q in %v", testCase.wantField, decoded)
			}
		})
	}
}

func TestSettingsRoutes(t *testing.T) {
	service := &mockCommandsSettingsService{
		updateSettingsFn: func(req UpdateSettingsRequest) (map[string]any, error) {
			if req.Workers == nil || *req.Workers != 6 {
				t.Fatalf("expected workers=6, got %v", req.Workers)
			}
			return map[string]any{"workers": 6}, nil
		},
		testWebSearchFn: func(_ context.Context, req TestWebSearchRequest) (map[string]any, error) {
			if req.Backend == "invalid" {
				return nil, &ServiceError{Kind: ErrValidation, Message: "cannot override proxy when reusing a stored API key"}
			}
			return map[string]any{"ok": true, "count": 2, "backend": req.Backend}, nil
		},
		detectPythonFn: func() (string, error) {
			return "", &ServiceError{Kind: ErrNotFound, Message: "no python was detected"}
		},
	}
	handler := newCommandsSettingsTestEngine(service)

	t.Run("get settings", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("put settings", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"workers":6}`))
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("test web search empty body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", nil)
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("test web search validation error", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", bytes.NewBufferString(`{"web_search_backend":"invalid"}`))
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("detect python not found", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/python/detect", nil)
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})
}
