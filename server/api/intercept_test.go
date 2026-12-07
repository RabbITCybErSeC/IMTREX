package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/intercept"
)

type mockInterceptService struct {
	decidePendingFn       func(id int64, decision string) error
	getHistoryExecutionFn func(id int64, conv string) (map[string]any, error)
	listHistoryFn         func(query InterceptListQuery) (InterceptListResult, error)
	listTaskItemsFn       func(taskID string, query InterceptListQuery) (InterceptListResult, error)
}

func (mock *mockInterceptService) ListRules() (any, error) { return []string{}, nil }
func (mock *mockInterceptService) CreateRule(req InterceptRuleRequest) (any, error) {
	return map[string]any{"id": 1, "name": req.Name}, nil
}
func (mock *mockInterceptService) UpdateRule(id int64, req InterceptRuleRequest) (any, error) {
	return map[string]any{"id": id, "name": req.Name}, nil
}
func (mock *mockInterceptService) DeleteRule(int64) error       { return nil }
func (mock *mockInterceptService) ToggleRule(int64, bool) error { return nil }
func (mock *mockInterceptService) ListPending() (any, error)    { return []string{}, nil }
func (mock *mockInterceptService) GetPending(id int64) (any, error) {
	if id == 404 {
		return nil, &ServiceError{Kind: ErrNotFound, Message: "not found"}
	}
	return map[string]any{"id": id}, nil
}
func (mock *mockInterceptService) DecidePending(id int64, decision string) error {
	if mock.decidePendingFn != nil {
		return mock.decidePendingFn(id, decision)
	}
	return nil
}
func (mock *mockInterceptService) ListHistory(query InterceptListQuery) (InterceptListResult, error) {
	if mock.listHistoryFn != nil {
		return mock.listHistoryFn(query)
	}
	return InterceptListResult{Items: []string{}, Total: 0}, nil
}
func (mock *mockInterceptService) GetHistoryDetail(id int64) (any, error) {
	return map[string]any{"id": id}, nil
}
func (mock *mockInterceptService) GetHistoryExecution(id int64, conv string) (map[string]any, error) {
	if mock.getHistoryExecutionFn != nil {
		return mock.getHistoryExecutionFn(id, conv)
	}
	return map[string]any{"conversation_id": 1}, nil
}
func (mock *mockInterceptService) ListTaskItems(taskID string, query InterceptListQuery) (InterceptListResult, error) {
	if mock.listTaskItemsFn != nil {
		return mock.listTaskItemsFn(taskID, query)
	}
	return InterceptListResult{Items: []string{}, Total: 0}, nil
}
func (mock *mockInterceptService) GetToolConfig() ([]string, error) {
	return []string{"bash"}, nil
}
func (mock *mockInterceptService) SetToolConfig([]string) error { return nil }
func (mock *mockInterceptService) GetJudgeConfig() intercept.JudgeConfig {
	return intercept.JudgeConfig{FailAction: "ask", AskTimeoutAction: "deny"}
}
func (mock *mockInterceptService) SetJudgeConfig(intercept.JudgeConfig) error { return nil }
func (mock *mockInterceptService) JudgeUsage(int) (any, error) {
	return map[string]any{"total_tokens": 0}, nil
}
func (mock *mockInterceptService) ListAssetRules() (any, error) { return []string{}, nil }
func (mock *mockInterceptService) CreateAssetRule(req AssetInterceptRuleRequest) (any, error) {
	return map[string]any{"id": 1, "pattern": req.Pattern}, nil
}
func (mock *mockInterceptService) UpdateAssetRule(id int64, req AssetInterceptRuleRequest) (any, error) {
	return map[string]any{"id": id, "pattern": req.Pattern}, nil
}
func (mock *mockInterceptService) DeleteAssetRule(int64) error       { return nil }
func (mock *mockInterceptService) ToggleAssetRule(int64, bool) error { return nil }
func (mock *mockInterceptService) ListTaskRules(int64) (any, error)  { return []string{}, nil }
func (mock *mockInterceptService) CreateTaskRule(_ int64, req TaskInterceptRuleRequest) (any, error) {
	return map[string]any{"id": 1, "pattern": req.Pattern}, nil
}
func (mock *mockInterceptService) UpdateTaskRule(_ int64, ruleID int64, req TaskInterceptRuleRequest) (any, error) {
	return map[string]any{"id": ruleID, "pattern": req.Pattern}, nil
}
func (mock *mockInterceptService) DeleteTaskRule(int64, int64) (bool, error) { return true, nil }
func (mock *mockInterceptService) ToggleTaskRule(int64, int64, bool) error   { return nil }

func TestInterceptRoutes(t *testing.T) {
	service := &mockInterceptService{
		decidePendingFn: func(id int64, _ string) error {
			if id == 409 {
				return &ServiceError{Kind: ErrConflict, Message: "already decided"}
			}
			return nil
		},
		getHistoryExecutionFn: func(id int64, _ string) (map[string]any, error) {
			if id == 410 {
				return nil, &ServiceError{Kind: ErrInterceptGone, Message: "the conversation has been deleted"}
			}
			return map[string]any{"conversation_id": 5}, nil
		},
		listHistoryFn: func(query InterceptListQuery) (InterceptListResult, error) {
			if query.HasPage {
				return InterceptListResult{Items: []string{"a"}, Total: 1, Page: query.Page, PageSize: query.Size, Paged: true}, nil
			}
			return InterceptListResult{Items: []string{"a"}, Total: 1}, nil
		},
		listTaskItemsFn: func(taskID string, _ InterceptListQuery) (InterceptListResult, error) {
			if taskID != "task-xyz" {
				t.Fatalf("unexpected taskID %q", taskID)
			}
			return InterceptListResult{Items: []string{}, Total: 0}, nil
		},
	}

	engine := NewRouter(RouterConfig{AuthVerifier: alwaysAllowAuth{}})
	NewInterceptHandler(service).RegisterRoutes(engine)

	cases := []struct {
		name       string
		method     string
		target     string
		body       string
		wantStatus int
		wantField  string
	}{
		{name: "list rules", method: http.MethodGet, target: "/api/intercept/rules", wantStatus: http.StatusOK, wantField: "rules"},
		{name: "create rule", method: http.MethodPost, target: "/api/intercept/rules", body: `{"name":"r1"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "update rule", method: http.MethodPut, target: "/api/intercept/rules/3", body: `{"name":"r2"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "delete rule", method: http.MethodDelete, target: "/api/intercept/rules/3", wantStatus: http.StatusOK, wantField: "deleted"},
		{name: "toggle rule", method: http.MethodPost, target: "/api/intercept/rules/3/toggle", body: `{"enabled":true}`, wantStatus: http.StatusOK, wantField: "enabled"},
		{name: "list pending", method: http.MethodGet, target: "/api/intercept/pending", wantStatus: http.StatusOK, wantField: "pending"},
		{name: "get pending not found", method: http.MethodGet, target: "/api/intercept/pending/404", wantStatus: http.StatusNotFound, wantField: "error"},
		{name: "decide pending conflict", method: http.MethodPost, target: "/api/intercept/pending/409/decide", body: `{"decision":"allowed"}`, wantStatus: http.StatusConflict, wantField: "error"},
		{name: "history unpaged", method: http.MethodGet, target: "/api/intercept/history", wantStatus: http.StatusOK, wantField: "items"},
		{name: "history paged", method: http.MethodGet, target: "/api/intercept/history?page=2&size=10", wantStatus: http.StatusOK, wantField: "page_size"},
		{name: "history detail", method: http.MethodGet, target: "/api/intercept/history/7", wantStatus: http.StatusOK, wantField: "id"},
		{name: "history execution gone", method: http.MethodGet, target: "/api/intercept/history/410/execution", wantStatus: http.StatusGone, wantField: "error"},
		{name: "task items", method: http.MethodGet, target: "/api/intercept/task/task-xyz", wantStatus: http.StatusOK, wantField: "items"},
		{name: "get tool config", method: http.MethodGet, target: "/api/intercept/tool-config", wantStatus: http.StatusOK, wantField: "enabled_tools"},
		{name: "set tool config", method: http.MethodPut, target: "/api/intercept/tool-config", body: `{"enabled_tools":["bash"]}`, wantStatus: http.StatusOK, wantField: "ok"},
		{name: "get judge config", method: http.MethodGet, target: "/api/intercept/judge", wantStatus: http.StatusOK, wantField: "fail_action"},
		{name: "set judge config", method: http.MethodPut, target: "/api/intercept/judge", body: `{"fail_action":"ask","ask_timeout_action":"deny"}`, wantStatus: http.StatusOK, wantField: "ok"},
		{name: "judge usage", method: http.MethodGet, target: "/api/intercept/judge/usage", wantStatus: http.StatusOK, wantField: "total_tokens"},
		{name: "list asset rules", method: http.MethodGet, target: "/api/asset-intercept/rules", wantStatus: http.StatusOK, wantField: "rules"},
		{name: "create asset rule", method: http.MethodPost, target: "/api/asset-intercept/rules", body: `{"kind":"exact_domain","pattern":"evil.com"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "update asset rule", method: http.MethodPut, target: "/api/asset-intercept/rules/2", body: `{"kind":"exact_domain","pattern":"evil.com"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "delete asset rule", method: http.MethodDelete, target: "/api/asset-intercept/rules/2", wantStatus: http.StatusOK, wantField: "deleted"},
		{name: "toggle asset rule", method: http.MethodPost, target: "/api/asset-intercept/rules/2/toggle", body: `{"enabled":false}`, wantStatus: http.StatusOK, wantField: "enabled"},
		{name: "list task rules", method: http.MethodGet, target: "/api/tasks/9/intercept-rules", wantStatus: http.StatusOK, wantField: "rules"},
		{name: "create task rule", method: http.MethodPost, target: "/api/tasks/9/intercept-rules", body: `{"kind":"exact_domain","pattern":"a.com"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "update task rule", method: http.MethodPut, target: "/api/tasks/9/intercept-rules/4", body: `{"kind":"exact_domain","pattern":"a.com"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "delete task rule", method: http.MethodDelete, target: "/api/tasks/9/intercept-rules/4", wantStatus: http.StatusOK, wantField: "deleted"},
		{name: "toggle task rule", method: http.MethodPost, target: "/api/tasks/9/intercept-rules/4/toggle", body: `{"enabled":true}`, wantStatus: http.StatusOK, wantField: "enabled"},
		{name: "task rule invalid rid", method: http.MethodDelete, target: "/api/tasks/9/intercept-rules/0", wantStatus: http.StatusBadRequest, wantField: "error"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var bodyReader *bytes.Buffer
			if testCase.body != "" {
				bodyReader = bytes.NewBufferString(testCase.body)
			} else {
				bodyReader = &bytes.Buffer{}
			}
			req := httptest.NewRequest(testCase.method, testCase.target, bodyReader)
			req.Header.Set("Authorization", "Bearer valid")
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, req)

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
