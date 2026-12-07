package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stubTaskService struct {
	listTasksFn             func() (any, string, error)
	createTaskFn            func(req CreateTaskRequest) (any, error)
	getTaskFn               func(id string) (any, error)
	deleteTaskFn            func(ctx context.Context, id string, opts DeleteTaskOptions) (any, error)
	controlTasksBatchFn     func(req BatchTaskControlRequest) (any, error)
	controlTaskFn           func(id string, action string) (any, error)
	updateTaskLLMProfilesFn func(id string, req UpdateTaskLLMProfilesRequest) (any, error)
	setActiveTaskFn         func(id string) error
	taskCoverageFn          func(id string) (any, error)
	taskCoverageGraphFn     func(id string) (any, error)
	taskAssetRefsFn         func(id string, assetID int64) (any, any, any, error)
	controlIntentFn         func(ctx context.Context, id string, intentID int64, req IntentControlRequest) (any, error)
	sendWorkerMessageFn     func(id string, intentID int64, req WorkerMessageRequest) (any, error)
	rerunIntentFn           func(id string, intentID int64) (any, error)
	rerunBlockedIntentsFn   func(id string) (any, error)
	listTaskScopeFn         func(id string) (any, error)
	addTaskScopeFn          func(id string, req TaskScopeRequest) (any, error)
	deleteTaskScopeFn       func(id string, scopeID int64) error
	checkTaskExistsFn       func(id string) error
	listGoalsFn             func(id string) (any, error)
	addGoalFn               func(id string, req GoalRequest) (any, error)
	editGoalFn              func(id string, goalID int64, req GoalRequest) (any, error)
	deleteGoalFn            func(id string, goalID int64) error
	listConstraintsFn       func(id string) (any, error)
	addConstraintFn         func(id string, req ConstraintRequest) (any, error)
	editConstraintFn        func(id string, constraintID int64, req ConstraintRequest) (any, error)
	deleteConstraintFn      func(id string, constraintID int64) error
}

func (stub *stubTaskService) CheckTaskExists(id string) error {
	if stub.checkTaskExistsFn != nil {
		return stub.checkTaskExistsFn(id)
	}
	return nil
}

func (stub *stubTaskService) ListTasks() (any, string, error) {
	if stub.listTasksFn != nil {
		return stub.listTasksFn()
	}
	return []string{}, "", nil
}

func (stub *stubTaskService) CreateTask(req CreateTaskRequest) (any, error) {
	if stub.createTaskFn != nil {
		return stub.createTaskFn(req)
	}
	return map[string]any{"id": "1"}, nil
}

func (stub *stubTaskService) GetTask(id string) (any, error) {
	if stub.getTaskFn != nil {
		return stub.getTaskFn(id)
	}
	return map[string]any{"id": id}, nil
}

func (stub *stubTaskService) DeleteTask(ctx context.Context, id string, opts DeleteTaskOptions) (any, error) {
	if stub.deleteTaskFn != nil {
		return stub.deleteTaskFn(ctx, id, opts)
	}
	return map[string]any{"deleted": id}, nil
}

func (stub *stubTaskService) ControlTasksBatch(req BatchTaskControlRequest) (any, error) {
	if stub.controlTasksBatchFn != nil {
		return stub.controlTasksBatchFn(req)
	}
	return []map[string]any{{"id": "1", "ok": true}}, nil
}

func (stub *stubTaskService) ControlTask(id string, action string) (any, error) {
	if stub.controlTaskFn != nil {
		return stub.controlTaskFn(id, action)
	}
	return map[string]any{"id": id, "status": "paused"}, nil
}

func (stub *stubTaskService) UpdateTaskLLMProfiles(id string, req UpdateTaskLLMProfilesRequest) (any, error) {
	if stub.updateTaskLLMProfilesFn != nil {
		return stub.updateTaskLLMProfilesFn(id, req)
	}
	return map[string]any{"id": id}, nil
}

func (stub *stubTaskService) SetActiveTask(id string) error {
	if stub.setActiveTaskFn != nil {
		return stub.setActiveTaskFn(id)
	}
	return nil
}

func (stub *stubTaskService) TaskCoverage(id string) (any, error) {
	if stub.taskCoverageFn != nil {
		return stub.taskCoverageFn(id)
	}
	return map[string]any{"enabled": false}, nil
}

func (stub *stubTaskService) TaskCoverageGraph(id string) (any, error) {
	if stub.taskCoverageGraphFn != nil {
		return stub.taskCoverageGraphFn(id)
	}
	return map[string]any{"nodes": []string{}}, nil
}

func (stub *stubTaskService) TaskAssetRefs(id string, assetID int64) (any, any, any, error) {
	if stub.taskAssetRefsFn != nil {
		return stub.taskAssetRefsFn(id, assetID)
	}
	return []string{}, []string{}, []string{}, nil
}

func (stub *stubTaskService) ControlIntent(ctx context.Context, id string, intentID int64, req IntentControlRequest) (any, error) {
	if stub.controlIntentFn != nil {
		return stub.controlIntentFn(ctx, id, intentID, req)
	}
	return map[string]any{"id": intentID, "state": "paused"}, nil
}

func (stub *stubTaskService) SendWorkerMessage(id string, intentID int64, req WorkerMessageRequest) (any, error) {
	if stub.sendWorkerMessageFn != nil {
		return stub.sendWorkerMessageFn(id, intentID, req)
	}
	return map[string]any{"id": intentID, "state": "running", "accepted": true, "request_id": req.RequestID}, nil
}

func (stub *stubTaskService) RerunIntent(id string, intentID int64) (any, error) {
	if stub.rerunIntentFn != nil {
		return stub.rerunIntentFn(id, intentID)
	}
	return map[string]any{"id": id, "reopened": intentID, "queued": false}, nil
}

func (stub *stubTaskService) RerunBlockedIntents(id string) (any, error) {
	if stub.rerunBlockedIntentsFn != nil {
		return stub.rerunBlockedIntentsFn(id)
	}
	return map[string]any{"id": id, "reopened": 2, "queued": false}, nil
}

func (stub *stubTaskService) ListTaskScope(id string) (any, error) {
	if stub.listTaskScopeFn != nil {
		return stub.listTaskScopeFn(id)
	}
	return []string{}, nil
}

func (stub *stubTaskService) AddTaskScope(id string, req TaskScopeRequest) (any, error) {
	if stub.addTaskScopeFn != nil {
		return stub.addTaskScopeFn(id, req)
	}
	return map[string]any{"id": 1, "kind": req.Kind, "value": req.Value}, nil
}

func (stub *stubTaskService) DeleteTaskScope(id string, scopeID int64) error {
	if stub.deleteTaskScopeFn != nil {
		return stub.deleteTaskScopeFn(id, scopeID)
	}
	return nil
}

func (stub *stubTaskService) ListGoals(id string) (any, error) {
	if stub.listGoalsFn != nil {
		return stub.listGoalsFn(id)
	}
	return []string{}, nil
}

func (stub *stubTaskService) AddGoal(id string, req GoalRequest) (any, error) {
	if stub.addGoalFn != nil {
		return stub.addGoalFn(id, req)
	}
	return map[string]any{"id": "10", "text": req.Text}, nil
}

func (stub *stubTaskService) EditGoal(id string, goalID int64, req GoalRequest) (any, error) {
	if stub.editGoalFn != nil {
		return stub.editGoalFn(id, goalID, req)
	}
	return map[string]any{"id": "10", "text": req.Text}, nil
}

func (stub *stubTaskService) DeleteGoal(id string, goalID int64) error {
	if stub.deleteGoalFn != nil {
		return stub.deleteGoalFn(id, goalID)
	}
	return nil
}

func (stub *stubTaskService) ListConstraints(id string) (any, error) {
	if stub.listConstraintsFn != nil {
		return stub.listConstraintsFn(id)
	}
	return []string{}, nil
}

func (stub *stubTaskService) AddConstraint(id string, req ConstraintRequest) (any, error) {
	if stub.addConstraintFn != nil {
		return stub.addConstraintFn(id, req)
	}
	return map[string]any{"id": "20", "kind": req.Kind, "text": req.Text}, nil
}

func (stub *stubTaskService) EditConstraint(id string, constraintID int64, req ConstraintRequest) (any, error) {
	if stub.editConstraintFn != nil {
		return stub.editConstraintFn(id, constraintID, req)
	}
	return map[string]any{"id": "20", "kind": req.Kind, "text": req.Text}, nil
}

func (stub *stubTaskService) DeleteConstraint(id string, constraintID int64) error {
	if stub.deleteConstraintFn != nil {
		return stub.deleteConstraintFn(id, constraintID)
	}
	return nil
}

func newTestTaskRouter(service TaskService) http.Handler {
	engine := NewRouter(RouterConfig{
		AuthVerifier: stubAuthVerifier{validToken: "good-token"},
	})
	NewTaskHandler(service).RegisterRoutes(engine)
	return engine
}

func TestTasksHandlerRoutesAndOverlaps(t *testing.T) {
	oversizedWorkerMsg := `{"message":"` + strings.Repeat("m", int(maxWorkerMessageBytes)+64) + `","request_id":"req-1"}`
	oversizedBatch := `{"task_ids":["` + strings.Repeat("1", int(maxBatchTaskControlBytes)+64) + `"],"action":"pause"}`

	cases := []struct {
		name            string
		method          string
		path            string
		body            string
		service         *stubTaskService
		wantStatus      int
		wantBodyContain string
	}{
		{
			name:   "list tasks returns tasks and active id",
			method: http.MethodGet,
			path:   "/api/tasks",
			service: &stubTaskService{
				listTasksFn: func() (any, string, error) {
					return []map[string]any{{"id": "1"}}, "1", nil
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"active":"1"`,
		},
		{
			name:            "create task returns 201",
			method:          http.MethodPost,
			path:            "/api/tasks",
			body:            `{"description":"scan target","goal":"find bugs"}`,
			service:         &stubTaskService{},
			wantStatus:      http.StatusCreated,
			wantBodyContain: `"id":"1"`,
		},
		{
			name:   "get task not found returns 404",
			method: http.MethodGet,
			path:   "/api/tasks/missing",
			service: &stubTaskService{
				getTaskFn: func(id string) (any, error) {
					return nil, &ServiceError{Kind: ErrNotFound, Message: "task not found"}
				},
			},
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"task not found"`,
		},
		{
			name:            "delete task accepts empty body",
			method:          http.MethodDelete,
			path:            "/api/tasks/1",
			service:         &stubTaskService{},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"deleted":"1"`,
		},
		{
			name:   "delete task forwards options and returns 409 on conflict",
			method: http.MethodDelete,
			path:   "/api/tasks/1",
			body:   `{"delete_assets":true}`,
			service: &stubTaskService{
				deleteTaskFn: func(ctx context.Context, id string, opts DeleteTaskOptions) (any, error) {
					if !opts.DeleteAssets {
						t.Fatalf("expected delete_assets=true")
					}
					return nil, &ServiceError{Kind: ErrConflict, Message: "the task is being deleted"}
				},
			},
			wantStatus:      http.StatusConflict,
			wantBodyContain: `"the task is being deleted"`,
		},
		{
			name:   "static control batch route does not collide with param control",
			method: http.MethodPost,
			path:   "/api/tasks/control/batch",
			body:   `{"task_ids":["1"],"action":"pause"}`,
			service: &stubTaskService{
				controlTasksBatchFn: func(req BatchTaskControlRequest) (any, error) {
					return []map[string]any{{"id": "1", "ok": true, "status": "paused"}}, nil
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"items":[{"id":"1"`,
		},
		{
			name:       "control batch enforces 256 KiB cap",
			method:     http.MethodPost,
			path:       "/api/tasks/control/batch",
			body:       oversizedBatch,
			service:    &stubTaskService{},
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:   "param control route reaches ControlTask",
			method: http.MethodPost,
			path:   "/api/tasks/1/control",
			body:   `{"action":"resume"}`,
			service: &stubTaskService{
				controlTaskFn: func(id string, action string) (any, error) {
					if id != "1" || action != "resume" {
						t.Fatalf("unexpected control args: %q / %q", id, action)
					}
					return map[string]any{"id": "1", "status": "running"}, nil
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"status":"running"`,
		},
		{
			name:            "set active returns 200 active id",
			method:          http.MethodPost,
			path:            "/api/active",
			body:            `{"id":"5"}`,
			service:         &stubTaskService{},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"active":"5"`,
		},
		{
			name:            "asset refs requires positive asset_id",
			method:          http.MethodGet,
			path:            "/api/tasks/1/asset-refs?asset_id=0",
			service:         &stubTaskService{},
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"asset_id is required"`,
		},
		{
			name:   "static rerun-blocked takes precedence over param iid routes",
			method: http.MethodPost,
			path:   "/api/tasks/1/intents/rerun-blocked",
			service: &stubTaskService{
				rerunBlockedIntentsFn: func(id string) (any, error) {
					return map[string]any{"id": id, "reopened": 4, "queued": true}, nil
				},
			},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"reopened":4`,
		},
		{
			name:            "intent rerun rejects non-numeric iid with 400",
			method:          http.MethodPost,
			path:            "/api/tasks/1/intents/notanid/rerun",
			service:         &stubTaskService{},
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad intent id"`,
		},
		{
			name:   "intent control returns 409 conflict",
			method: http.MethodPost,
			path:   "/api/tasks/1/intents/7/control",
			body:   `{"action":"pause"}`,
			service: &stubTaskService{
				controlIntentFn: func(ctx context.Context, id string, intentID int64, req IntentControlRequest) (any, error) {
					return nil, &ServiceError{Kind: ErrConflict, Message: "the task is being deleted, so its intents cannot be controlled"}
				},
			},
			wantStatus:      http.StatusConflict,
			wantBodyContain: `"the task is being deleted, so its intents cannot be controlled"`,
		},
		{
			name:            "worker message enforces 64 KiB body cap",
			method:          http.MethodPost,
			path:            "/api/tasks/1/intents/7/messages",
			body:            oversizedWorkerMsg,
			service:         &stubTaskService{},
			wantStatus:      http.StatusRequestEntityTooLarge,
			wantBodyContain: `"the request body is too large"`,
		},
		{
			name:            "worker message returns 200 accepted",
			method:          http.MethodPost,
			path:            "/api/tasks/1/intents/7/messages",
			body:            `{"message":"check /admin","request_id":"req-123"}`,
			service:         &stubTaskService{},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"accepted":true`,
		},
		{
			name:            "delete scope rejects invalid sid",
			method:          http.MethodDelete,
			path:            "/api/tasks/1/scope/abc",
			service:         &stubTaskService{},
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"invalid scope id"`,
		},
		{
			name:            "add goal returns 200",
			method:          http.MethodPost,
			path:            "/api/tasks/1/goals",
			body:            `{"text":"test auth bypass"}`,
			service:         &stubTaskService{},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"test auth bypass"`,
		},
		{
			name:            "edit goal rejects invalid gid",
			method:          http.MethodPatch,
			path:            "/api/tasks/1/goals/0",
			body:            `{"text":"updated"}`,
			service:         &stubTaskService{},
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad goal id"`,
		},
		{
			name:            "add constraint returns 200",
			method:          http.MethodPost,
			path:            "/api/tasks/1/constraints",
			body:            `{"kind":"deny","text":"no dos"}`,
			service:         &stubTaskService{},
			wantStatus:      http.StatusOK,
			wantBodyContain: `"kind":"deny"`,
		},
		{
			name:            "delete constraint rejects invalid cid",
			method:          http.MethodDelete,
			path:            "/api/tasks/1/constraints/bad",
			service:         &stubTaskService{},
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad constraint id"`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			router := newTestTaskRouter(testCase.service)
			req := httptest.NewRequest(testCase.method, testCase.path, strings.NewReader(testCase.body))
			req.Header.Set("Authorization", "Bearer good-token")
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantBodyContain != "" && !strings.Contains(recorder.Body.String(), testCase.wantBodyContain) {
				t.Fatalf("body = %s, want contain %q", recorder.Body.String(), testCase.wantBodyContain)
			}
		})
	}
}

func TestTasksHandlerReturnsValidJSONOnAllReadRoutes(t *testing.T) {
	router := newTestTaskRouter(&stubTaskService{})
	paths := []string{
		"/api/tasks",
		"/api/tasks/1",
		"/api/tasks/1/coverage",
		"/api/tasks/1/coverage-graph",
		"/api/tasks/1/asset-refs?asset_id=9",
		"/api/tasks/1/scope",
		"/api/tasks/1/goals",
		"/api/tasks/1/constraints",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer good-token")
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			if recorder.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200; body=%s", path, recorder.Code, recorder.Body.String())
			}
			var decoded any
			if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("GET %s invalid JSON: %v", path, err)
			}
		})
	}
}
