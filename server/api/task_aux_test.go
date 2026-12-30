package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type mockTaskAuxService struct {
	updateMetadataFn           func(taskID string, req TaskMetadataRequest) (any, error)
	createCategoryFn           func(name string) (any, error)
	updateTaskCategoryFn       func(taskID string, categoryID *int64) (any, error)
	updateTasksCategoryBatchFn func(taskIDs []string, categoryID *int64) (any, any, error)
	updateTemplateFn           func(id int64, req TaskTemplateRequest, present map[string]struct{}) (any, error)
	queueArchiveFn             func(taskID string) (any, error)
}

func (mock *mockTaskAuxService) UpdateMetadata(taskID string, req TaskMetadataRequest) (any, error) {
	if mock.updateMetadataFn != nil {
		return mock.updateMetadataFn(taskID, req)
	}
	return map[string]any{"id": taskID}, nil
}

func (mock *mockTaskAuxService) ListCategories() (any, error) { return []string{}, nil }
func (mock *mockTaskAuxService) CreateCategory(name string) (any, error) {
	if mock.createCategoryFn != nil {
		return mock.createCategoryFn(name)
	}
	return map[string]any{"id": 1, "name": name}, nil
}
func (mock *mockTaskAuxService) RenameCategory(id int64, name string) (any, error) {
	return map[string]any{"id": id, "name": name}, nil
}
func (mock *mockTaskAuxService) DeleteCategory(int64) error { return nil }
func (mock *mockTaskAuxService) UpdateTaskCategory(taskID string, categoryID *int64) (any, error) {
	if mock.updateTaskCategoryFn != nil {
		return mock.updateTaskCategoryFn(taskID, categoryID)
	}
	return map[string]any{"id": taskID, "category_id": categoryID}, nil
}
func (mock *mockTaskAuxService) UpdateTasksCategoryBatch(taskIDs []string, categoryID *int64) (any, any, error) {
	if mock.updateTasksCategoryBatchFn != nil {
		return mock.updateTasksCategoryBatchFn(taskIDs, categoryID)
	}
	return []string{}, nil, nil
}

func (mock *mockTaskAuxService) ListTemplates() (any, error) { return []string{}, nil }
func (mock *mockTaskAuxService) CreateTemplate(req TaskTemplateRequest) (any, error) {
	return map[string]any{"id": 1, "name": req.Name}, nil
}
func (mock *mockTaskAuxService) UpdateTemplate(id int64, req TaskTemplateRequest, present map[string]struct{}) (any, error) {
	if mock.updateTemplateFn != nil {
		return mock.updateTemplateFn(id, req, present)
	}
	return map[string]any{"id": id}, nil
}
func (mock *mockTaskAuxService) DeleteTemplate(int64) error { return nil }

func (mock *mockTaskAuxService) ListArchives(string, string, int, int) (any, error) {
	return map[string]any{"archives": []string{}, "total": 0}, nil
}
func (mock *mockTaskAuxService) GetArchive(id int64) (any, error) {
	if id == 404 {
		return nil, &ServiceError{Kind: ErrNotFound, Message: "the archive does not exist"}
	}
	return map[string]any{"id": id}, nil
}
func (mock *mockTaskAuxService) QueueArchive(taskID string) (any, error) {
	if mock.queueArchiveFn != nil {
		return mock.queueArchiveFn(taskID)
	}
	return map[string]any{"id": 10, "task_id": taskID}, nil
}
func (mock *mockTaskAuxService) QueueArchivesBatch(taskIDs []string) (any, error) {
	return []map[string]any{{"id": taskIDs[0], "ok": true, "queued": true}}, nil
}
func (mock *mockTaskAuxService) QueueArchiveRestore(id int64) (any, error) {
	return map[string]any{"id": id, "state": "restoring"}, nil
}
func (mock *mockTaskAuxService) QueueArchiveRestoreBatch([]int64) (any, error) {
	return []map[string]any{{"id": "1", "ok": true}}, nil
}
func (mock *mockTaskAuxService) QueueArchiveDelete(id int64) (any, error) {
	return map[string]any{"id": id, "state": "deleting"}, nil
}
func (mock *mockTaskAuxService) QueueArchiveDeleteBatch([]int64) (any, error) {
	return []map[string]any{{"id": "1", "ok": true}}, nil
}

func (mock *mockTaskAuxService) AttachTaskAssets(taskID string, _ AttachTaskAssetsRequest) (any, error) {
	return map[string]any{"task_id": taskID, "attached": 1}, nil
}
func (mock *mockTaskAuxService) DetachTaskAsset(string, int64) error { return nil }
func (mock *mockTaskAuxService) TaskIntentAssets(string) (any, error) {
	return []string{}, nil
}
func (mock *mockTaskAuxService) TaskLLMResolution(string) (any, error) {
	return map[string]any{"mainagent": map[string]any{"available": true}}, nil
}

func TestTaskAuxRoutes(t *testing.T) {
	service := &mockTaskAuxService{
		createCategoryFn: func(name string) (any, error) {
			if name == "dup" {
				return nil, &ServiceError{Kind: ErrConflict, Message: "that category name already exists"}
			}
			return map[string]any{"id": 2, "name": name}, nil
		},
		updateTaskCategoryFn: func(taskID string, categoryID *int64) (any, error) {
			return map[string]any{"id": taskID, "cleared": categoryID == nil}, nil
		},
		updateTasksCategoryBatchFn: func(taskIDs []string, categoryID *int64) (any, any, error) {
			return []map[string]any{{"id": taskIDs[0], "ok": true}}, map[string]any{"cleared": categoryID == nil}, nil
		},
		updateTemplateFn: func(id int64, _ TaskTemplateRequest, present map[string]struct{}) (any, error) {
			_, hasCategory := present["category_id"]
			_, hasRules := present["intercept_rules"]
			return map[string]any{"id": id, "has_category": hasCategory, "has_rules": hasRules}, nil
		},
		queueArchiveFn: func(taskID string) (any, error) {
			if taskID == "conflict" {
				return nil, &ServiceError{Kind: ErrConflict, Message: "already queued"}
			}
			return map[string]any{"id": 11, "task_id": taskID}, nil
		},
	}

	engine := NewRouter(RouterConfig{AuthVerifier: alwaysAllowAuth{}})
	NewTaskAuxHandler(service).RegisterRoutes(engine)

	cases := []struct {
		name       string
		method     string
		target     string
		body       string
		wantStatus int
		wantField  string
	}{
		{name: "patch task metadata", method: http.MethodPatch, target: "/api/tasks/12", body: `{"name":"renamed"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "list categories", method: http.MethodGet, target: "/api/task-categories", wantStatus: http.StatusOK, wantField: "categories"},
		{name: "create category 201", method: http.MethodPost, target: "/api/task-categories", body: `{"name":"web"}`, wantStatus: http.StatusCreated, wantField: "id"},
		{name: "create category conflict 409", method: http.MethodPost, target: "/api/task-categories", body: `{"name":"dup"}`, wantStatus: http.StatusConflict, wantField: "error"},
		{name: "rename category", method: http.MethodPatch, target: "/api/task-categories/2", body: `{"name":"api"}`, wantStatus: http.StatusOK, wantField: "name"},
		{name: "delete category", method: http.MethodDelete, target: "/api/task-categories/2", wantStatus: http.StatusOK, wantField: "deleted"},
		{name: "update task category null", method: http.MethodPatch, target: "/api/tasks/12/category", body: `{"category_id":null}`, wantStatus: http.StatusOK, wantField: "cleared"},
		{name: "update task category missing field", method: http.MethodPatch, target: "/api/tasks/12/category", body: `{}`, wantStatus: http.StatusBadRequest, wantField: "error"},
		{name: "batch task category static overlap", method: http.MethodPost, target: "/api/tasks/category/batch", body: `{"task_ids":["12"],"category_id":null}`, wantStatus: http.StatusOK, wantField: "items"},
		{name: "list templates", method: http.MethodGet, target: "/api/task-templates", wantStatus: http.StatusOK, wantField: "templates"},
		{name: "create template 201", method: http.MethodPost, target: "/api/task-templates", body: `{"name":"tpl"}`, wantStatus: http.StatusCreated, wantField: "id"},
		{name: "patch template raw key presence", method: http.MethodPatch, target: "/api/task-templates/5", body: `{"category_id":null,"intercept_rules":[]}`, wantStatus: http.StatusOK, wantField: "has_category"},
		{name: "delete template", method: http.MethodDelete, target: "/api/task-templates/5", wantStatus: http.StatusOK, wantField: "deleted"},
		{name: "list archives", method: http.MethodGet, target: "/api/task-archives", wantStatus: http.StatusOK, wantField: "archives"},
		{name: "get archive", method: http.MethodGet, target: "/api/task-archives/3", wantStatus: http.StatusOK, wantField: "id"},
		{name: "get archive 404", method: http.MethodGet, target: "/api/task-archives/404", wantStatus: http.StatusNotFound, wantField: "error"},
		{name: "queue archive 202", method: http.MethodPost, target: "/api/tasks/12/archive", wantStatus: http.StatusAccepted, wantField: "task_id"},
		{name: "queue archive conflict 409", method: http.MethodPost, target: "/api/tasks/conflict/archive", wantStatus: http.StatusConflict, wantField: "error"},
		{name: "queue archive batch static overlap 202", method: http.MethodPost, target: "/api/tasks/archive/batch", body: `{"task_ids":["12"]}`, wantStatus: http.StatusAccepted, wantField: "items"},
		{name: "restore archive 202", method: http.MethodPost, target: "/api/task-archives/3/restore", wantStatus: http.StatusAccepted, wantField: "state"},
		{name: "restore archive batch static overlap 202", method: http.MethodPost, target: "/api/task-archives/restore/batch", body: `{"archive_ids":[3]}`, wantStatus: http.StatusAccepted, wantField: "items"},
		{name: "delete archive 202", method: http.MethodDelete, target: "/api/task-archives/3", wantStatus: http.StatusAccepted, wantField: "state"},
		{name: "delete archive batch static overlap 202", method: http.MethodPost, target: "/api/task-archives/delete/batch", body: `{"archive_ids":[3]}`, wantStatus: http.StatusAccepted, wantField: "items"},
		{name: "attach task assets", method: http.MethodPost, target: "/api/tasks/12/assets", body: `{"asset_ids":[1]}`, wantStatus: http.StatusOK, wantField: "attached"},
		{name: "detach task asset", method: http.MethodDelete, target: "/api/tasks/12/assets/9", wantStatus: http.StatusOK, wantField: "detached"},
		{name: "task intent assets", method: http.MethodGet, target: "/api/tasks/12/intent-assets", wantStatus: http.StatusOK, wantField: "assets"},
		{name: "task llm resolution", method: http.MethodGet, target: "/api/tasks/12/llm/resolution", wantStatus: http.StatusOK, wantField: "mainagent"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(testCase.method, testCase.target, bytes.NewBufferString(testCase.body))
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

	t.Run("template patch raw presence true for category_id and intercept_rules", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPatch, "/api/task-templates/5", bytes.NewBufferString(`{"category_id":null,"intercept_rules":[]}`))
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, req)
		var decoded map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("decode json: %v", err)
		}
		if decoded["has_category"] != true || decoded["has_rules"] != true {
			t.Fatalf("expected has_category=true and has_rules=true, got %v", decoded)
		}
	})

	t.Run("metadata body cap returns 413", func(t *testing.T) {
		oversized := `{"name":"` + strings.Repeat("a", maxTaskAuxSmallBodyBytes+100) + `"}`
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/12", bytes.NewBufferString(oversized))
		req.Header.Set("Authorization", "Bearer valid")
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status=%d want=413 body=%s", recorder.Code, recorder.Body.String())
		}
	})
}
