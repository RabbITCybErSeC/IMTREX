package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/gin-gonic/gin"
)

const (
	maxTaskAuxSmallBodyBytes    = 16 << 10
	maxTaskAuxTemplateBodyBytes = 512 << 10
)

// TaskAuxService defines business operations for task metadata, categories,
// templates, archives, task-scoped assets, and task LLM resolution.
type TaskAuxService interface {
	UpdateMetadata(taskID string, req TaskMetadataRequest) (any, error)

	ListCategories() (any, error)
	CreateCategory(name string) (any, error)
	RenameCategory(id int64, name string) (any, error)
	DeleteCategory(id int64) error
	UpdateTaskCategory(taskID string, categoryID *int64) (any, error)
	UpdateTasksCategoryBatch(taskIDs []string, categoryID *int64) (any, any, error)

	ListTemplates() (any, error)
	CreateTemplate(req TaskTemplateRequest) (any, error)
	UpdateTemplate(id int64, req TaskTemplateRequest, present map[string]struct{}) (any, error)
	DeleteTemplate(id int64) error

	ListArchives(query string, state string, page int, size int) (any, error)
	GetArchive(id int64) (any, error)
	QueueArchive(taskID string) (any, error)
	QueueArchivesBatch(taskIDs []string) (any, error)
	QueueArchiveRestore(id int64) (any, error)
	QueueArchiveRestoreBatch(archiveIDs []int64) (any, error)
	QueueArchiveDelete(id int64) (any, error)
	QueueArchiveDeleteBatch(archiveIDs []int64) (any, error)

	AttachTaskAssets(taskID string, req AttachTaskAssetsRequest) (any, error)
	DetachTaskAsset(taskID string, assetID int64) error
	TaskIntentAssets(taskID string) (any, error)

	TaskLLMResolution(taskID string) (any, error)
}

// TaskMetadataRequest carries editable list-only task fields.
type TaskMetadataRequest struct {
	Name   *string `json:"name"`
	Pinned *bool   `json:"pinned"`
}

// TaskTemplateRequest carries fields for creating or patching a task template.
type TaskTemplateRequest struct {
	Name           *string                    `json:"name"`
	Description    *string                    `json:"description"`
	Goal           *string                    `json:"goal"`
	CategoryID     *int64                     `json:"category_id"`
	InterceptRules []TaskInterceptRuleRequest `json:"intercept_rules"`
}

// AttachTaskAssetsRequest carries asset IDs or scope entries to attach to a task.
type AttachTaskAssetsRequest struct {
	AssetIDs      []int64         `json:"asset_ids"`
	SourceSummary string          `json:"source_summary"`
	Scope         []db.ScopeInput `json:"scope"`
}

// TaskAuxHandler adapts Gin requests to TaskAuxService.
type TaskAuxHandler struct {
	service TaskAuxService
}

// NewTaskAuxHandler creates a TaskAuxHandler.
func NewTaskAuxHandler(service TaskAuxService) *TaskAuxHandler {
	return &TaskAuxHandler{service: service}
}

// RegisterRoutes mounts all 23 task auxiliary routes onto engine.
func (handler *TaskAuxHandler) RegisterRoutes(engine *gin.Engine) {
	engine.PATCH("/api/tasks/:id", handler.updateTaskMetadata)

	engine.GET("/api/task-categories", handler.listCategories)
	engine.POST("/api/task-categories", handler.createCategory)
	engine.PATCH("/api/task-categories/:id", handler.renameCategory)
	engine.DELETE("/api/task-categories/:id", handler.deleteCategory)
	engine.PATCH("/api/tasks/:id/category", handler.updateTaskCategory)
	engine.POST("/api/tasks/category/batch", handler.updateTasksCategoryBatch)

	engine.GET("/api/task-templates", handler.listTemplates)
	engine.POST("/api/task-templates", handler.createTemplate)
	engine.PATCH("/api/task-templates/:id", handler.updateTemplate)
	engine.DELETE("/api/task-templates/:id", handler.deleteTemplate)

	engine.GET("/api/task-archives", handler.listArchives)
	engine.GET("/api/task-archives/:id", handler.getArchive)
	engine.POST("/api/tasks/archive/batch", handler.queueArchivesBatch)
	engine.POST("/api/tasks/:id/archive", handler.queueArchive)
	engine.POST("/api/task-archives/restore/batch", handler.restoreArchivesBatch)
	engine.POST("/api/task-archives/:id/restore", handler.queueArchiveRestore)
	engine.POST("/api/task-archives/delete/batch", handler.deleteArchivesBatch)
	engine.DELETE("/api/task-archives/:id", handler.queueArchiveDelete)

	engine.POST("/api/tasks/:id/assets", handler.attachTaskAssets)
	engine.DELETE("/api/tasks/:id/assets/:assetID", handler.detachTaskAsset)
	engine.GET("/api/tasks/:id/intent-assets", handler.taskIntentAssets)

	engine.GET("/api/tasks/:id/llm/resolution", handler.taskLLMResolution)
}

func (handler *TaskAuxHandler) updateTaskMetadata(ginCtx *gin.Context) {
	var req TaskMetadataRequest
	if err := BindJSON(ginCtx, maxTaskAuxSmallBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	task, err := handler.service.UpdateMetadata(ginCtx.Param("id"), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, task)
}

func (handler *TaskAuxHandler) listCategories(ginCtx *gin.Context) {
	categories, err := handler.service.ListCategories()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"categories": categories})
}

func (handler *TaskAuxHandler) createCategory(ginCtx *gin.Context) {
	name, ok := bindCategoryName(ginCtx)
	if !ok {
		return
	}
	category, err := handler.service.CreateCategory(name)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusCreated, category)
}

func (handler *TaskAuxHandler) renameCategory(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad task category id")
	if !ok {
		return
	}
	name, ok := bindCategoryName(ginCtx)
	if !ok {
		return
	}
	category, err := handler.service.RenameCategory(id, name)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, category)
}

func (handler *TaskAuxHandler) deleteCategory(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad task category id")
	if !ok {
		return
	}
	if err := handler.service.DeleteCategory(id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": id})
}

func (handler *TaskAuxHandler) updateTaskCategory(ginCtx *gin.Context) {
	var req struct {
		CategoryID json.RawMessage `json:"category_id"`
	}
	if err := BindJSON(ginCtx, maxTaskAuxSmallBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	categoryID, ok := parseCategoryIDRaw(ginCtx, req.CategoryID)
	if !ok {
		return
	}
	task, err := handler.service.UpdateTaskCategory(ginCtx.Param("id"), categoryID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, task)
}

func (handler *TaskAuxHandler) updateTasksCategoryBatch(ginCtx *gin.Context) {
	var req struct {
		TaskIDs    []string        `json:"task_ids"`
		CategoryID json.RawMessage `json:"category_id"`
	}
	if err := BindJSON(ginCtx, maxTaskAuxSmallBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	categoryID, ok := parseCategoryIDRaw(ginCtx, req.CategoryID)
	if !ok {
		return
	}
	items, category, err := handler.service.UpdateTasksCategoryBatch(req.TaskIDs, categoryID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"items": items, "category": category})
}

func (handler *TaskAuxHandler) listTemplates(ginCtx *gin.Context) {
	templates, err := handler.service.ListTemplates()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"templates": templates})
}

func (handler *TaskAuxHandler) createTemplate(ginCtx *gin.Context) {
	var req TaskTemplateRequest
	if _, ok := decodeTaskTemplateBody(ginCtx, &req); !ok {
		return
	}
	template, err := handler.service.CreateTemplate(req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusCreated, template)
}

func (handler *TaskAuxHandler) updateTemplate(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad task template id")
	if !ok {
		return
	}
	var req TaskTemplateRequest
	present, ok := decodeTaskTemplateBody(ginCtx, &req)
	if !ok {
		return
	}
	template, err := handler.service.UpdateTemplate(id, req, present)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, template)
}

func (handler *TaskAuxHandler) deleteTemplate(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "bad task template id")
	if !ok {
		return
	}
	if err := handler.service.DeleteTemplate(id); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": id})
}

func (handler *TaskAuxHandler) listArchives(ginCtx *gin.Context) {
	page, _ := strconv.Atoi(ginCtx.Query("page"))
	size, _ := strconv.Atoi(ginCtx.Query("size"))
	result, err := handler.service.ListArchives(ginCtx.Query("q"), ginCtx.Query("state"), page, size)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *TaskAuxHandler) getArchive(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid archive id")
	if !ok {
		return
	}
	item, err := handler.service.GetArchive(id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, item)
}

func (handler *TaskAuxHandler) queueArchive(ginCtx *gin.Context) {
	item, err := handler.service.QueueArchive(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, item)
}

func (handler *TaskAuxHandler) queueArchivesBatch(ginCtx *gin.Context) {
	var req struct {
		TaskIDs []string `json:"task_ids"`
	}
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	items, err := handler.service.QueueArchivesBatch(req.TaskIDs)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, map[string]any{"items": items})
}

func (handler *TaskAuxHandler) queueArchiveRestore(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid archive id")
	if !ok {
		return
	}
	item, err := handler.service.QueueArchiveRestore(id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, item)
}

func (handler *TaskAuxHandler) restoreArchivesBatch(ginCtx *gin.Context) {
	var req struct {
		ArchiveIDs []int64 `json:"archive_ids"`
	}
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	items, err := handler.service.QueueArchiveRestoreBatch(req.ArchiveIDs)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, map[string]any{"items": items})
}

func (handler *TaskAuxHandler) queueArchiveDelete(ginCtx *gin.Context) {
	id, ok := parsePositivePathInt64(ginCtx, "id", "invalid archive id")
	if !ok {
		return
	}
	item, err := handler.service.QueueArchiveDelete(id)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, item)
}

func (handler *TaskAuxHandler) deleteArchivesBatch(ginCtx *gin.Context) {
	var req struct {
		ArchiveIDs []int64 `json:"archive_ids"`
	}
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	items, err := handler.service.QueueArchiveDeleteBatch(req.ArchiveIDs)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, map[string]any{"items": items})
}

func (handler *TaskAuxHandler) attachTaskAssets(ginCtx *gin.Context) {
	var req AttachTaskAssetsRequest
	if err := BindJSON(ginCtx, maxTaskAuxTemplateBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return
	}
	mutation, err := handler.service.AttachTaskAssets(ginCtx.Param("id"), req)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, mutation)
}

func (handler *TaskAuxHandler) detachTaskAsset(ginCtx *gin.Context) {
	assetID, ok := parsePositivePathInt64(ginCtx, "assetID", "bad asset id")
	if !ok {
		return
	}
	if err := handler.service.DetachTaskAsset(ginCtx.Param("id"), assetID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"detached": assetID})
}

func (handler *TaskAuxHandler) taskIntentAssets(ginCtx *gin.Context) {
	assets, err := handler.service.TaskIntentAssets(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"assets": assets})
}

func (handler *TaskAuxHandler) taskLLMResolution(ginCtx *gin.Context) {
	roles, err := handler.service.TaskLLMResolution(ginCtx.Param("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, roles)
}

func bindCategoryName(ginCtx *gin.Context) (string, bool) {
	var req struct {
		Name *string `json:"name"`
	}
	if err := BindJSON(ginCtx, maxTaskAuxSmallBodyBytes, &req); err != nil {
		WriteError(ginCtx, err)
		return "", false
	}
	if req.Name == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "the category name must not be empty"})
		return "", false
	}
	return *req.Name, true
}

func parseCategoryIDRaw(ginCtx *gin.Context, raw json.RawMessage) (*int64, bool) {
	if len(raw) == 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "category_id is required"})
		return nil, false
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, true
	}
	var id int64
	if err := json.Unmarshal(raw, &id); err != nil || id <= 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid task category id"})
		return nil, false
	}
	return &id, true
}

func decodeTaskTemplateBody(ginCtx *gin.Context, req *TaskTemplateRequest) (map[string]struct{}, bool) {
	if ginCtx.Request == nil || ginCtx.Request.Body == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "request body is required"})
		return nil, false
	}
	ginCtx.Request.Body = http.MaxBytesReader(ginCtx.Writer, ginCtx.Request.Body, maxTaskAuxTemplateBodyBytes)
	body, err := io.ReadAll(ginCtx.Request.Body)
	if err != nil {
		WriteError(ginCtx, classifyJSONError(err, bindConfig{}))
		return nil, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: err.Error(), Cause: err})
		return nil, false
	}
	if err := json.Unmarshal(body, req); err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: err.Error(), Cause: err})
		return nil, false
	}
	present := make(map[string]struct{}, len(raw))
	for key := range raw {
		present[key] = struct{}{}
	}
	return present, true
}
