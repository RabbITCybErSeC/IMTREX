package server

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

// TaskAuxService implements task metadata, category, template, archive,
// task-asset, and task LLM resolution operations for the Gin API layer.
type TaskAuxService struct {
	server *Server
}

// NewTaskAuxService constructs a TaskAuxService backed by server.
func NewTaskAuxService(server *Server) *TaskAuxService {
	return &TaskAuxService{server: server}
}

func (service *TaskAuxService) UpdateMetadata(taskID string, req api.TaskMetadataRequest) (any, error) {
	if _, ok := service.server.m.Task(taskID); !ok {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	if req.Name == nil && req.Pinned == nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "at least one of name or pinned must be provided"}
	}
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the task name must not be empty"}
		}
		if utf8.RuneCountInString(trimmed) > maxTaskNameRunes {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("the task name may be at most %d characters", maxTaskNameRunes)}
		}
		req.Name = &trimmed
	}
	task, err := service.server.m.UpdateTaskMetadata(taskID, db.TaskPatch{Name: req.Name, Pinned: req.Pinned})
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if task == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	return taskDTO(task, service.server.resolvedTaskStatus(task)), nil
}

func (service *TaskAuxService) ListCategories() (any, error) {
	pg, err := service.requirePG()
	if err != nil {
		return nil, err
	}
	categories, err := pg.ListTaskCategories()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return categories, nil
}

func (service *TaskAuxService) CreateCategory(name string) (any, error) {
	pg, err := service.requirePG()
	if err != nil {
		return nil, err
	}
	if err := validateCategoryName(name); err != nil {
		return nil, err
	}
	category, err := pg.CreateTaskCategory(name)
	if err != nil {
		return nil, translateTaskCategoryErr(err)
	}
	return category, nil
}

func (service *TaskAuxService) RenameCategory(id int64, name string) (any, error) {
	if err := validateCategoryName(name); err != nil {
		return nil, err
	}
	category, err := service.server.m.RenameTaskCategory(id, name)
	if err != nil {
		return nil, translateTaskCategoryErr(err)
	}
	return category, nil
}

func (service *TaskAuxService) DeleteCategory(id int64) error {
	deleted, err := service.server.m.DeleteTaskCategory(id)
	if err != nil {
		return translateTaskCategoryErr(err)
	}
	if !deleted {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "task category not found"}
	}
	return nil
}

func (service *TaskAuxService) UpdateTaskCategory(taskID string, categoryID *int64) (any, error) {
	if _, ok := service.server.m.Task(taskID); !ok {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	if _, err := service.server.m.SetTaskCategory(taskID, categoryID); err != nil {
		return nil, translateTaskCategoryErr(err)
	}
	task, _ := service.server.m.Task(taskID)
	return taskDTO(task, service.server.resolvedTaskStatus(task)), nil
}

func (service *TaskAuxService) UpdateTasksCategoryBatch(taskIDs []string, categoryID *int64) (any, any, error) {
	normalized := normalizeBatchTaskIDs(taskIDs)
	if len(normalized) == 0 || len(normalized) > db.MaxTaskCategoryBatchSize {
		return nil, nil, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("the number of task_ids must be between 1 and %d", db.MaxTaskCategoryBatchSize),
		}
	}
	items := make([]batchCategoryItem, 0, len(normalized))
	pending := make([]string, 0, len(normalized))
	for _, parsed := range normalized {
		item := batchCategoryItem{ID: parsed.id}
		if !parsed.valid {
			item.Error = "bad task id"
		} else if _, live := service.server.m.Task(parsed.id); live {
			pending = append(pending, parsed.id)
		} else {
			item.Error = "task not found"
		}
		items = append(items, item)
	}
	var category *db.TaskCategory
	if len(pending) > 0 {
		updated, moved, err := service.server.m.SetTasksCategory(pending, categoryID)
		if err != nil {
			return nil, nil, translateTaskCategoryErr(err)
		}
		category = moved
		for index := range items {
			if items[index].Error != "" {
				continue
			}
			if updated[items[index].ID] {
				items[index].OK = true
			} else {
				items[index].Error = "task not found"
			}
		}
	}
	return items, category, nil
}

func (service *TaskAuxService) ListTemplates() (any, error) {
	pg, err := service.requirePG()
	if err != nil {
		return nil, err
	}
	templates, err := pg.ListTaskTemplates()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return templates, nil
}

func (service *TaskAuxService) CreateTemplate(req api.TaskTemplateRequest) (any, error) {
	pg, err := service.requirePG()
	if err != nil {
		return nil, err
	}
	legacyReq := toLegacyTaskTemplateReq(req)
	if err := validateTaskTemplateRequest(legacyReq); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	rules, err := buildTaskInterceptRules(legacyReq.InterceptRules)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the block/allow rules are invalid: " + err.Error(), Cause: err}
	}
	template, err := pg.CreateTaskTemplate(db.TaskTemplateInput{
		Name:           stringValue(legacyReq.Name),
		Description:    stringValue(legacyReq.Description),
		Goal:           stringValue(legacyReq.Goal),
		CategoryID:     legacyReq.CategoryID,
		InterceptRules: rules,
	})
	if err != nil {
		return nil, translateTaskTemplateErr(err)
	}
	return template, nil
}

func (service *TaskAuxService) UpdateTemplate(id int64, req api.TaskTemplateRequest, present map[string]struct{}) (any, error) {
	pg, err := service.requirePG()
	if err != nil {
		return nil, err
	}
	legacyReq := toLegacyTaskTemplateReq(req)
	if err := validateTaskTemplateRequest(legacyReq); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	_, categoryPresent := present["category_id"]
	_, rulesPresent := present["intercept_rules"]
	if legacyReq.Name == nil && legacyReq.Description == nil && legacyReq.Goal == nil && !categoryPresent && !rulesPresent {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "at least one of name, description, goal, category_id or intercept_rules must be provided"}
	}
	patch := db.TaskTemplatePatch{
		Name:        legacyReq.Name,
		Description: legacyReq.Description,
		Goal:        legacyReq.Goal,
	}
	if categoryPresent {
		patch.SetCategoryID = true
		patch.CategoryID = legacyReq.CategoryID
	}
	if rulesPresent {
		rules, err := buildTaskInterceptRules(legacyReq.InterceptRules)
		if err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the block/allow rules are invalid: " + err.Error(), Cause: err}
		}
		patch.SetInterceptRules = true
		patch.InterceptRules = rules
	}
	template, err := pg.PatchTaskTemplate(id, patch)
	if err != nil {
		return nil, translateTaskTemplateErr(err)
	}
	return template, nil
}

func (service *TaskAuxService) DeleteTemplate(id int64) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	deleted, err := pg.DeleteTaskTemplate(id)
	if err != nil {
		return &api.ServiceError{Cause: err}
	}
	if !deleted {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "task template not found"}
	}
	return nil
}

func (service *TaskAuxService) ListArchives(query string, state string, page int, size int) (any, error) {
	result, err := service.server.m.pg.ListTaskArchives(query, state, page, size)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return result, nil
}

func (service *TaskAuxService) GetArchive(id int64) (any, error) {
	item, err := service.server.m.pg.GetTaskArchive(id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if item == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "the archive does not exist"}
	}
	return item, nil
}

func (service *TaskAuxService) QueueArchive(rawTaskID string) (any, error) {
	id, ok := canonicalTaskID(rawTaskID)
	if !ok {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid task id"}
	}
	numeric, _ := strconv.ParseInt(id, 10, 64)
	item, err := service.server.m.pg.QueueTaskArchive(numeric)
	if err != nil {
		return nil, translateTaskArchiveErr(err)
	}
	service.server.notifyTaskArchiveWorker()
	return item, nil
}

func (service *TaskAuxService) QueueArchivesBatch(taskIDs []string) (any, error) {
	parsed := normalizeBatchTaskIDs(taskIDs)
	if len(parsed) == 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "task_ids must not be empty"}
	}
	if len(parsed) > 100 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "at most 100 tasks can be processed at once"}
	}
	ids := make([]string, 0, len(parsed))
	items := make([]archiveBatchItem, 0, len(parsed))
	for _, entry := range parsed {
		if !entry.valid {
			items = append(items, archiveBatchItem{ID: entry.id, Error: "invalid task id"})
			continue
		}
		ids = append(ids, entry.id)
	}
	ids = service.server.orderLiveTaskArchiveBatch(ids)
	for _, id := range ids {
		numeric, _ := strconv.ParseInt(id, 10, 64)
		archive, err := service.server.m.pg.QueueTaskArchive(numeric)
		item := archiveBatchItem{ID: id, OK: err == nil, Queued: err == nil}
		if err != nil {
			item.Error = err.Error()
		} else {
			item.Archive = archive.ID
		}
		items = append(items, item)
	}
	service.server.notifyTaskArchiveWorker()
	return items, nil
}

func (service *TaskAuxService) QueueArchiveRestore(id int64) (any, error) {
	item, err := service.server.m.pg.QueueTaskArchiveRestore(id)
	if err != nil {
		return nil, translateTaskArchiveErr(err)
	}
	service.server.notifyTaskArchiveWorker()
	return item, nil
}

func (service *TaskAuxService) QueueArchiveRestoreBatch(archiveIDs []int64) (any, error) {
	return service.queueArchiveActionBatch(archiveIDs, "restore")
}

func (service *TaskAuxService) QueueArchiveDelete(id int64) (any, error) {
	item, err := service.server.m.pg.QueueTaskArchiveDelete(id)
	if err != nil {
		return nil, translateTaskArchiveErr(err)
	}
	service.server.notifyTaskArchiveWorker()
	return item, nil
}

func (service *TaskAuxService) QueueArchiveDeleteBatch(archiveIDs []int64) (any, error) {
	return service.queueArchiveActionBatch(archiveIDs, "delete")
}

func (service *TaskAuxService) queueArchiveActionBatch(archiveIDs []int64, action string) (any, error) {
	ids, err := normalizeArchiveIDs(archiveIDs)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	ids = service.server.orderColdTaskArchiveBatch(ids, action == "restore")
	items := make([]archiveBatchItem, 0, len(ids))
	for _, id := range ids {
		var archive *db.TaskArchive
		if action == "restore" {
			archive, err = service.server.m.pg.QueueTaskArchiveRestore(id)
		} else {
			archive, err = service.server.m.pg.QueueTaskArchiveDelete(id)
		}
		item := archiveBatchItem{ID: strconv.FormatInt(id, 10), Archive: id, OK: err == nil, Queued: err == nil}
		if err != nil {
			item.Error = err.Error()
		} else if archive != nil {
			item.Archive = archive.ID
		}
		items = append(items, item)
	}
	service.server.notifyTaskArchiveWorker()
	return items, nil
}

func (service *TaskAuxService) AttachTaskAssets(rawTaskID string, req api.AttachTaskAssetsRequest) (any, error) {
	task, ok := service.server.m.Task(rawTaskID)
	if !ok {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	sourceSummary := strings.TrimSpace(req.SourceSummary)
	taskID, _ := parseTaskID(task.ID)
	if req.Scope != nil && len(req.AssetIDs) > 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "scope and asset_ids cannot be submitted together"}
	}
	if req.Scope != nil {
		mutation, err := service.server.m.Assets().RegisterTaskAssetScopes(taskID, companyScopeInputs(req.Scope))
		if err != nil {
			return nil, translateTaskAssetErr(err)
		}
		task.Notify()
		return mutation, nil
	}
	mutation, err := service.server.m.Assets().AttachAssetsToTask(taskID, req.AssetIDs, sourceSummary)
	if err != nil {
		return nil, translateTaskAssetErr(err)
	}
	task.Notify()
	return mutation, nil
}

func (service *TaskAuxService) DetachTaskAsset(rawTaskID string, assetID int64) error {
	task, ok := service.server.m.Task(rawTaskID)
	if !ok {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	taskID, _ := parseTaskID(task.ID)
	detached, err := service.server.m.Assets().DetachAssetFromTask(taskID, assetID)
	if err != nil {
		return translateTaskAssetErr(err)
	}
	if !detached {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "asset is not associated with this task"}
	}
	task.Notify()
	return nil
}

func (service *TaskAuxService) TaskIntentAssets(rawTaskID string) (any, error) {
	task, ok := service.server.m.Task(rawTaskID)
	if !ok {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	taskID, _ := parseTaskID(task.ID)
	assets, err := service.server.m.Assets().IntentAssets(taskID)
	if err != nil {
		return nil, translateTaskAssetErr(err)
	}
	return assets, nil
}

func (service *TaskAuxService) TaskLLMResolution(rawTaskID string) (any, error) {
	task, ok := service.server.m.Task(rawTaskID)
	if !ok {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	roles := map[string]taskLLMResolution{}
	for _, role := range []string{"mainagent", "planner", "worker"} {
		resolved, err := service.server.resolveTaskRoleLLM(task, role)
		if err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		roles[role] = resolved
	}
	return roles, nil
}

func (service *TaskAuxService) requirePG() (*db.DB, error) {
	if service.server.m.pg == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "the admin data source (PostgreSQL) is not connected"}
	}
	return service.server.m.pg, nil
}

func validateCategoryName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "the category name must not be empty"}
	}
	if utf8.RuneCountInString(trimmed) > db.MaxTaskCategoryNameRunes {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "the category name may be at most 80 characters"}
	}
	return nil
}

func translateTaskCategoryErr(err error) error {
	switch {
	case errors.Is(err, db.ErrTaskCategoryInvalid):
		return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	case errors.Is(err, db.ErrTaskCategoryNameConflict):
		return &api.ServiceError{Kind: api.ErrConflict, Message: "that category name already exists", Cause: err}
	case errors.Is(err, db.ErrTaskCategoryNotFound), errors.Is(err, db.ErrTaskCategoryTaskNotFound):
		return &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error(), Cause: err}
	default:
		return &api.ServiceError{Cause: err}
	}
}

func translateTaskTemplateErr(err error) error {
	switch {
	case errors.Is(err, db.ErrTaskTemplateInvalid):
		return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	case errors.Is(err, db.ErrTaskTemplateNameConflict):
		return &api.ServiceError{Kind: api.ErrConflict, Message: "that template name already exists", Cause: err}
	case errors.Is(err, db.ErrTaskTemplateNotFound):
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "task template not found", Cause: err}
	default:
		return &api.ServiceError{Cause: err}
	}
}

func translateTaskArchiveErr(err error) error {
	if errors.Is(err, db.ErrTaskArchiveNotFound) {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error(), Cause: err}
	}
	if errors.Is(err, db.ErrTaskArchiveIneligible) ||
		errors.Is(err, db.ErrTaskArchiveQueued) ||
		errors.Is(err, db.ErrTaskArchiveDependent) ||
		errors.Is(err, db.ErrTaskArchiveState) ||
		errors.Is(err, db.ErrTaskArchiveDeleteBlocked) {
		return &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
	}
	return &api.ServiceError{Cause: err}
}

func translateTaskAssetErr(err error) error {
	switch {
	case errors.Is(err, db.ErrTaskAssetInvalid):
		return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	case errors.Is(err, db.ErrTaskAssetTaskNotFound), errors.Is(err, db.ErrTaskAssetAssetNotFound):
		return &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error(), Cause: err}
	default:
		return &api.ServiceError{Cause: err}
	}
}

func toLegacyTaskTemplateReq(req api.TaskTemplateRequest) taskTemplateRequest {
	rules := make([]taskInterceptRuleReq, len(req.InterceptRules))
	for index, rule := range req.InterceptRules {
		rules[index] = taskInterceptRuleReq{
			Enabled: rule.Enabled,
			Action:  rule.Action,
			Kind:    rule.Kind,
			Pattern: rule.Pattern,
			Note:    rule.Note,
		}
	}
	return taskTemplateRequest{
		Name:           req.Name,
		Description:    req.Description,
		Goal:           req.Goal,
		CategoryID:     req.CategoryID,
		InterceptRules: rules,
	}
}
