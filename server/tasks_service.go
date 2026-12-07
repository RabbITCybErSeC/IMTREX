package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

type taskService struct {
	server *Server
}

func newTaskService(server *Server) *taskService {
	return &taskService{server: server}
}

func (service *taskService) ListTasks() (any, string, error) {
	active := ""
	if task := service.server.m.ActiveTask(); task != nil {
		active = task.ID
	}
	list := service.server.m.List()
	metrics, _ := service.server.m.PG().TaskListMetricsAll()
	archiveBlockers, _ := service.server.m.PG().TaskArchiveBlockers()
	dtos := make([]TaskDTO, 0, len(list))
	for _, task := range list {
		dto := taskDTO(task, service.server.resolvedTaskStatus(task))
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		metric := metrics[task.ExpID]
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		// Prefer the live in-memory heartbeat and fall back to persisted activity across restarts.
		dto.LastActivity = metric.LastActivity
		if live := service.server.engine.LastActivity(task.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = metric.Goals.Total
		dto.GoalsMet = metric.Goals.Met
		dto.InFlight = metric.RunningIntents
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
		dtos = append(dtos, dto)
	}
	return dtos, active, nil
}

func (service *taskService) CreateTask(req api.CreateTaskRequest) (any, error) {
	description := req.Description
	if strings.TrimSpace(description) == "" {
		description = "untitled task"
	}
	profileIDs := req.LLMProfileIDs
	if len(profileIDs) == 0 && req.LLMProfileID != nil {
		profileIDs = []int64{*req.LLMProfileID}
	}
	if err := service.server.validateTaskProfileIDs(profileIDs); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	timeoutSeconds := req.TimeoutSeconds
	if timeoutSeconds < 0 {
		timeoutSeconds = 0
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		return nil, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("at most %d linked tasks may be selected", db.MaxTaskSourceCount),
		}
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "a linked task id is invalid or duplicated"}
		}
		if _, ok := service.server.m.Task(strconv.FormatInt(id, 10)); !ok {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("linked task #%d does not exist", id)}
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		return nil, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("invalid linked companies: at most %d valid companies may be selected", db.MaxTaskCompanyCount),
			Cause:   err,
		}
	}
	ruleInputs := make([]taskInterceptRuleReq, len(req.InterceptRules))
	for index, rule := range req.InterceptRules {
		ruleInputs[index] = taskInterceptRuleReq{
			Enabled: rule.Enabled,
			Action:  rule.Action,
			Kind:    rule.Kind,
			Pattern: rule.Pattern,
			Note:    rule.Note,
		}
	}
	interceptRules, err := buildTaskInterceptRules(ruleInputs)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid task-level interception rules: " + err.Error(), Cause: err}
	}

	task, err := service.server.m.CreateTaskWithOptions(description, req.Goal, db.TaskCreateOptions{
		Name:                 strings.TrimSpace(req.Name),
		CategoryID:           req.CategoryID,
		SourceTaskIDs:        sourceIDs,
		CompanyIDs:           companyIDs,
		LLMProfileIDs:        profileIDs,
		TimeoutSeconds:       timeoutSeconds,
		PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		CoverageEnabled:      req.CoverageEnabled,
		InterceptRules:       interceptRules,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the task category does not exist or is invalid", Cause: err}
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the linked company does not exist or is invalid", Cause: err}
		}
		return nil, &api.ServiceError{Cause: err}
	}
	log.Printf("[task] created task #%s %q goal: %s", task.ID, description, req.Goal)
	service.server.launchTask(task, description+" "+req.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	return taskDTO(task, service.server.resolvedTaskStatus(task)), nil
}

func (service *taskService) GetTask(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	dto := taskDTO(task, service.server.resolvedTaskStatus(task))
	archiveBlockers, _ := service.server.m.PG().TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	return dto, nil
}

func (service *taskService) DeleteTask(ctx context.Context, id string, opts api.DeleteTaskOptions) (any, error) {
	canonicalID, ok := canonicalTaskID(id)
	if !ok {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid task id"}
	}
	if !service.server.beginTaskDelete(canonicalID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted"}
	}
	deleted := false
	defer func() {
		if !deleted {
			service.server.abortTaskDelete(canonicalID)
		}
	}()

	service.server.cancelTaskChat(canonicalID, agent.AbortTaskDeleted)
	drainCtx, cancelDrain := context.WithTimeout(ctx, taskDeleteDrainTimeout)
	defer cancelDrain()
	if err := service.server.waitTaskQuiescent(drainCtx, canonicalID); err != nil {
		return nil, &api.ServiceError{
			Kind:    api.ErrConflict,
			Message: "the task still has running agents, so the deletion was cancelled",
			Cause:   err,
		}
	}
	if err := service.server.drainTaskSideQuestions(drainCtx, canonicalID); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
	}

	result, err := service.server.m.DeleteTask(canonicalID, DeleteTaskOptions{
		DeleteAssets:     opts.DeleteAssets,
		DeleteTraffic:    opts.DeleteTraffic,
		DeleteFiles:      opts.DeleteFiles,
		DeleteFindings:   opts.DeleteFindings,
		DeleteLLMRecords: opts.DeleteLLMRecords,
	})
	if err != nil {
		var committed *taskDeleteCommittedError
		if errors.As(err, &committed) {
			service.server.cleanupDeletedTaskRuntime(canonicalID)
			deleted = true
			result.CleanupWarning = err.Error()
			return result, nil
		}
		return nil, &api.ServiceError{Cause: err}
	}

	service.server.cleanupDeletedTaskRuntime(canonicalID)
	deleted = true
	return result, nil
}

func (service *taskService) ControlTasksBatch(req api.BatchTaskControlRequest) (any, error) {
	if req.Action != "pause" && req.Action != "resume" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "action must be pause|resume"}
	}
	taskIDs := normalizeBatchTaskIDs(req.TaskIDs)
	if len(taskIDs) == 0 || len(taskIDs) > maxBatchControlIDs {
		return nil, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("the number of task_ids must be between 1 and %d", maxBatchControlIDs),
		}
	}
	items := make([]batchControlItem, 0, len(taskIDs))
	for _, parsed := range taskIDs {
		item := batchControlItem{ID: parsed.id}
		if !parsed.valid {
			item.Error = "bad task id"
			items = append(items, item)
			continue
		}
		task, ok := service.server.m.Task(parsed.id)
		if !ok {
			item.Error = "task not found"
			items = append(items, item)
			continue
		}
		result, err := service.server.applyTaskControl(task, req.Action)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.OK, item.Status, item.Queued = true, result.Status, result.Queued
		}
		items = append(items, item)
	}
	return items, nil
}

func (service *taskService) ControlTask(id string, action string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	if action != "pause" && action != "resume" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "action must be pause|resume"}
	}
	result, err := service.server.applyTaskControl(task, action)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
	}
	return result, nil
}

func (service *taskService) UpdateTaskLLMProfiles(id string, req api.UpdateTaskLLMProfilesRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	before := task.llmStateSnapshot()
	if err := service.server.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := service.server.m.ReplaceTaskLLMProfiles(task.ID, req.LLMProfileIDs, active)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	task.Notify()
	go service.server.reconcileConcurrency()
	llmState := task.llmStateSnapshot()
	result := map[string]any{
		"id":                    task.ID,
		"llm_profile_ids":       llmState.ProfileIDs,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState,
		"reopened_intents":      reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := service.server.emitManualTaskLLMSwitch(task, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	return result, nil
}

func (service *taskService) SetActiveTask(id string) error {
	if !service.server.m.SetActive(id) {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	if task, ok := service.server.m.Task(id); ok && !task.lifecycleSnapshot().Queued {
		service.server.engine.Run(service.server.ctx, task)
	}
	return nil
}

func (service *taskService) TaskCoverage(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	assets, err := service.requireAssets()
	if err != nil {
		return nil, err
	}
	if !task.CoverageEnabled {
		return &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}}, nil
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	cov, err := assets.TaskCoverageWithSources(taskID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	cov.Enabled = true
	return cov, nil
}

func (service *taskService) TaskCoverageGraph(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	assets, err := service.requireAssets()
	if err != nil {
		return nil, err
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	graph, err := assets.BuildCoverageGraph(taskID, task.ExpID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return graph, nil
}

func (service *taskService) TaskAssetRefs(id string, assetID int64) (any, any, any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, nil, nil, err
	}
	refs, err := task.Store.AssetRefsWithSources(assetID)
	if err != nil {
		return nil, nil, nil, &api.ServiceError{Cause: err}
	}
	intents := []CoverageAssetRefDTO{}
	facts := []CoverageAssetRefDTO{}
	findings := []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	return intents, facts, findings, nil
}

func (service *taskService) ControlIntent(ctx context.Context, id string, intentID int64, req api.IntentControlRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so its intents cannot be controlled"}
	}
	defer service.server.engine.decInflight(task.ID)

	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "action must be pause|resume|cancel"}
	}
	result, err := service.server.applyIntentControl(ctx, task, intentID, req.Action, req.Reason, req.Mode)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
	}
	return result, nil
}

func (service *taskService) SendWorkerMessage(id string, intentID int64, req api.WorkerMessageRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	message := strings.TrimSpace(req.Message)
	requestID := strings.TrimSpace(req.RequestID)
	if message == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the message must not be empty"}
	}
	if utf8.RuneCountInString(message) > 4000 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the message may not exceed 4000 characters"}
	}
	if !validWorkerMessageRequestID(requestID) {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "request_id must be 1-128 characters of letters, digits, -, _, . or :"}
	}

	if service.server.engine.IsDeleting(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a message cannot be sent to the worker"}
	}
	lifecycle := task.lifecycleSnapshot()
	switch {
	case lifecycle.Paused || service.server.engine.IsPaused(task.ID):
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is paused; resume it before sending a message to the worker"}
	case lifecycle.Queued:
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "a queued task cannot send a message to the worker"}
	case isTerminalStatus(lifecycle.Status):
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "a terminal task cannot send a message to the worker"}
	case service.server.engine.isSettling(task.ID):
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is wrapping up, so a message cannot be sent to the worker"}
	}

	node, err := task.Store.GetNode(intentID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if node == nil {
		if inherited, sourceErr := task.Store.GetNodeWithSources(intentID); sourceErr == nil && inherited != nil && inherited.Inherited {
			return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "an inherited intent is read-only, so a worker message cannot be sent"}
		}
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "intent not found"}
	}
	if node.Kind != db.KindIntent {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "node is not an intent"}
	}
	if node.State != "paused" {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "only a paused worker can be sent a message; pause it first"}
	}

	agentMessage, err := service.expandChatMentionMessage(message)
	if err != nil {
		return nil, err
	}
	// Root the detached run at server.ctx so a client disconnect does not abort the turn.
	if err := service.server.engine.runDetachedIntent(service.server.ctx, task, intentID, requestID, message, agentMessage); err != nil {
		if errors.Is(err, db.ErrIntentStateConflict) {
			return nil, &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
		}
		return nil, &api.ServiceError{Cause: err}
	}

	return map[string]any{
		"id":         intentID,
		"state":      "running",
		"accepted":   true,
		"request_id": requestID,
	}, nil
}

func (service *taskService) RerunIntent(id string, intentID int64) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so intents cannot be rerun"}
	}
	defer service.server.engine.decInflight(task.ID)

	before, err := task.Store.GetNode(intentID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	reopened, err := task.Store.ReopenIntent(intentID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if !reopened {
		return nil, &api.ServiceError{
			Kind:    api.ErrConflict,
			Message: "this intent is not in a rerunnable state (only blocked/exhausted/stopped can be rerun)",
		}
	}
	queued, err := service.server.admitTask(task, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(task, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, intentID, rollbackErr)
		}
		return nil, &api.ServiceError{Cause: err}
	}
	log.Printf("[task] #%s intent #%d reopened (rerun)", task.ID, intentID)
	return map[string]any{"id": task.ID, "reopened": intentID, "queued": queued}, nil
}

func (service *taskService) RerunBlockedIntents(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so intents cannot be rerun"}
	}
	defer service.server.engine.decInflight(task.ID)

	intents, err := task.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" {
			copied := *intent
			before = append(before, &copied)
		}
	}
	reopenedCount, err := task.Store.ReopenBlockedIntents()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	queued := false
	if reopenedCount > 0 {
		queued, err = service.server.admitTask(task, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(task, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			return nil, &api.ServiceError{Cause: err}
		}
		log.Printf("[task] #%s reopened %d blocked intents in bulk", task.ID, reopenedCount)
	}
	return map[string]any{"id": task.ID, "reopened": reopenedCount, "queued": queued}, nil
}

func (service *taskService) ListTaskScope(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	assets, err := service.requireAssets()
	if err != nil {
		return nil, err
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	rows, err := assets.ListTaskScopeWithSources(taskID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return rows, nil
}

func (service *taskService) AddTaskScope(id string, req api.TaskScopeRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	assets, err := service.requireAssets()
	if err != nil {
		return nil, err
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	scopeRow, err := assets.AddAgentScope(taskID, req.Kind, req.Value, req.Reason, "manual")
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	return scopeRow, nil
}

func (service *taskService) DeleteTaskScope(id string, scopeID int64) error {
	task, err := service.requireTask(id)
	if err != nil {
		return err
	}
	assets, err := service.requireAssets()
	if err != nil {
		return err
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	deleted, err := assets.DeleteTaskScope(taskID, scopeID)
	if err != nil {
		return &api.ServiceError{Cause: err}
	}
	if !deleted {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "scope row not found"}
	}
	return nil
}

func (service *taskService) ListGoals(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	goals, err := task.Store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return goalDTOs(goals), nil
}

func (service *taskService) AddGoal(id string, req api.GoalRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a goal cannot be added"}
	}
	defer service.server.engine.decInflight(task.ID)

	text := strings.TrimSpace(req.Text)
	if text == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the goal content must not be empty"}
	}
	payload := map[string]any{"text": text}
	if vulnClass := strings.TrimSpace(req.VulnClass); vulnClass != "" {
		payload["vulnclass"] = vulnClass
	}
	goalID, err := task.Store.AddGoal(payload, "human")
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if originFactID, _ := task.Store.OriginFactID(); originFactID > 0 && goalID > 0 {
		_ = task.Store.Link(originFactID, db.RelSpawns, goalID)
	}
	task.NotifyGoal([]string{text})
	service.server.reviveTask(task)
	node, _ := task.Store.GetNode(goalID)
	if node == nil {
		return nil, &api.ServiceError{Message: "the goal could not be read back after it was written"}
	}
	return goalDTO(node), nil
}

func (service *taskService) EditGoal(id string, goalID int64, req api.GoalRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a goal cannot be edited"}
	}
	defer service.server.engine.decInflight(task.ID)

	text := strings.TrimSpace(req.Text)
	if text == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the goal content must not be empty"}
	}
	node, err := task.Store.GetNode(goalID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if node == nil || node.Kind != db.KindGoal {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "the goal does not exist"}
	}
	oldText := goalDTO(node).Text
	if err := task.Store.UpdateGoalPayload(goalID, text, strings.TrimSpace(req.VulnClass)); err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	task.NotifyGoalEdited(oldText, text)
	service.server.reviveTask(task)
	updated, _ := task.Store.GetNode(goalID)
	if updated == nil {
		return nil, &api.ServiceError{Message: "the goal could not be read back after it was updated"}
	}
	return goalDTO(updated), nil
}

func (service *taskService) DeleteGoal(id string, goalID int64) error {
	task, err := service.requireTask(id)
	if err != nil {
		return err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a goal cannot be deleted"}
	}
	defer service.server.engine.decInflight(task.ID)

	node, err := task.Store.GetNode(goalID)
	if err != nil {
		return &api.ServiceError{Cause: err}
	}
	if node == nil || node.Kind != db.KindGoal {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "the goal does not exist"}
	}
	text := goalDTO(node).Text
	if err := task.Store.DeleteGoal(goalID); err != nil {
		return &api.ServiceError{Cause: err}
	}
	task.NotifyGoalDeleted(text)
	return nil
}

func (service *taskService) ListConstraints(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	rows, err := task.Store.ListConstraints()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return constraintDTOs(rows), nil
}

func (service *taskService) AddConstraint(id string, req api.ConstraintRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a constraint cannot be added"}
	}
	defer service.server.engine.decInflight(task.ID)

	text := strings.TrimSpace(req.Text)
	if text == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the constraint content must not be empty"}
	}
	kind := normalizeConstraintKind(req.Kind)
	if kind == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "kind must be allow or deny"}
	}
	constraintID, err := task.Store.AddConstraint(kind, text, "human")
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return ConstraintDTO{
		ID:     strconv.FormatInt(constraintID, 10),
		Kind:   kind,
		Text:   text,
		Origin: "human",
	}, nil
}

func (service *taskService) EditConstraint(id string, constraintID int64, req api.ConstraintRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a constraint cannot be edited"}
	}
	defer service.server.engine.decInflight(task.ID)

	text := strings.TrimSpace(req.Text)
	if text == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the constraint content must not be empty"}
	}
	kind := normalizeConstraintKind(req.Kind)
	if kind == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "kind must be allow or deny"}
	}
	if err := task.Store.UpdateConstraint(constraintID, kind, text); err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return ConstraintDTO{
		ID:   strconv.FormatInt(constraintID, 10),
		Kind: kind,
		Text: text,
	}, nil
}

func (service *taskService) DeleteConstraint(id string, constraintID int64) error {
	task, err := service.requireTask(id)
	if err != nil {
		return err
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a constraint cannot be deleted"}
	}
	defer service.server.engine.decInflight(task.ID)

	if err := task.Store.DeleteConstraint(constraintID); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *taskService) requireTask(id string) (*Task, error) {
	if service.server == nil || service.server.m == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	task, ok := service.server.m.Task(id)
	if !ok {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	return task, nil
}

func (service *taskService) requireAssets() (*db.AssetStore, error) {
	assets := service.server.m.Assets()
	if assets == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "the asset store is not enabled"}
	}
	return assets, nil
}

func (service *taskService) expandChatMentionMessage(message string) (string, error) {
	expanded, err := composeChatMentionMessage(service.server.m.pg, message)
	if err == nil {
		return expanded, nil
	}
	var inputErr *chatMentionInputError
	if errors.As(err, &inputErr) {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	return "", &api.ServiceError{Cause: err}
}

func (server *Server) cleanupDeletedTaskRuntime(taskID string) {
	server.engine.StopTask(taskID)
	server.taskAgentMu.Lock()
	delete(server.taskAgents, taskID)
	server.taskAgentMu.Unlock()
}
