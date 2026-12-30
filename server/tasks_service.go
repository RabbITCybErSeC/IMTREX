package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/notify"
	"github.com/RabbITCybErSeC/IMTREX/sandbox"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

// TaskEgressAuditDTO is the egress.jsonl file metadata returned by GET /api/tasks/:id/egress.
type TaskEgressAuditDTO struct {
	Path       string     `json:"path"`
	Exists     bool       `json:"exists"`
	SizeBytes  int64      `json:"size_bytes,omitempty"`
	ModifiedAt *time.Time `json:"modified_at,omitempty"`
	Error      string     `json:"error,omitempty"`
}

// TaskEgressDTO is returned by GET /api/tasks/:id/egress.
type TaskEgressDTO struct {
	TaskID         string                   `json:"task_id"`
	Domains        []string                 `json:"domains"`
	CIDRs          []string                 `json:"cidrs"`
	AllowRuleCount int                      `json:"allow_rule_count"`
	Audit          TaskEgressAuditDTO       `json:"audit"`
	Decisions      []sandbox.EgressDecision `json:"decisions"`
}

type taskService struct {
	server *Server
}

// taskWithTurboDTO keeps the canonical TaskDTO shape and exposes the per-task
// Turbo Mode switch without widening the shared DTO contract for other callers.
type taskWithTurboDTO struct {
	TaskDTO
	Turbo bool `json:"turbo"`
}

func taskResponse(task *Task, status string, turbo bool) taskWithTurboDTO {
	return taskWithTurboDTO{TaskDTO: taskDTO(task, status), Turbo: turbo}
}

func newTaskService(server *Server) *taskService {
	return &taskService{server: server}
}

func (service *taskService) ListTasks() (any, string, error) {
	return service.listTasksMatching(nil)
}

// resolveTaskCompanyFilter reports whether the requested company does not exist.
func (service *taskService) resolveTaskCompanyFilter(pg *db.DB, companyID int64) (bool, error) {
	if companyID <= 0 {
		return true, nil
	}
	company, err := pg.Companies().GetCompany(companyID)
	if err != nil {
		return false, &api.ServiceError{Cause: err}
	}
	return company == nil, nil
}

func (service *taskService) ListTasksForCompany(companyID int64) (any, string, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, "", err
	}
	empty, err := service.resolveTaskCompanyFilter(pg, companyID)
	if err != nil {
		return nil, "", err
	}
	if empty {
		return []taskWithTurboDTO{}, "", nil
	}
	companyAssets, err := pg.Assets().QueryByCompany(companyID, "", 0, 0)
	if err != nil {
		return nil, "", &api.ServiceError{Cause: err}
	}
	assetTaskIDs := make(map[string]bool)
	for _, asset := range companyAssets {
		if asset == nil {
			continue
		}
		for _, taskID := range asset.TaskIDs {
			assetTaskIDs[strconv.FormatInt(taskID, 10)] = true
		}
	}
	return service.listTasksMatching(func(task *Task) bool {
		if task == nil {
			return false
		}
		if assetTaskIDs[task.ID] {
			return true
		}
		return slices.Contains(task.lifecycleSnapshot().CompanyIDs, companyID)
	})
}

func (service *taskService) listTasksMatching(match func(*Task) bool) (any, string, error) {
	active := ""
	if task := service.server.m.ActiveTask(); task != nil {
		active = task.ID
	}
	list := service.server.m.List()
	pg := service.server.m.PG()
	metrics, _ := pg.TaskListMetricsAll()
	archiveBlockers, _ := pg.TaskArchiveBlockers()
	turboStates, _ := pg.ListTaskTurboStates(context.Background())
	dtos := make([]taskWithTurboDTO, 0, len(list))
	includedActive := false
	for _, task := range list {
		if match != nil && !match(task) {
			continue
		}
		if task.ID == active {
			includedActive = true
		}
		turbo := false
		if parsedID, parseErr := strconv.ParseInt(task.ID, 10, 64); parseErr == nil {
			turbo = turboStates[parsedID]
		}
		dto := taskWithTurboDTO{TaskDTO: taskDTO(task, service.server.resolvedTaskStatus(task)), Turbo: turbo}
		applyTaskArchiveBlocker(&dto.TaskDTO, archiveBlockers)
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
	if match != nil && !includedActive {
		active = ""
	}
	return dtos, active, nil
}

const (
	minAutonomousGoalRunes = 80
	targetlessGoalMarker   = "[targetless]"
)

// normalizeTaskGoal trims surrounding whitespace and strips sentence punctuation
// from URL matches so seeding never parses a trailing period/comma as part of
// the host.
func normalizeTaskGoal(goal string) string {
	trimmed := strings.TrimSpace(goal)
	return reURL.ReplaceAllStringFunc(trimmed, func(match string) string {
		return strings.TrimRight(match, ".,;:!?")
	})
}

// validateTaskGoal enforces the goal ambiguity gate: an autonomous task needs a
// concrete target and a sufficiently detailed objective unless the operator
// explicitly marks it [targetless].
func validateTaskGoal(goal string) error {
	goal = normalizeTaskGoal(goal)
	if strings.Contains(goal, targetlessGoalMarker) {
		return nil
	}
	if utf8.RuneCountInString(goal) < minAutonomousGoalRunes {
		return fmt.Errorf("the task goal is too ambiguous: describe the objective in at least %d characters, or include %s", minAutonomousGoalRunes, targetlessGoalMarker)
	}
	if _, _, _, ok := parseTarget(goal); !ok {
		return fmt.Errorf("the task goal is too ambiguous: include a target URL, IP, or domain, or include %s", targetlessGoalMarker)
	}
	return nil
}

// allowAutomaticRevival refuses to pull a timed-out, settling, or
// budget-exhausted task back to running merely because a goal was added.
func (service *taskService) allowAutomaticRevival(task *Task) bool {
	if task == nil {
		return false
	}
	if service.server.engine.isSettling(task.ID) || service.server.engine.IsDeleting(task.ID) {
		return false
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return true
	}
	allowed, err := task.Store.TaskAllowsAutomaticRevival(taskID)
	if err != nil {
		return true
	}
	return allowed
}

func (service *taskService) CreateTask(req api.CreateTaskRequest) (any, error) {
	description := req.Description
	if strings.TrimSpace(description) == "" {
		description = "untitled task"
	}
	goal := normalizeTaskGoal(req.Goal)
	if err := validateTaskGoal(goal); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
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
	targetGateMode := ""
	if len(req.TargetGate) > 0 {
		targetGateMode, err = api.ParseTargetGateMode(req.TargetGate)
		if err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
		}
	}

	task, err := service.server.m.CreateTaskWithOptions(description, goal, db.TaskCreateOptions{
		Name:                 strings.TrimSpace(req.Name),
		CategoryID:           req.CategoryID,
		SourceTaskIDs:        sourceIDs,
		CompanyIDs:           companyIDs,
		LLMProfileIDs:        profileIDs,
		LLMRotate:            req.LLMRotate,
		TimeoutSeconds:       timeoutSeconds,
		PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		CoverageEnabled:      req.CoverageEnabled,
		Turbo:                req.Turbo,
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
	if targetGateMode != "" && targetGateMode != "auto" {
		pg := service.server.m.PG()
		if pg != nil {
			taskID, parseErr := strconv.ParseInt(task.ID, 10, 64)
			if parseErr != nil || taskID <= 0 {
				return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid task id"}
			}
			oldMode := "auto"
			if state, stateErr := pg.TaskTargetGateState(context.Background(), taskID); stateErr == nil {
				oldMode = targetGateModeFromState(state)
			}
			if err := pg.SetTaskTargetGateMode(context.Background(), taskID, targetGateMode); err != nil {
				return nil, &api.ServiceError{Cause: err}
			}
			newMode := targetGateMode
			if state, stateErr := pg.TaskTargetGateState(context.Background(), taskID); stateErr == nil {
				newMode = targetGateModeFromState(state)
			}
			if oldMode != newMode {
				recordTargetGateActivity(service.server, task.ID, oldMode, newMode, req.OperatorUsername, req.ClientIP)
			}
		}
	}
	if req.Turbo {
		recordTaskTurboActivity(service.server, task.ID, false, true, req.OperatorUsername, req.ClientIP)
	}
	log.Printf("[task] created task #%s %q goal: %s", task.ID, description, goal)
	service.server.launchTask(task, description+" "+goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	return taskResponse(task, service.server.resolvedTaskStatus(task), req.Turbo), nil
}

func targetGateModeFromState(state db.TaskTargetGateState) string {
	if state.Configured == nil {
		return "auto"
	}
	if *state.Configured {
		return "on"
	}
	return "off"
}

func recordTargetGateActivity(server *Server, taskID string, oldMode string, newMode string, username string, clientIP string) {
	if server == nil || server.m == nil {
		return
	}
	if strings.TrimSpace(username) == "" {
		username = "unknown"
	}
	detail, _ := json.Marshal(map[string]any{
		"operator":  username,
		"username":  username,
		"client_ip": clientIP,
		"old":       oldMode,
		"new":       newMode,
		"old_value": oldMode,
		"new_value": newMode,
	})
	activity := db.Activity{
		Worker:  "operator",
		Kind:    "target_gate",
		Tool:    "target_gate",
		Summary: fmt.Sprintf("target gate changed from %s to %s by %s (client %s)", oldMode, newMode, username, clientIP),
		Detail:  string(detail),
	}
	appendTaskOperatorActivity(server, taskID, activity, "target-gate", "gate")
}

func recordTaskTurboActivity(server *Server, taskID string, oldValue bool, newValue bool, username string, clientIP string) {
	if server == nil || server.m == nil || oldValue == newValue {
		return
	}
	if strings.TrimSpace(username) == "" {
		username = "unknown"
	}
	oldLabel, newLabel := "off", "off"
	if oldValue {
		oldLabel = "on"
	}
	if newValue {
		newLabel = "on"
	}
	detail, _ := json.Marshal(map[string]any{
		"operator":  username,
		"username":  username,
		"client_ip": clientIP,
		"old":       oldValue,
		"new":       newValue,
		"old_value": oldValue,
		"new_value": newValue,
		"old_mode":  oldLabel,
		"new_mode":  newLabel,
	})
	activity := db.Activity{
		Worker:  "operator",
		Kind:    "turbo",
		Tool:    "turbo",
		Summary: fmt.Sprintf("Turbo mode changed from %s to %s by %s (client %s)", oldLabel, newLabel, username, clientIP),
		Detail:  string(detail),
	}
	appendTaskOperatorActivity(server, taskID, activity, "turbo", "turbo")
}

func appendTaskOperatorActivity(server *Server, taskID string, activity db.Activity, logTag string, label string) {
	if task, ok := server.m.Task(taskID); ok && task != nil && task.Store != nil && server.engine != nil {
		server.engine.emitActivity(task, activity)
		return
	}
	pg := server.m.PG()
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return
	}
	dbTask, err := pg.GetTask(id)
	if err != nil || dbTask == nil {
		return
	}
	if _, err := pg.Exploration(dbTask.ExplorationID).AppendActivity(activity); err != nil {
		log.Printf("[%s] failed to record task #%s %s activity: %v", logTag, taskID, label, err)
	}
}

func (service *taskService) GetTask(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	turbo := false
	if numericID, parseErr := strconv.ParseInt(task.ID, 10, 64); parseErr == nil {
		if pg := service.server.m.PG(); pg != nil {
			turbo, _ = pg.TaskTurboEnabled(context.Background(), numericID)
		}
	}
	dto := taskWithTurboDTO{TaskDTO: taskDTO(task, service.server.resolvedTaskStatus(task)), Turbo: turbo}
	archiveBlockers, _ := service.server.m.PG().TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto.TaskDTO, archiveBlockers)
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

	result, err := service.server.m.DeleteTask(canonicalID, opts)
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
	reopened, err := service.server.m.ReplaceTaskLLMProfiles(task.ID, req.LLMProfileIDs, active, req.LLMRotate)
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
		"llm_rotate":            llmState.LLMRotate,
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

func (service *taskService) TaskEgress(id string) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid task id"}
	}
	if service.server == nil || service.server.m == nil || service.server.m.pg == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable}
	}
	queryContext, cancelQuery := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelQuery()
	grants, err := service.server.m.pg.TaskScopeGrants(queryContext, taskID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	domains, cidrs := enforcedEgressAllowlist(grants)
	auditPath := sandbox.TaskEgressAuditPath(service.server.m.dir, taskID)
	report := sandbox.ReadEgressAudit(auditPath, 10)
	return TaskEgressDTO{
		TaskID:         task.ID,
		Domains:        domains,
		CIDRs:          cidrs,
		AllowRuleCount: len(domains) + len(cidrs),
		Audit: TaskEgressAuditDTO{
			Path:       sandbox.TaskEgressAuditDisplayPath(taskID),
			Exists:     report.Exists,
			SizeBytes:  report.SizeBytes,
			ModifiedAt: report.ModifiedAt,
			Error:      report.Error,
		},
		Decisions: report.Decisions,
	}, nil
}

func enforcedEgressAllowlist(grants []db.TargetScopeGrant) ([]string, []string) {
	domains := map[string]bool{}
	cidrs := map[string]bool{}
	for _, grant := range grants {
		value := strings.TrimSpace(grant.Value)
		if value == "" {
			continue
		}
		switch grant.Kind {
		case "domain_suffix", "exact_domain", "fuzzy_domain":
			domains[strings.ToLower(value)] = true
		case "cidr", "exact_ip", "fuzzy_ip":
			cidrs[value] = true
		}
	}
	return sortedStringKeys(domains), sortedStringKeys(cidrs)
}

func sortedStringKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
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

func taskScopePayload(assets *db.AssetStore, taskID int64) (map[string]any, error) {
	rows, err := assets.ListTaskScopeWithSourcesDetailed(taskID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	approval, err := assets.TaskScopeApprovalSummary(taskID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return map[string]any{
		"scope":         rows,
		"approval":      approval,
		"pending":       approval.Pending,
		"pending_count": approval.PendingCount,
	}, nil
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
	return taskScopePayload(assets, taskID)
}

func (service *taskService) ApproveTaskScope(id string, req api.TaskScopeApproveRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	assets, err := service.requireAssets()
	if err != nil {
		return nil, err
	}
	selectedIDs := make([]int64, 0, len(req.ScopeIDs)+len(req.IDs)+2)
	selectedIDs = append(selectedIDs, req.ScopeIDs...)
	selectedIDs = append(selectedIDs, req.IDs...)
	if req.ScopeID > 0 {
		selectedIDs = append(selectedIDs, req.ScopeID)
	}
	if req.ID > 0 {
		selectedIDs = append(selectedIDs, req.ID)
	}
	if !req.ApproveAll && len(selectedIDs) == 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "provide at least one scope id or approve_all=true"}
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	approvedCount, err := assets.ApproveTaskScope(taskID, selectedIDs, req.ApproveAll)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	payload, err := taskScopePayload(assets, taskID)
	if err != nil {
		return nil, err
	}
	payload["approved"] = approvedCount
	return payload, nil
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
	if service.allowAutomaticRevival(task) {
		service.server.reviveTask(task)
	}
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
	if service.allowAutomaticRevival(task) {
		service.server.reviveTask(task)
	}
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

func (service *taskService) ListTaskCredentials(id string, reveal bool) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid task id"}
	}
	credentials, err := pg.ListTaskCredentials(taskID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if !reveal {
		masked := make([]*db.TaskCredential, 0, len(credentials))
		for _, credential := range credentials {
			copy := *credential
			copy.Password = notify.MaskedValue(copy.Password)
			masked = append(masked, &copy)
		}
		credentials = masked
	}
	return credentials, nil
}

func (service *taskService) AddTaskCredential(id string, req api.TaskCredentialRequest) (any, error) {
	task, err := service.requireTask(id)
	if err != nil {
		return nil, err
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid task id"}
	}
	credential, err := pg.CreateTaskCredential(taskID, db.TaskCredentialInput{
		Label:    req.Label,
		Username: req.Username,
		Password: req.Password,
		Role:     req.Role,
		Notes:    req.Notes,
		Source:   "operator",
	})
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	masked := *credential
	masked.Password = notify.MaskedValue(masked.Password)
	return &masked, nil
}

func (service *taskService) DeleteTaskCredential(id string, credentialID int64) error {
	task, err := service.requireTask(id)
	if err != nil {
		return err
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "invalid task id"}
	}
	deleted, err := pg.DeleteTaskCredential(taskID, credentialID)
	if err != nil {
		return &api.ServiceError{Cause: err}
	}
	if !deleted {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "credential not found"}
	}
	return nil
}

func (service *taskService) CheckTaskExists(id string) error {
	_, err := service.requireTask(id)
	return err
}

func (service *taskService) requireTask(id string) (*Task, error) {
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
