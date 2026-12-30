package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/intercept"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

// InterceptService implements global tool interception, asset blocklist, and
// task-scoped intercept rule operations for the Gin API layer.
type interceptService struct {
	server *Server
}

func newInterceptService(server *Server) *interceptService {
	return &interceptService{server: server}
}

func (service *interceptService) ListRules() (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	rules, err := pg.ListInterceptRules()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if rules == nil {
		rules = []db.InterceptRule{}
	}
	return rules, nil
}

func (service *interceptService) CreateRule(req api.InterceptRuleRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	legacyReq := toLegacyInterceptRuleReq(req)
	if err := validateInterceptRuleReq(legacyReq); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	rule, err := pg.CreateInterceptRule(
		legacyReq.Name, legacyReq.MatchTarget, legacyReq.MatchType,
		legacyReq.Pattern, legacyReq.Action, legacyReq.Message,
		legacyReq.Priority, legacyReq.Enabled,
		legacyReq.TimeoutEnabled, legacyReq.TimeoutSeconds, legacyReq.TimeoutAction,
	)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	service.server.m.interceptor.Invalidate()
	return rule, nil
}

func (service *interceptService) UpdateRule(id int64, req api.InterceptRuleRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	legacyReq := toLegacyInterceptRuleReq(req)
	if err := validateInterceptRuleReq(legacyReq); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	rule, err := pg.UpdateInterceptRule(
		id, legacyReq.Name, legacyReq.MatchTarget, legacyReq.MatchType,
		legacyReq.Pattern, legacyReq.Action, legacyReq.Message,
		legacyReq.Priority, legacyReq.Enabled,
		legacyReq.TimeoutEnabled, legacyReq.TimeoutSeconds, legacyReq.TimeoutAction,
	)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	service.server.m.interceptor.Invalidate()
	return rule, nil
}

func (service *interceptService) DeleteRule(id int64) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteInterceptRule(id); err != nil {
		return &api.ServiceError{Cause: err}
	}
	service.server.m.interceptor.Invalidate()
	return nil
}

func (service *interceptService) ToggleRule(id int64, enabled bool) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.ToggleInterceptRule(id, enabled); err != nil {
		return &api.ServiceError{Cause: err}
	}
	service.server.m.interceptor.Invalidate()
	return nil
}

func (service *interceptService) ListPending() (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	pending, err := pg.ListPendingIntercepts()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	return pending, nil
}

func (service *interceptService) GetPending(id int64) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	pending, err := pg.GetInterceptPending(id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if pending == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "not found"}
	}
	return pending, nil
}

func (service *interceptService) DecidePending(id int64, decision string) error {
	return service.decidePendingWithNote(id, decision, "")
}

func (service *interceptService) decidePendingWithNote(id int64, decision, note string) error {
	if decision != "allowed" && decision != "denied" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "decision must be allowed or denied"}
	}
	if err := service.server.m.interceptor.DecideWithNote(id, decision == "allowed", note); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			return &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
		}
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *interceptService) DecidePendingBatch(ids []int64, decision, note string) (api.BatchApprovalResult, error) {
	result := api.BatchApprovalResult{Settled: []int64{}, Failed: []api.BatchApprovalFailure{}}
	status := "denied"
	if decision == "allow" {
		status = "allowed"
	}
	for _, id := range ids {
		if err := service.decidePendingWithNote(id, status, note); err != nil {
			result.Failed = append(result.Failed, api.BatchApprovalFailure{ID: id, Error: err.Error()})
			continue
		}
		result.Settled = append(result.Settled, id)
	}
	return result, nil
}

func (service *interceptService) ListHistory(query api.InterceptListQuery) (api.InterceptListResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.InterceptListResult{}, err
	}
	filter, err := validateInterceptFilter(query.Status, query.DecisionSource, query.DecidedBy)
	if err != nil {
		return api.InterceptListResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	if !query.HasPage && !query.HasSize && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListAllIntercepts(200)
		if err != nil {
			return api.InterceptListResult{}, &api.ServiceError{Cause: err}
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		return api.InterceptListResult{Items: items, Total: len(items)}, nil
	}
	page, size := clampInterceptPage(query.Page, query.Size)
	items, total, err := pg.ListAllInterceptsPage(page, size, filter)
	if err != nil {
		return api.InterceptListResult{}, &api.ServiceError{Cause: err}
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	return api.InterceptListResult{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: size,
		Paged:    true,
	}, nil
}

func (service *interceptService) GetHistoryDetail(id int64) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	detail, err := pg.GetInterceptDetail(id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if detail == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "not found"}
	}
	return detail, nil
}

func (service *interceptService) GetHistoryExecution(id int64, conversationQuery string) (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	target, err := pg.GetInterceptExecution(id)
	if errors.Is(err, db.ErrInterceptTaskDeleted) || errors.Is(err, db.ErrInterceptSessionDeleted) {
		return nil, &api.ServiceError{Kind: api.ErrInterceptGone, Message: err.Error(), Cause: err}
	}
	if errors.Is(err, db.ErrInterceptExecutionUnavailable) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
	}
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if target == nil {
		// Conversation deletion cascades approval rows; inspect the optional query ID to report 410 Gone when appropriate.
		if convID, parseErr := strconv.ParseInt(conversationQuery, 10, 64); parseErr == nil && convID > 0 {
			conv, getErr := pg.GetConversation(convID)
			if getErr != nil {
				return nil, &api.ServiceError{Cause: getErr}
			}
			if conv == nil {
				return nil, &api.ServiceError{Kind: api.ErrInterceptGone, Message: "the conversation has been deleted"}
			}
		}
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "the approval record has been deleted or does not exist"}
	}
	return map[string]any{
		"conversation_id": target.ConversationID,
		"task_id":         target.TaskID,
		"session":         target.Session,
		"seq":             target.Seq,
		"items":           activityDTOs(target.Items),
	}, nil
}

func (service *interceptService) ListTaskItems(taskID string, query api.InterceptListQuery) (api.InterceptListResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.InterceptListResult{}, err
	}
	filter, err := validateInterceptFilter(query.Status, query.DecisionSource, query.DecidedBy)
	if err != nil {
		return api.InterceptListResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	if !query.HasPage && !query.HasSize && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListTaskIntercepts(taskID)
		if err != nil {
			return api.InterceptListResult{}, &api.ServiceError{Cause: err}
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		return api.InterceptListResult{Items: items, Total: len(items)}, nil
	}
	page, size := clampInterceptPage(query.Page, query.Size)
	items, total, err := pg.ListTaskInterceptsPage(taskID, page, size, filter)
	if err != nil {
		return api.InterceptListResult{}, &api.ServiceError{Cause: err}
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	return api.InterceptListResult{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: size,
		Paged:    true,
	}, nil
}

func (service *interceptService) GetToolConfig() ([]string, error) {
	tools, err := service.server.m.interceptor.GetEnabledTools()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return tools, nil
}

func (service *interceptService) SetToolConfig(enabledTools []string) error {
	if enabledTools == nil {
		enabledTools = []string{}
	}
	if err := service.server.m.interceptor.SetEnabledTools(enabledTools); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *interceptService) GetJudgeConfig() intercept.JudgeConfig {
	return service.server.m.interceptor.GetJudgeConfig()
}

func (service *interceptService) SetJudgeConfig(cfg intercept.JudgeConfig) error {
	switch cfg.Mode {
	case "":
		cfg.Mode = intercept.JudgeModeClosed
	case intercept.JudgeModeClosed, intercept.JudgeModeFreeform:
	default:
		return &api.ServiceError{Kind: api.ErrValidation, Message: "mode must be closed or freeform"}
	}
	switch cfg.FailAction {
	case "allow", "ask", "deny":
	default:
		return &api.ServiceError{Kind: api.ErrValidation, Message: "fail_action must be allow, ask or deny"}
	}
	switch cfg.AskTimeoutAction {
	case "allow", "deny":
	default:
		return &api.ServiceError{Kind: api.ErrValidation, Message: "ask_timeout_action must be allow or deny"}
	}
	if err := service.server.m.interceptor.SetJudgeConfig(cfg); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *interceptService) JudgeUsage(days int) (any, error) {
	pg := service.server.m.PG()
	if pg == nil {
		return db.JudgeUsage{Daily: []db.JudgeDayUsage{}}, nil
	}
	usage, err := pg.JudgeUsageStats(days)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return usage, nil
}

func (service *interceptService) ListAssetRules() (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	rules, err := pg.ListAssetInterceptRules()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if rules == nil {
		rules = []db.AssetInterceptRule{}
	}
	return rules, nil
}

func (service *interceptService) CreateAssetRule(req api.AssetInterceptRuleRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	legacyReq := assetInterceptRuleReq{
		Enabled: req.Enabled,
		Kind:    req.Kind,
		Pattern: req.Pattern,
		Note:    req.Note,
	}
	if err := validateAssetInterceptRuleReq(&legacyReq); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	rule, err := pg.CreateAssetInterceptRule(legacyReq.Kind, legacyReq.Pattern, legacyReq.Note, legacyReq.Enabled)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return rule, nil
}

func (service *interceptService) UpdateAssetRule(id int64, req api.AssetInterceptRuleRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	legacyReq := assetInterceptRuleReq{
		Enabled: req.Enabled,
		Kind:    req.Kind,
		Pattern: req.Pattern,
		Note:    req.Note,
	}
	if err := validateAssetInterceptRuleReq(&legacyReq); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	rule, err := pg.UpdateAssetInterceptRule(id, legacyReq.Kind, legacyReq.Pattern, legacyReq.Note, legacyReq.Enabled)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return rule, nil
}

func (service *interceptService) DeleteAssetRule(id int64) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteAssetInterceptRule(id); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *interceptService) ToggleAssetRule(id int64, enabled bool) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.ToggleAssetInterceptRule(id, enabled); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *interceptService) ListTaskRules(taskID int64) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	rules, err := pg.Assets().ListTaskInterceptRules(taskID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if rules == nil {
		rules = []db.AssetInterceptRule{}
	}
	return rules, nil
}

func (service *interceptService) CreateTaskRule(taskID int64, req api.TaskInterceptRuleRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	legacyReq := taskInterceptRuleReq{
		Enabled: req.Enabled,
		Action:  req.Action,
		Kind:    req.Kind,
		Pattern: req.Pattern,
		Note:    req.Note,
	}
	if err := validateTaskInterceptRuleReq(&legacyReq); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	rule, err := pg.Assets().CreateTaskInterceptRule(taskID, legacyReq.Action, legacyReq.Kind, legacyReq.Pattern, legacyReq.Note, legacyReq.Enabled)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return rule, nil
}

func (service *interceptService) UpdateTaskRule(taskID int64, ruleID int64, req api.TaskInterceptRuleRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	legacyReq := taskInterceptRuleReq{
		Enabled: req.Enabled,
		Action:  req.Action,
		Kind:    req.Kind,
		Pattern: req.Pattern,
		Note:    req.Note,
	}
	if err := validateTaskInterceptRuleReq(&legacyReq); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	rule, err := pg.Assets().UpdateTaskInterceptRule(taskID, ruleID, legacyReq.Action, legacyReq.Kind, legacyReq.Pattern, legacyReq.Note, legacyReq.Enabled)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return rule, nil
}

func (service *interceptService) DeleteTaskRule(taskID int64, ruleID int64) (bool, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return false, err
	}
	deleted, err := pg.Assets().DeleteTaskInterceptRule(taskID, ruleID)
	if err != nil {
		return false, &api.ServiceError{Cause: err}
	}
	return deleted, nil
}

func (service *interceptService) ToggleTaskRule(taskID int64, ruleID int64, enabled bool) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.Assets().ToggleTaskInterceptRule(taskID, ruleID, enabled); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

type targetGatePostureTask struct {
	ID               string `json:"id"`
	Name             string `json:"name,omitempty"`
	Description      string `json:"description,omitempty"`
	Status           string `json:"status"`
	TargetGate       *bool  `json:"target_gate"`
	TargetGateOptOut bool   `json:"target_gate_opt_out"`
	Effective        bool   `json:"effective"`
}

func (service *interceptService) TargetGatePosture() (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	rows, err := pg.QueryContext(context.Background(), `
SELECT t.id, COALESCE(t.name, ''), COALESCE(t.description, ''), COALESCE(t.status, ''),
       t.target_gate, t.target_gate_opt_out,
       CASE WHEN t.target_gate IS NOT NULL THEN t.target_gate
            ELSE EXISTS (SELECT 1 FROM task_scope ts WHERE ts.task_id = t.id) AND NOT t.target_gate_opt_out
       END AS effective,
       COALESCE(t.turbo, false)
FROM tasks t
WHERE t.deleted_at IS NULL
  AND COALESCE(t.status, '') NOT IN ('done', 'failed', 'timeout')
ORDER BY t.id`)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	defer rows.Close()
	gateOffTasks := []targetGatePostureTask{}
	optedOutTasks := []targetGatePostureTask{}
	turboUnfinishedTasks := 0
	for rows.Next() {
		var id int64
		var task targetGatePostureTask
		var configured sql.NullBool
		var turbo bool
		if err := rows.Scan(&id, &task.Name, &task.Description, &task.Status, &configured, &task.TargetGateOptOut, &task.Effective, &turbo); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		task.ID = strconv.FormatInt(id, 10)
		if configured.Valid {
			value := configured.Bool
			task.TargetGate = &value
		}
		if !task.Effective {
			gateOffTasks = append(gateOffTasks, task)
		}
		if task.TargetGateOptOut {
			optedOutTasks = append(optedOutTasks, task)
		}
		if turbo {
			turboUnfinishedTasks++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return map[string]any{
		"gate_off":               len(gateOffTasks),
		"opted_out":              len(optedOutTasks),
		"gate_off_count":         len(gateOffTasks),
		"opted_out_count":        len(optedOutTasks),
		"unfinished_gate_off":    len(gateOffTasks),
		"unfinished_opted_out":   len(optedOutTasks),
		"gate_off_tasks":         gateOffTasks,
		"opted_out_tasks":        optedOutTasks,
		"turbo_unfinished_tasks": turboUnfinishedTasks,
	}, nil
}

func (service *interceptService) ListTaskTargetPins(taskID string) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "bad task id"}
	}
	task, err := pg.GetTask(id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if task == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	ctx := context.Background()
	pins, err := listTaskTargetPins(ctx, pg, "task", strconv.FormatInt(id, 10))
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if pins == nil {
		pins = []db.TargetPin{}
	}
	state, err := pg.TaskTargetGateState(ctx, id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return map[string]any{
		"pins":                pins,
		"mode":                targetGateModeFromState(state),
		"target_gate":         state.Configured,
		"target_gate_opt_out": state.OptOut,
		"effective":           state.Effective,
		"turbo":               task.Turbo,
	}, nil
}

func listTaskTargetPins(ctx context.Context, pg *db.DB, scopeType string, scopeID string) ([]db.TargetPin, error) {
	rows, err := pg.QueryContext(ctx, `
SELECT id, scope_type, scope_id, target_key, host, port,
       COALESCE(array_to_json(pinned_ips), '[]')::text, name_only_effective, created_by, revoked_at, created_at
FROM target_pins
WHERE scope_type = $1 AND scope_id = $2
ORDER BY id`, scopeType, scopeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []db.TargetPin{}
	for rows.Next() {
		var pin db.TargetPin
		var pinnedIPsJSON string
		if err := rows.Scan(&pin.ID, &pin.ScopeType, &pin.ScopeID, &pin.TargetKey, &pin.Host, &pin.Port,
			&pinnedIPsJSON, &pin.NameOnlyEffective, &pin.CreatedBy, &pin.RevokedAt, &pin.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(pinnedIPsJSON), &pin.PinnedIPs); err != nil {
			return nil, err
		}
		if pin.PinnedIPs == nil {
			pin.PinnedIPs = []string{}
		}
		out = append(out, pin)
	}
	return out, rows.Err()
}

func (service *interceptService) RevokeTaskTargetPin(taskID string, pinID int64) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if pinID <= 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "bad target pin id"}
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "bad task id"}
	}
	task, err := pg.GetTask(id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if task == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	revoked, err := pg.RevokeTargetPin(context.Background(), "task", strconv.FormatInt(id, 10), pinID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if !revoked {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "target pin not found"}
	}
	return map[string]any{"ok": true, "revoked": pinID, "deleted": pinID}, nil
}

func (service *interceptService) SetTaskTargetGate(taskID string, req api.TaskTargetGateRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "bad task id"}
	}
	task, err := pg.GetTask(id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if task == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	switch req.Mode {
	case "auto", "on", "off":
	default:
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "target_gate must be auto, true or false"}
	}
	ctx := context.Background()
	oldState, err := pg.TaskTargetGateState(ctx, id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	oldMode := targetGateModeFromState(oldState)
	if err := pg.SetTaskTargetGateMode(ctx, id, req.Mode); err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	state, err := pg.TaskTargetGateState(ctx, id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	newMode := targetGateModeFromState(state)
	released := int64(0)
	if !state.Effective {
		if count, closeErr := pg.ClosePendingTargetApprovals(ctx, strconv.FormatInt(id, 10), "target gate switched off; retry the tool call"); closeErr == nil {
			released = count
		}
	}
	if oldMode != newMode || oldState.Effective != state.Effective || oldState.OptOut != state.OptOut {
		recordTargetGateActivity(service.server, taskID, oldMode, newMode, req.OperatorUsername, req.ClientIP)
	}
	return map[string]any{
		"id":                  strconv.FormatInt(id, 10),
		"mode":                newMode,
		"target_gate":         state.Configured,
		"target_gate_opt_out": state.OptOut,
		"effective":           state.Effective,
		"released_approvals":  released,
	}, nil
}

func (service *interceptService) SetTaskTurbo(taskID string, req api.TaskTurboRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "bad task id"}
	}
	previous, found, err := pg.SetTaskTurbo(context.Background(), id, req.Turbo)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if !found {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	if previous != req.Turbo {
		recordTaskTurboActivity(service.server, taskID, previous, req.Turbo, req.OperatorUsername, req.ClientIP)
	}
	return map[string]any{
		"id":       strconv.FormatInt(id, 10),
		"turbo":    req.Turbo,
		"previous": previous,
	}, nil
}

func toLegacyInterceptRuleReq(req api.InterceptRuleRequest) interceptRuleReq {
	return interceptRuleReq{
		Name:           req.Name,
		Enabled:        req.Enabled,
		Priority:       req.Priority,
		MatchTarget:    req.MatchTarget,
		MatchType:      req.MatchType,
		Pattern:        req.Pattern,
		Action:         req.Action,
		Message:        req.Message,
		TimeoutEnabled: req.TimeoutEnabled,
		TimeoutSeconds: req.TimeoutSeconds,
		TimeoutAction:  req.TimeoutAction,
	}
}

func validateInterceptFilter(status string, decisionSource string, decidedBy string) (db.InterceptApprovalFilter, error) {
	filter := db.InterceptApprovalFilter{Status: status, DecisionSource: decisionSource, DecidedBy: decidedBy}
	switch filter.Status {
	case "", "pending", "allowed", "denied", "timeout":
	default:
		return filter, errors.New("status must be pending, allowed, denied or timeout")
	}
	switch filter.DecisionSource {
	case "", "model", "rule", "unknown":
	default:
		return filter, errors.New("decision_source must be model, rule or unknown")
	}
	switch filter.DecidedBy {
	case "", "human", "rule", "model", "system", "turbo", "legacy":
	default:
		return filter, errors.New("decided_by must be human, rule, model, system, turbo or legacy")
	}
	return filter, nil
}

func clampInterceptPage(page int, size int) (int, int) {
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	return page, size
}
