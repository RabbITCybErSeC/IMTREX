package server

import (
	"errors"
	"strconv"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/intercept"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

// InterceptService implements global tool interception, asset blocklist, and
// task-scoped intercept rule operations for the Gin API layer.
type InterceptService struct {
	server *Server
}

// NewInterceptService constructs an InterceptService backed by server.
func NewInterceptService(server *Server) *InterceptService {
	return &InterceptService{server: server}
}

func (service *InterceptService) ListRules() (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) CreateRule(req api.InterceptRuleRequest) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) UpdateRule(id int64, req api.InterceptRuleRequest) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) DeleteRule(id int64) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteInterceptRule(id); err != nil {
		return &api.ServiceError{Cause: err}
	}
	service.server.m.interceptor.Invalidate()
	return nil
}

func (service *InterceptService) ToggleRule(id int64, enabled bool) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	if err := pg.ToggleInterceptRule(id, enabled); err != nil {
		return &api.ServiceError{Cause: err}
	}
	service.server.m.interceptor.Invalidate()
	return nil
}

func (service *InterceptService) ListPending() (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) GetPending(id int64) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) DecidePending(id int64, decision string) error {
	if decision != "allowed" && decision != "denied" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "decision must be allowed or denied"}
	}
	if err := service.server.m.interceptor.Decide(id, decision == "allowed"); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			return &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
		}
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *InterceptService) ListHistory(query api.InterceptListQuery) (api.InterceptListResult, error) {
	pg, err := service.requirePG()
	if err != nil {
		return api.InterceptListResult{}, err
	}
	filter, err := validateInterceptFilter(query.Status, query.DecisionSource)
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

func (service *InterceptService) GetHistoryDetail(id int64) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) GetHistoryExecution(id int64, conversationQuery string) (map[string]any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) ListTaskItems(taskID string, query api.InterceptListQuery) (api.InterceptListResult, error) {
	pg, err := service.requirePG()
	if err != nil {
		return api.InterceptListResult{}, err
	}
	filter, err := validateInterceptFilter(query.Status, query.DecisionSource)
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

func (service *InterceptService) GetToolConfig() ([]string, error) {
	tools, err := service.server.m.interceptor.GetEnabledTools()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return tools, nil
}

func (service *InterceptService) SetToolConfig(enabledTools []string) error {
	if enabledTools == nil {
		enabledTools = []string{}
	}
	if err := service.server.m.interceptor.SetEnabledTools(enabledTools); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *InterceptService) GetJudgeConfig() intercept.JudgeConfig {
	return service.server.m.interceptor.GetJudgeConfig()
}

func (service *InterceptService) SetJudgeConfig(cfg intercept.JudgeConfig) error {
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

func (service *InterceptService) JudgeUsage(days int) (any, error) {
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

func (service *InterceptService) ListAssetRules() (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) CreateAssetRule(req api.AssetInterceptRuleRequest) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) UpdateAssetRule(id int64, req api.AssetInterceptRuleRequest) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) DeleteAssetRule(id int64) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteAssetInterceptRule(id); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *InterceptService) ToggleAssetRule(id int64, enabled bool) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	if err := pg.ToggleAssetInterceptRule(id, enabled); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *InterceptService) ListTaskRules(taskID int64) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) CreateTaskRule(taskID int64, req api.TaskInterceptRuleRequest) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) UpdateTaskRule(taskID int64, ruleID int64, req api.TaskInterceptRuleRequest) (any, error) {
	pg, err := service.requirePG()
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

func (service *InterceptService) DeleteTaskRule(taskID int64, ruleID int64) (bool, error) {
	pg, err := service.requirePG()
	if err != nil {
		return false, err
	}
	deleted, err := pg.Assets().DeleteTaskInterceptRule(taskID, ruleID)
	if err != nil {
		return false, &api.ServiceError{Cause: err}
	}
	return deleted, nil
}

func (service *InterceptService) ToggleTaskRule(taskID int64, ruleID int64, enabled bool) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	if err := pg.Assets().ToggleTaskInterceptRule(taskID, ruleID, enabled); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *InterceptService) requirePG() (*db.DB, error) {
	if service.server.m.pg == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "the admin data source (PostgreSQL) is not connected"}
	}
	return service.server.m.pg, nil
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

func validateInterceptFilter(status string, decisionSource string) (db.InterceptApprovalFilter, error) {
	filter := db.InterceptApprovalFilter{Status: status, DecisionSource: decisionSource}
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
