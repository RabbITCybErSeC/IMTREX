package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/RabbITCybErSeC/IMTREX/traffic"
)

type trafficRewriteService struct {
	server *Server
}

func newTrafficRewriteService(server *Server) *trafficRewriteService {
	service := &trafficRewriteService{server: server}
	if err := service.reloadRewriteRules(context.Background()); err != nil {
		log.Printf("[traffic] failed to load rewrite rules: %v", err)
	}
	return service
}

func rewriteRuleFromRecord(record db.TrafficRewriteRule) (traffic.RewriteRule, error) {
	rule := traffic.RewriteRule{
		ID:        record.ID,
		Name:      record.Name,
		Enabled:   record.Enabled,
		Priority:  record.Priority,
		Phase:     record.Phase,
		CreatedAt: record.CreatedAt,
		UpdatedAt: record.UpdatedAt,
	}
	if len(record.Matchers) > 0 {
		if err := json.Unmarshal(record.Matchers, &rule.Matchers); err != nil {
			return traffic.RewriteRule{}, err
		}
	}
	if len(record.Actions) > 0 {
		if err := json.Unmarshal(record.Actions, &rule.Actions); err != nil {
			return traffic.RewriteRule{}, err
		}
	}
	if rule.Matchers == nil {
		rule.Matchers = []traffic.Matcher{}
	}
	if rule.Actions == nil {
		rule.Actions = []traffic.Action{}
	}
	return rule, nil
}

func rewriteRecordFromRule(rule traffic.RewriteRule) (db.TrafficRewriteRule, error) {
	matchers := rule.Matchers
	if matchers == nil {
		matchers = []traffic.Matcher{}
	}
	actions := rule.Actions
	if actions == nil {
		actions = []traffic.Action{}
	}
	matchersJSON, err := json.Marshal(matchers)
	if err != nil {
		return db.TrafficRewriteRule{}, err
	}
	actionsJSON, err := json.Marshal(actions)
	if err != nil {
		return db.TrafficRewriteRule{}, err
	}
	return db.TrafficRewriteRule{
		ID:       rule.ID,
		Name:     rule.Name,
		Enabled:  rule.Enabled,
		Priority: rule.Priority,
		Phase:    rule.Phase,
		Matchers: matchersJSON,
		Actions:  actionsJSON,
	}, nil
}

func rewriteValidationError(err error) error {
	return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
}

func translateTrafficRewriteError(err error) error {
	if err == nil {
		return nil
	}
	var serviceErr *api.ServiceError
	if errors.As(err, &serviceErr) {
		return err
	}
	switch {
	case errors.Is(err, db.ErrTrafficRewriteRuleNotFound):
		return &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error()}
	case errors.Is(err, db.ErrTrafficRewriteRuleLimit),
		errors.Is(err, db.ErrTrafficRewriteRuleEnabledLimit):
		return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error()}
	default:
		return &api.ServiceError{Cause: err}
	}
}

func (service *trafficRewriteService) reloadRewriteRules(ctx context.Context) error {
	if service == nil || service.server == nil || service.server.m == nil {
		return nil
	}
	trafficStore := service.server.m.Traffic()
	pg := service.server.m.pg
	if trafficStore == nil || pg == nil {
		return nil
	}
	records, err := pg.ListTrafficRewriteRules(ctx)
	if err != nil {
		return err
	}
	rules := make([]traffic.RewriteRule, 0, len(records))
	for _, record := range records {
		rule, err := rewriteRuleFromRecord(record)
		if err != nil {
			return err
		}
		rules = append(rules, rule)
	}
	return trafficStore.SetRewriteRules(rules)
}

func applyTrafficRewriteRequest(incoming traffic.RewriteRule, request api.TrafficRewriteRuleRequest) traffic.RewriteRule {
	if request.Name != nil {
		incoming.Name = *request.Name
	}
	if request.Enabled != nil {
		incoming.Enabled = *request.Enabled
	}
	if request.Priority != nil {
		incoming.Priority = *request.Priority
	}
	if request.Phase != nil {
		incoming.Phase = *request.Phase
	}
	if request.Matchers != nil {
		incoming.Matchers = append([]traffic.Matcher{}, (*request.Matchers)...)
	}
	if request.Actions != nil {
		incoming.Actions = append([]traffic.Action{}, (*request.Actions)...)
	}
	return incoming
}

func (service *trafficRewriteService) ListTrafficRewriteRules(ctx context.Context) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic rewrite rules are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	records, err := pg.ListTrafficRewriteRules(ctx)
	if err != nil {
		return nil, translateTrafficRewriteError(err)
	}
	rules := make([]traffic.RewriteRule, 0, len(records))
	enabled := 0
	for _, record := range records {
		rule, err := rewriteRuleFromRecord(record)
		if err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		if rule.Enabled {
			enabled++
		}
		rules = append(rules, traffic.MaskRewriteRule(rule))
	}
	return map[string]any{
		"rules":       rules,
		"total":       len(rules),
		"enabled":     enabled,
		"max_rules":   traffic.MaxRewriteRules,
		"max_enabled": traffic.MaxEnabledRewriteRules,
	}, nil
}

func (service *trafficRewriteService) GetTrafficRewriteRule(ctx context.Context, id string) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic rewrite rules are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	record, err := pg.GetTrafficRewriteRule(ctx, id)
	if err != nil {
		return nil, translateTrafficRewriteError(err)
	}
	if record == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: db.ErrTrafficRewriteRuleNotFound.Error()}
	}
	rule, err := rewriteRuleFromRecord(*record)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return traffic.MaskRewriteRule(rule), nil
}

func (service *trafficRewriteService) CreateTrafficRewriteRule(ctx context.Context, request api.TrafficRewriteRuleRequest) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic rewrite rules are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	rule := applyTrafficRewriteRequest(traffic.RewriteRule{}, request)
	rule.Enabled = false
	rule = traffic.NormalizeRewriteRule(rule)
	if err := traffic.ValidateRewriteRule(rule); err != nil {
		return nil, rewriteValidationError(err)
	}
	record, err := rewriteRecordFromRule(rule)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	saved, err := pg.CreateTrafficRewriteRule(ctx, record)
	if err != nil {
		return nil, translateTrafficRewriteError(err)
	}
	if err := service.reloadRewriteRules(ctx); err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	savedRule, err := rewriteRuleFromRecord(*saved)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return traffic.MaskRewriteRule(savedRule), nil
}

func (service *trafficRewriteService) UpdateTrafficRewriteRule(ctx context.Context, id string, request api.TrafficRewriteRuleRequest) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic rewrite rules are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	existingRecord, err := pg.GetTrafficRewriteRule(ctx, id)
	if err != nil {
		return nil, translateTrafficRewriteError(err)
	}
	if existingRecord == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: db.ErrTrafficRewriteRuleNotFound.Error()}
	}
	existingRule, err := rewriteRuleFromRecord(*existingRecord)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	incoming := existingRule
	if request.Actions == nil {
		incoming.Actions = traffic.MaskRewriteRule(existingRule).Actions
	}
	incoming = applyTrafficRewriteRequest(incoming, request)
	incoming.ID = id
	incoming = traffic.NormalizeRewriteRule(incoming)
	resolved, err := traffic.ResolveSensitiveActions(incoming, existingRule)
	if err != nil {
		return nil, rewriteValidationError(err)
	}
	resolved = traffic.NormalizeRewriteRule(resolved)
	resolved.ID = id
	if err := traffic.ValidateRewriteRule(resolved); err != nil {
		return nil, rewriteValidationError(err)
	}
	record, err := rewriteRecordFromRule(resolved)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	saved, err := pg.UpdateTrafficRewriteRule(ctx, record)
	if err != nil {
		return nil, translateTrafficRewriteError(err)
	}
	if err := service.reloadRewriteRules(ctx); err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	savedRule, err := rewriteRuleFromRecord(*saved)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return traffic.MaskRewriteRule(savedRule), nil
}

func (service *trafficRewriteService) DeleteTrafficRewriteRule(ctx context.Context, id string) error {
	if service == nil || service.server == nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic rewrite rules are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteTrafficRewriteRule(ctx, id); err != nil {
		return translateTrafficRewriteError(err)
	}
	if err := service.reloadRewriteRules(ctx); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *trafficRewriteService) ToggleTrafficRewriteRule(ctx context.Context, id string, enabled *bool) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic rewrite rules are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	target := false
	if enabled != nil {
		target = *enabled
	} else {
		existing, err := pg.GetTrafficRewriteRule(ctx, id)
		if err != nil {
			return nil, translateTrafficRewriteError(err)
		}
		if existing == nil {
			return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: db.ErrTrafficRewriteRuleNotFound.Error()}
		}
		target = !existing.Enabled
	}
	saved, err := pg.SetTrafficRewriteRuleEnabled(ctx, id, target)
	if err != nil {
		return nil, translateTrafficRewriteError(err)
	}
	if err := service.reloadRewriteRules(ctx); err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	savedRule, err := rewriteRuleFromRecord(*saved)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return traffic.MaskRewriteRule(savedRule), nil
}

type trafficRewriteExchangeDTO struct {
	ID             string   `json:"id"`
	TS             string   `json:"ts"`
	Host           string   `json:"host"`
	Method         string   `json:"method"`
	URL            string   `json:"url"`
	Status         int      `json:"status"`
	ContentType    string   `json:"content_type"`
	RespLen        int      `json:"resp_len"`
	Rewritten      bool     `json:"rewritten"`
	RewriteRuleIDs []string `json:"rewrite_rule_ids,omitempty"`
}

func (service *trafficRewriteService) GetTrafficWithRewrite(_ context.Context, query api.TrafficPageQuery, rewritten string) (map[string]any, error) {
	filter, err := traffic.NormalizeRewrittenFilter(rewritten)
	if err != nil {
		return nil, rewriteValidationError(err)
	}
	counters := traffic.RewriteCounters{}
	if service == nil || service.server == nil || service.server.m == nil {
		return map[string]any{"enabled": false, "exchanges": []any{}, "rewrite": counters, "rewrite_counters": counters}, nil
	}
	trafficStore := service.server.m.Traffic()
	enabled := service.server.m.TrafficEnabled()
	proxy := service.server.m.ProxyAddr()
	if !enabled {
		proxy = maskTrafficProxyPassword(proxy)
	}
	if trafficStore == nil {
		payload := map[string]any{"enabled": false, "exchanges": []any{}, "rewrite": counters, "rewrite_counters": counters}
		if proxy != "" {
			payload["proxy"] = proxy
		}
		return payload, nil
	}
	rows, matched, err := trafficStore.PageWithRewrite(traffic.PageQuery{
		Host:    query.Host,
		Method:  query.Method,
		Query:   query.Keyword,
		Body:    query.Body,
		Path:    query.Path,
		Status:  query.Status,
		RespMin: query.RespMin,
		RespMax: query.RespMax,
		Sort:    query.Sort,
		Order:   query.Order,
		TaskID:  query.TaskID,
	}, filter, query.Page, query.Size)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	count, _ := trafficStore.Count()
	exchanges := make([]trafficRewriteExchangeDTO, 0, len(rows))
	for _, row := range rows {
		exchanges = append(exchanges, trafficRewriteExchangeDTO{
			ID:             row.ID,
			TS:             rfc3339(time.Unix(row.TS, 0)),
			Host:           row.Host,
			Method:         row.Method,
			URL:            row.URL,
			Status:         row.Status,
			ContentType:    row.ContentType,
			RespLen:        row.RespLen,
			Rewritten:      row.Rewritten,
			RewriteRuleIDs: row.RewriteRuleIDs,
		})
	}
	counters = trafficStore.RewriteCounters()
	return map[string]any{
		"enabled":          enabled,
		"proxy":            proxy,
		"count":            count,
		"total":            matched,
		"page":             query.Page,
		"size":             query.Size,
		"exchanges":        exchanges,
		"rewrite":          counters,
		"rewrite_counters": counters,
	}, nil
}
