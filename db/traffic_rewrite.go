package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	MaxTrafficRewriteRules        = 100
	MaxEnabledTrafficRewriteRules = 50
)

var (
	ErrTrafficRewriteRuleNotFound     = errors.New("traffic rewrite rule not found")
	ErrTrafficRewriteRuleLimit        = errors.New("the maximum of 100 traffic rewrite rules has been reached")
	ErrTrafficRewriteRuleEnabledLimit = errors.New("the maximum of 50 enabled traffic rewrite rules has been reached")
)

const trafficRewriteRuleColumns = `id, COALESCE(name, ''), enabled, priority, COALESCE(phase, ''),
	COALESCE(matchers_enc, ''), COALESCE(actions_enc, ''), COALESCE(created, ''), COALESCE(updated, '')`

func (store *Store) scanTrafficRewriteRule(row interface{ Scan(...any) error }) (*TrafficRewriteRule, error) {
	rule := TrafficRewriteRule{}
	var matchersCipher, actionsCipher, created, updated string
	var enabled int
	if err := row.Scan(&rule.ID, &rule.Name, &enabled, &rule.Priority, &rule.Phase,
		&matchersCipher, &actionsCipher, &created, &updated); err != nil {
		return nil, err
	}
	rule.Enabled = enabled != 0
	matchers, err := store.openText(matchersCipher, trafficRewriteMatchersAAD)
	if err != nil {
		return nil, fmt.Errorf("open rewrite rule %s matchers: %w", rule.ID, err)
	}
	actions, err := store.openText(actionsCipher, trafficRewriteActionsAAD)
	if err != nil {
		return nil, fmt.Errorf("open rewrite rule %s actions: %w", rule.ID, err)
	}
	rule.Matchers = []byte(matchers)
	rule.Actions = []byte(actions)
	rule.CreatedAt = parsePBTime(created)
	rule.UpdatedAt = parsePBTime(updated)
	return &rule, nil
}

func (store *Store) ListTrafficRewriteRules(ctx context.Context) ([]TrafficRewriteRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + trafficRewriteRuleColumns + ` FROM traffic_rewrite_rules ORDER BY priority DESC, rowid ASC`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rules := []TrafficRewriteRule{}
	for rows.Next() {
		rule, err := store.scanTrafficRewriteRule(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, *rule)
	}
	return rules, rows.Err()
}

func (store *Store) GetTrafficRewriteRule(ctx context.Context, id string) (*TrafficRewriteRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + trafficRewriteRuleColumns + ` FROM traffic_rewrite_rules WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, nil
	}
	return store.scanTrafficRewriteRule(rows)
}

func (store *Store) CreateTrafficRewriteRule(ctx context.Context, rule TrafficRewriteRule) (*TrafficRewriteRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var id string
	err := store.withTransaction("create traffic rewrite rule", func(txApp core.App) error {
		var total int
		if err := txApp.NonconcurrentDB().NewQuery(
			`SELECT COUNT(*) FROM traffic_rewrite_rules`,
		).Row(&total); err != nil {
			return err
		}
		if total >= MaxTrafficRewriteRules {
			return ErrTrafficRewriteRuleLimit
		}
		record, err := createRecord(txApp, "traffic_rewrite_rules", map[string]any{
			"name": rule.Name, "enabled": false, "priority": rule.Priority, "phase": rule.Phase,
			"matchers_enc": string(rule.Matchers), "actions_enc": string(rule.Actions),
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return store.GetTrafficRewriteRule(ctx, id)
}

func (store *Store) UpdateTrafficRewriteRule(ctx context.Context, rule TrafficRewriteRule) (*TrafficRewriteRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := store.withTransaction("update traffic rewrite rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("traffic_rewrite_rules", rule.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTrafficRewriteRuleNotFound
		}
		if err != nil {
			return err
		}
		if rule.Enabled && !record.GetBool("enabled") {
			var enabledCount int
			if err := txApp.NonconcurrentDB().NewQuery(
				`SELECT COUNT(*) FROM traffic_rewrite_rules WHERE enabled = true AND id != {:id}`,
			).Bind(dbx.Params{"id": rule.ID}).Row(&enabledCount); err != nil {
				return err
			}
			if enabledCount >= MaxEnabledTrafficRewriteRules {
				return ErrTrafficRewriteRuleEnabledLimit
			}
		}
		record.Set("name", rule.Name)
		record.Set("enabled", rule.Enabled)
		record.Set("priority", rule.Priority)
		record.Set("phase", rule.Phase)
		record.Set("matchers_enc", string(rule.Matchers))
		record.Set("actions_enc", string(rule.Actions))
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTrafficRewriteRule(ctx, rule.ID)
}

func (store *Store) SetTrafficRewriteRuleEnabled(ctx context.Context, id string, enabled bool) (*TrafficRewriteRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := store.withTransaction("toggle traffic rewrite rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("traffic_rewrite_rules", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTrafficRewriteRuleNotFound
		}
		if err != nil {
			return err
		}
		if enabled && !record.GetBool("enabled") {
			var active int
			if err := txApp.NonconcurrentDB().NewQuery(
				`SELECT COUNT(*) FROM traffic_rewrite_rules WHERE enabled = true AND id != {:id}`,
			).Bind(dbx.Params{"id": id}).Row(&active); err != nil {
				return err
			}
			if active >= MaxEnabledTrafficRewriteRules {
				return ErrTrafficRewriteRuleEnabledLimit
			}
		}
		record.Set("enabled", enabled)
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTrafficRewriteRule(ctx, id)
}

func (store *Store) DeleteTrafficRewriteRule(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("delete traffic rewrite rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("traffic_rewrite_rules", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTrafficRewriteRuleNotFound
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}
