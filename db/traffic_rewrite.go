package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	MaxTrafficRewriteRules        = 100
	MaxEnabledTrafficRewriteRules = 50
)

const (
	trafficRewriteMatchersAAD = "traffic_rewrite_rules.matchers"
	trafficRewriteActionsAAD  = "traffic_rewrite_rules.actions"
)

var (
	ErrTrafficRewriteRuleNotFound     = errors.New("traffic rewrite rule not found")
	ErrTrafficRewriteRuleLimit        = errors.New("the maximum of 100 traffic rewrite rules has been reached")
	ErrTrafficRewriteRuleEnabledLimit = errors.New("the maximum of 50 enabled traffic rewrite rules has been reached")
)

// TrafficRewriteRule is one stored rewrite rule with its matchers and actions
// already decrypted. The service layer converts the JSON blobs into the
// traffic package's declarative types.
type TrafficRewriteRule struct {
	ID        int64
	Name      string
	Enabled   bool
	Priority  int
	Phase     string
	Matchers  []byte
	Actions   []byte
	CreatedAt time.Time
	UpdatedAt time.Time
}

const trafficRewriteRuleColumns = `id, name, enabled, priority, phase, matchers_enc, actions_enc, created_at, updated_at`

func (d *DB) scanTrafficRewriteRule(row interface{ Scan(...any) error }) (*TrafficRewriteRule, error) {
	var rule TrafficRewriteRule
	var matchersCipher, actionsCipher string
	if err := row.Scan(&rule.ID, &rule.Name, &rule.Enabled, &rule.Priority, &rule.Phase,
		&matchersCipher, &actionsCipher, &rule.CreatedAt, &rule.UpdatedAt); err != nil {
		return nil, err
	}
	matchers, err := d.openText(matchersCipher, trafficRewriteMatchersAAD)
	if err != nil {
		return nil, fmt.Errorf("open rewrite rule %d matchers: %w", rule.ID, err)
	}
	actions, err := d.openText(actionsCipher, trafficRewriteActionsAAD)
	if err != nil {
		return nil, fmt.Errorf("open rewrite rule %d actions: %w", rule.ID, err)
	}
	rule.Matchers = []byte(matchers)
	rule.Actions = []byte(actions)
	return &rule, nil
}

func (d *DB) ListTrafficRewriteRules(ctx context.Context) ([]TrafficRewriteRule, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+trafficRewriteRuleColumns+` FROM traffic_rewrite_rules ORDER BY priority DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rules := []TrafficRewriteRule{}
	for rows.Next() {
		rule, err := d.scanTrafficRewriteRule(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, *rule)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return rules, nil
}

func (d *DB) GetTrafficRewriteRule(ctx context.Context, id int64) (*TrafficRewriteRule, error) {
	rule, err := d.scanTrafficRewriteRule(d.QueryRowContext(ctx,
		`SELECT `+trafficRewriteRuleColumns+` FROM traffic_rewrite_rules WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return rule, err
}

func (d *DB) CreateTrafficRewriteRule(ctx context.Context, rule TrafficRewriteRule) (*TrafficRewriteRule, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_rewrite_rules`).Scan(&total); err != nil {
		return nil, err
	}
	if total >= MaxTrafficRewriteRules {
		return nil, ErrTrafficRewriteRuleLimit
	}
	matchersCipher, err := d.sealRewriteText(rule.Matchers, trafficRewriteMatchersAAD)
	if err != nil {
		return nil, err
	}
	actionsCipher, err := d.sealRewriteText(rule.Actions, trafficRewriteActionsAAD)
	if err != nil {
		return nil, err
	}
	// Newly created rules always start disabled regardless of the caller input.
	var id int64
	var createdAt, updatedAt time.Time
	if err := tx.QueryRowContext(ctx, `
INSERT INTO traffic_rewrite_rules(name, enabled, priority, phase, matchers_enc, actions_enc)
VALUES ($1, false, $2, $3, $4, $5)
RETURNING id, created_at, updated_at`,
		rule.Name, rule.Priority, rule.Phase, matchersCipher, actionsCipher).Scan(&id, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	rule.ID = id
	rule.Enabled = false
	rule.CreatedAt = createdAt
	rule.UpdatedAt = updatedAt
	return &rule, nil
}

func (d *DB) UpdateTrafficRewriteRule(ctx context.Context, rule TrafficRewriteRule) (*TrafficRewriteRule, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var currentlyEnabled bool
	var createdAt time.Time
	if err := tx.QueryRowContext(ctx,
		`SELECT enabled, created_at FROM traffic_rewrite_rules WHERE id=$1 FOR UPDATE`, rule.ID).
		Scan(&currentlyEnabled, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTrafficRewriteRuleNotFound
		}
		return nil, err
	}
	if rule.Enabled && !currentlyEnabled {
		var enabled int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM traffic_rewrite_rules WHERE enabled AND id<>$1`, rule.ID).Scan(&enabled); err != nil {
			return nil, err
		}
		if enabled >= MaxEnabledTrafficRewriteRules {
			return nil, ErrTrafficRewriteRuleEnabledLimit
		}
	}
	matchersCipher, err := d.sealRewriteText(rule.Matchers, trafficRewriteMatchersAAD)
	if err != nil {
		return nil, err
	}
	actionsCipher, err := d.sealRewriteText(rule.Actions, trafficRewriteActionsAAD)
	if err != nil {
		return nil, err
	}
	var updatedAt time.Time
	if err := tx.QueryRowContext(ctx, `
UPDATE traffic_rewrite_rules
SET name=$2, enabled=$3, priority=$4, phase=$5, matchers_enc=$6, actions_enc=$7
WHERE id=$1
RETURNING updated_at`,
		rule.ID, rule.Name, rule.Enabled, rule.Priority, rule.Phase, matchersCipher, actionsCipher).Scan(&updatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	rule.CreatedAt = createdAt
	rule.UpdatedAt = updatedAt
	return &rule, nil
}

func (d *DB) SetTrafficRewriteRuleEnabled(ctx context.Context, id int64, enabled bool) (*TrafficRewriteRule, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	rule, err := d.scanTrafficRewriteRule(tx.QueryRowContext(ctx,
		`SELECT `+trafficRewriteRuleColumns+` FROM traffic_rewrite_rules WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTrafficRewriteRuleNotFound
	}
	if err != nil {
		return nil, err
	}
	if enabled && !rule.Enabled {
		var active int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM traffic_rewrite_rules WHERE enabled AND id<>$1`, id).Scan(&active); err != nil {
			return nil, err
		}
		if active >= MaxEnabledTrafficRewriteRules {
			return nil, ErrTrafficRewriteRuleEnabledLimit
		}
	}
	if err := tx.QueryRowContext(ctx,
		`UPDATE traffic_rewrite_rules SET enabled=$2 WHERE id=$1 RETURNING updated_at`, id, enabled).
		Scan(&rule.UpdatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	rule.Enabled = enabled
	return rule, nil
}

func (d *DB) DeleteTrafficRewriteRule(ctx context.Context, id int64) error {
	result, err := d.ExecContext(ctx, `DELETE FROM traffic_rewrite_rules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrTrafficRewriteRuleNotFound
	}
	return nil
}

func (d *DB) sealRewriteText(raw []byte, aad string) (string, error) {
	box, err := d.secretBox()
	if err != nil {
		return "", err
	}
	return box.Seal(string(raw), aad)
}
