package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// TargetPin is one persisted operator-approved destination pin. A pin is scoped
// to a task or conversation; an active pin (revoked_at IS NULL) covers a host
// across every port. PinnedIPs are the resolved addresses the direct platform
// dialer is allowed to use — a name-only pin can never satisfy a direct dial.
type TargetPin struct {
	ID                int64      `json:"id"`
	ScopeType         string     `json:"scope_type"`
	ScopeID           string     `json:"scope_id"`
	TargetKey         string     `json:"target_key"`
	Host              string     `json:"host"`
	Port              int        `json:"port"`
	PinnedIPs         []string   `json:"pinned_ips"`
	NameOnlyEffective bool       `json:"name_only_effective"`
	CreatedBy         string     `json:"created_by"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

// TaskTargetGateState is the persisted and effective state of a task's network
// target gate. Configured is nil for auto mode (the column is NULL).
type TaskTargetGateState struct {
	Configured *bool `json:"target_gate"`
	OptOut     bool  `json:"target_gate_opt_out"`
	Effective  bool  `json:"effective"`
}

// TargetScopeGrant is one operator-approved egress scope entry that covers a
// hostname or IP range without a per-host pin.
type TargetScopeGrant struct {
	ScopeType string
	ScopeID   string
	Kind      string // exact_domain | domain_suffix | exact_ip | cidr | ...
	Value     string
}

// TargetGateDatabase exposes the database handle to the target gate layer
// without making the intercept package reach into AssetStore internals.
func (s *AssetStore) TargetGateDatabase() *DB {
	if s == nil {
		return nil
	}
	return s.db
}

// The pgx stdlib driver has no database/sql Scan target for text[], so arrays
// cross the boundary as JSON text and are parsed with encoding/json.
const targetPinColumns = `id, scope_type, scope_id, target_key, host, port,
COALESCE(array_to_json(pinned_ips), '[]')::text, name_only_effective, created_by, revoked_at, created_at`

func scanTargetPin(row interface{ Scan(...any) error }) (*TargetPin, error) {
	var pin TargetPin
	var pinnedIPsJSON string
	if err := row.Scan(&pin.ID, &pin.ScopeType, &pin.ScopeID, &pin.TargetKey, &pin.Host, &pin.Port,
		&pinnedIPsJSON, &pin.NameOnlyEffective, &pin.CreatedBy, &pin.RevokedAt, &pin.CreatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(pinnedIPsJSON), &pin.PinnedIPs); err != nil {
		return nil, err
	}
	if pin.PinnedIPs == nil {
		pin.PinnedIPs = []string{}
	}
	return &pin, nil
}

// SaveTargetPin creates or refreshes the active pin for one scope and target
// key. Re-approving the same target updates its pinned IPs in place.
func (d *DB) SaveTargetPin(ctx context.Context, pin TargetPin) (*TargetPin, error) {
	if pin.PinnedIPs == nil {
		pin.PinnedIPs = []string{}
	}
	row := d.QueryRowContext(ctx, `
INSERT INTO target_pins(scope_type, scope_id, target_key, host, port, pinned_ips, name_only_effective, created_by)
VALUES ($1, $2, $3, $4, $5, $6::text[], $7, $8)
ON CONFLICT (scope_type, scope_id, target_key) WHERE revoked_at IS NULL
DO UPDATE SET host = EXCLUDED.host,
              port = EXCLUDED.port,
              pinned_ips = EXCLUDED.pinned_ips,
              name_only_effective = EXCLUDED.name_only_effective,
              created_by = EXCLUDED.created_by
RETURNING `+targetPinColumns,
		pin.ScopeType, pin.ScopeID, pin.TargetKey, pin.Host, pin.Port, pin.PinnedIPs,
		pin.NameOnlyEffective, pin.CreatedBy)
	return scanTargetPin(row)
}

// ListActiveTargetPins returns active pins for one scope. When host is non-empty
// only pins for that exact host are returned (any port).
func (d *DB) ListActiveTargetPins(ctx context.Context, scopeType, scopeID, host string) ([]TargetPin, error) {
	rows, err := d.QueryContext(ctx, `
SELECT `+targetPinColumns+`
FROM target_pins
WHERE scope_type = $1 AND scope_id = $2 AND revoked_at IS NULL
  AND ($3 = '' OR host = $3)
ORDER BY id`, scopeType, scopeID, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetPin
	for rows.Next() {
		pin, err := scanTargetPin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *pin)
	}
	return out, rows.Err()
}

// ListTargetPins returns pins for one scope, optionally including revoked ones.
func (d *DB) ListTargetPins(ctx context.Context, scopeType, scopeID string, includeRevoked bool) ([]TargetPin, error) {
	query := `SELECT ` + targetPinColumns + ` FROM target_pins WHERE scope_type = $1 AND scope_id = $2`
	if !includeRevoked {
		query += ` AND revoked_at IS NULL`
	}
	query += ` ORDER BY id`
	rows, err := d.QueryContext(ctx, query, scopeType, scopeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetPin
	for rows.Next() {
		pin, err := scanTargetPin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *pin)
	}
	return out, rows.Err()
}

// RevokeTargetPin revokes one active pin immediately.
func (d *DB) RevokeTargetPin(ctx context.Context, scopeType, scopeID string, id int64) (bool, error) {
	result, err := d.ExecContext(ctx, `
UPDATE target_pins SET revoked_at = now()
WHERE id = $1 AND scope_type = $2 AND scope_id = $3 AND revoked_at IS NULL`,
		id, scopeType, scopeID)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	return affected > 0, err
}

// RevokeTargetPinsForScope revokes every active pin in one scope.
func (d *DB) RevokeTargetPinsForScope(ctx context.Context, scopeType, scopeID string) (int64, error) {
	result, err := d.ExecContext(ctx, `
UPDATE target_pins SET revoked_at = now()
WHERE scope_type = $1 AND scope_id = $2 AND revoked_at IS NULL`, scopeType, scopeID)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// TaskTargetGateState reads the task's target gate configuration and computes
// the effective state: an explicit true/false wins; auto (NULL) is on for tasks
// with any scope row unless the task opted out.
func (d *DB) TaskTargetGateState(ctx context.Context, taskID int64) (TaskTargetGateState, error) {
	var state TaskTargetGateState
	var configured sql.NullBool
	var scoped bool
	err := d.QueryRowContext(ctx, `
SELECT target_gate, target_gate_opt_out,
       EXISTS (SELECT 1 FROM task_scope WHERE task_scope.task_id = tasks.id)
FROM tasks WHERE id = $1 AND deleted_at IS NULL`, taskID).
		Scan(&configured, &state.OptOut, &scoped)
	if err == sql.ErrNoRows {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if configured.Valid {
		value := configured.Bool
		state.Configured = &value
		state.Effective = value
		return state, nil
	}
	state.Effective = scoped && !state.OptOut
	return state, nil
}

// TaskTargetGateEnabled reports whether the task's target gate is in force.
func (d *DB) TaskTargetGateEnabled(ctx context.Context, taskID int64) (bool, error) {
	state, err := d.TaskTargetGateState(ctx, taskID)
	return state.Effective, err
}

// ConversationTargetGateEnabled reports whether a conversation's target gate is
// on (conversations default to false).
func (d *DB) ConversationTargetGateEnabled(ctx context.Context, conversationID int64) (bool, error) {
	var enabled bool
	err := d.QueryRowContext(ctx, `SELECT target_gate FROM conversations WHERE id = $1`, conversationID).Scan(&enabled)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return enabled, err
}

// SetTaskTargetGateMode persists auto/on/off for a task's target gate.
func (d *DB) SetTaskTargetGateMode(ctx context.Context, taskID int64, mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto":
		_, err := d.ExecContext(ctx, `UPDATE tasks SET target_gate = NULL, target_gate_opt_out = false WHERE id = $1`, taskID)
		return err
	case "on", "true", "enabled":
		_, err := d.ExecContext(ctx, `UPDATE tasks SET target_gate = true, target_gate_opt_out = false WHERE id = $1`, taskID)
		return err
	case "off", "false", "disabled":
		_, err := d.ExecContext(ctx, `UPDATE tasks SET target_gate = false, target_gate_opt_out = true WHERE id = $1`, taskID)
		return err
	default:
		return fmt.Errorf("target gate mode must be auto, on or off: %q", mode)
	}
}

// TargetAssetRules loads the global asset block rules plus the task's block and
// allow rules for the target gate. Allow rules also act as stored exemptions.
func (d *DB) TargetAssetRules(ctx context.Context, taskID int64) (block, allow []AssetInterceptRule, err error) {
	block, err = d.ListAssetInterceptRules()
	if err != nil {
		return nil, nil, err
	}
	if taskID <= 0 {
		return block, nil, nil
	}
	taskRules, err := d.Assets().ListTaskInterceptRules(taskID)
	if err != nil {
		return nil, nil, err
	}
	for _, rule := range taskRules {
		if rule.Action == "allow" {
			allow = append(allow, rule)
		} else {
			block = append(block, rule)
		}
	}
	return block, allow, nil
}

func (d *DB) tableHasColumn(ctx context.Context, table, column string) (bool, error) {
	var exists bool
	err := d.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2
)`, table, column).Scan(&exists)
	return exists, err
}

func (d *DB) tableExists(ctx context.Context, table string) (bool, error) {
	var exists bool
	err := d.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists)
	return exists, err
}

func scopeGrantKind(kind, value string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "root_domain", "domain", "domain_suffix":
		return "domain_suffix"
	case "subdomain", "exact_domain":
		return "exact_domain"
	case "ip":
		if strings.Contains(value, "/") {
			return "cidr"
		}
		return "exact_ip"
	case "cidr":
		return "cidr"
	case "exact_ip", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url":
		return strings.ToLower(kind)
	default:
		return ""
	}
}

func appendTargetScopeGrant(grants []TargetScopeGrant, scopeType, scopeID, kind, value string) []TargetScopeGrant {
	value = strings.TrimSpace(value)
	mapped := scopeGrantKind(kind, value)
	if value == "" || mapped == "" {
		return grants
	}
	return append(grants, TargetScopeGrant{ScopeType: scopeType, ScopeID: scopeID, Kind: mapped, Value: value})
}

// TaskScopeGrants returns the operator-approved egress scope grants for a task.
// Operator-approved task scope rows grant directly; company scope grants come
// from the frozen task_scope_egress snapshot when that table exists, otherwise
// from operator-approved company_scope rows.
func (d *DB) TaskScopeGrants(ctx context.Context, taskID int64) ([]TargetScopeGrant, error) {
	scopeID := fmt.Sprint(taskID)
	hasEgressSnapshot, err := d.tableExists(ctx, "task_scope_egress")
	if err != nil {
		return nil, err
	}
	var grants []TargetScopeGrant
	if hasEgressSnapshot {
		snapshotRows, err := d.QueryContext(ctx, `SELECT kind, value FROM task_scope_egress WHERE task_id = $1 ORDER BY id`, taskID)
		if err != nil {
			return nil, err
		}
		for snapshotRows.Next() {
			var kind, value string
			if err := snapshotRows.Scan(&kind, &value); err != nil {
				snapshotRows.Close()
				return nil, err
			}
			grants = appendTargetScopeGrant(grants, "task", scopeID, kind, value)
		}
		if err := snapshotRows.Err(); err != nil {
			snapshotRows.Close()
			return nil, err
		}
		snapshotRows.Close()
	}

	taskApproved, err := d.tableHasColumn(ctx, "task_scope", "approved_by_operator")
	if err != nil {
		return nil, err
	}
	taskQuery := `SELECT kind, COALESCE(domain, ''), COALESCE(net::text, ''), COALESCE(company_id, 0)
FROM task_scope WHERE task_id = $1`
	if hasEgressSnapshot {
		taskQuery += ` AND kind <> 'company'`
	}
	if taskApproved {
		taskQuery += ` AND approved_by_operator = true`
	} else {
		taskQuery += ` AND source = 'manual'`
	}
	taskQuery += ` ORDER BY id`
	rows, err := d.QueryContext(ctx, taskQuery, taskID)
	if err != nil {
		return nil, err
	}
	var companyIDs []int64
	seenCompany := map[int64]bool{}
	for rows.Next() {
		var kind, domain, network string
		var companyID int64
		if err := rows.Scan(&kind, &domain, &network, &companyID); err != nil {
			rows.Close()
			return nil, err
		}
		switch kind {
		case "company":
			if companyID > 0 && !seenCompany[companyID] {
				seenCompany[companyID] = true
				companyIDs = append(companyIDs, companyID)
			}
		case "root_domain", "subdomain", "domain":
			grants = appendTargetScopeGrant(grants, "task", scopeID, kind, domain)
		case "ip", "cidr":
			grants = appendTargetScopeGrant(grants, "task", scopeID, kind, network)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if len(companyIDs) == 0 {
		return grants, nil
	}
	companyApproved, err := d.tableHasColumn(ctx, "company_scope", "approved_by_operator")
	if err != nil {
		return nil, err
	}
	companyQuery := `SELECT kind, COALESCE(domain, ''), COALESCE(net::text, '')
FROM company_scope WHERE company_id = ANY($1::bigint[])`
	if companyApproved {
		companyQuery += ` AND approved_by_operator = true`
	}
	companyQuery += ` ORDER BY id`
	companyRows, err := d.QueryContext(ctx, companyQuery, companyIDs)
	if err != nil {
		return nil, err
	}
	defer companyRows.Close()
	for companyRows.Next() {
		var kind, domain, network string
		if err := companyRows.Scan(&kind, &domain, &network); err != nil {
			return nil, err
		}
		if kind == "domain" {
			grants = appendTargetScopeGrant(grants, "company", scopeID, "domain", domain)
			continue
		}
		grants = appendTargetScopeGrant(grants, "company", scopeID, kind, network)
	}
	return grants, companyRows.Err()
}

// DenyTargetApproval finalizes an approval row as denied (used when the operator
// approved a hostname but a resolved IP matched a block rule, or when the gate
// was switched off while waiting).
func (d *DB) DenyTargetApproval(ctx context.Context, approvalID int64, reason string) error {
	_, err := d.ExecContext(ctx, `
UPDATE intercept_pending
SET status = 'denied', decided_at = COALESCE(decided_at, now()),
    decided_by = COALESCE(NULLIF(decided_by, ''), 'system'), reason = $2
WHERE id = $1`, approvalID, reason)
	return err
}

// ClosePendingTargetApprovals closes every pending plain target-gate approval
// for a task so late approvals cannot pin anything.
func (d *DB) ClosePendingTargetApprovals(ctx context.Context, taskID, reason string) (int64, error) {
	result, err := d.ExecContext(ctx, `
UPDATE intercept_pending
SET status = 'denied', decided_at = now(), decided_by = 'system', reason = $2
WHERE task_id = $1 AND status = 'pending' AND tool_name = 'TargetGate'`, taskID, reason)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// TaskIDsForAsset returns the tasks an asset is linked to, so enrichment can
// evaluate every gated task scope before resolving or probing it.
func (s *AssetStore) TaskIDsForAsset(ctx context.Context, assetID int64) ([]int64, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT unnest(task_ids) FROM assets WHERE id = $1 ORDER BY 1`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var taskID int64
		if err := rows.Scan(&taskID); err != nil {
			return nil, err
		}
		out = append(out, taskID)
	}
	return out, rows.Err()
}
