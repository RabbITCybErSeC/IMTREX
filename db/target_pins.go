package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (assets *AssetStore) TargetGateDatabase() *Store {
	if assets == nil {
		return nil
	}
	return assets.store
}

const targetPinColumns = `id, scope_type, COALESCE(scope_id, ''), COALESCE(target_key, ''), COALESCE(host, ''),
	port, COALESCE(pinned_ips, '[]'), name_only_effective, COALESCE(created_by, ''),
	COALESCE(revoked_at, ''), COALESCE(created, '')`

func scanTargetPin(row interface{ Scan(...any) error }) (*TargetPin, error) {
	pin := &TargetPin{}
	var pinnedIPsJSON, revokedAt, createdAt string
	var nameOnly int
	if err := row.Scan(&pin.ID, &pin.ScopeType, &pin.ScopeID, &pin.TargetKey, &pin.Host, &pin.Port,
		&pinnedIPsJSON, &nameOnly, &pin.CreatedBy, &revokedAt, &createdAt); err != nil {
		return nil, err
	}
	pin.NameOnlyEffective = nameOnly != 0
	if err := json.Unmarshal([]byte(pinnedIPsJSON), &pin.PinnedIPs); err != nil {
		return nil, err
	}
	if pin.PinnedIPs == nil {
		pin.PinnedIPs = []string{}
	}
	if revokedAt != "" {
		parsed := parsePBTime(revokedAt)
		pin.RevokedAt = &parsed
	}
	pin.CreatedAt = parsePBTime(createdAt)
	return pin, nil
}

func (store *Store) SaveTargetPin(ctx context.Context, pin TargetPin) (*TargetPin, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pinnedIPs := pin.PinnedIPs
	if pinnedIPs == nil {
		pinnedIPs = []string{}
	}
	encodedIPs, err := json.Marshal(pinnedIPs)
	if err != nil {
		return nil, err
	}
	var savedID string
	err = store.withTransaction("save target pin", func(txApp core.App) error {
		record, err := findByFilter(txApp, "target_pins",
			"scope_type = {:scopeType} && scope_id = {:scopeID} && target_key = {:targetKey} && revoked_at = ''",
			dbx.Params{"scopeType": pin.ScopeType, "scopeID": pin.ScopeID, "targetKey": pin.TargetKey})
		if err != nil {
			return err
		}
		if record == nil {
			collection, err := txApp.FindCollectionByNameOrId("target_pins")
			if err != nil {
				return err
			}
			record = core.NewRecord(collection)
			record.Set("scope_type", pin.ScopeType)
			record.Set("scope_id", pin.ScopeID)
			record.Set("target_key", pin.TargetKey)
		}
		record.Set("host", pin.Host)
		record.Set("port", pin.Port)
		record.Set("pinned_ips", string(encodedIPs))
		record.Set("name_only_effective", pin.NameOnlyEffective)
		record.Set("created_by", pin.CreatedBy)
		if err := txApp.Save(record); err != nil {
			return err
		}
		savedID = record.Id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return store.getTargetPin(savedID)
}

func (store *Store) getTargetPin(id string) (*TargetPin, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + targetPinColumns + ` FROM target_pins WHERE id = {:id}`,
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
	return scanTargetPin(rows)
}

func (store *Store) ListActiveTargetPins(ctx context.Context, scopeType, scopeID, host string) ([]TargetPin, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	params := dbx.Params{"scopeType": scopeType, "scopeID": scopeID}
	where := `scope_type = {:scopeType} AND scope_id = {:scopeID} AND revoked_at = ''`
	if host != "" {
		params["host"] = host
		where += ` AND host = {:host}`
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + targetPinColumns + ` FROM target_pins WHERE ` + where + ` ORDER BY rowid`,
	).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pins []TargetPin
	for rows.Next() {
		pin, err := scanTargetPin(rows)
		if err != nil {
			return nil, err
		}
		pins = append(pins, *pin)
	}
	return pins, rows.Err()
}

func (store *Store) ListTargetPins(ctx context.Context, scopeType, scopeID string, includeRevoked bool) ([]TargetPin, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	query := `SELECT ` + targetPinColumns + ` FROM target_pins WHERE scope_type = {:scopeType} AND scope_id = {:scopeID}`
	if !includeRevoked {
		query += ` AND revoked_at = ''`
	}
	query += ` ORDER BY rowid`
	rows, err := store.NonconcurrentDB().NewQuery(query).
		Bind(dbx.Params{"scopeType": scopeType, "scopeID": scopeID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pins []TargetPin
	for rows.Next() {
		pin, err := scanTargetPin(rows)
		if err != nil {
			return nil, err
		}
		pins = append(pins, *pin)
	}
	return pins, rows.Err()
}

func (store *Store) RevokeTargetPin(ctx context.Context, scopeType, scopeID, id string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	revoked := false
	err := store.withTransaction("revoke target pin", func(txApp core.App) error {
		record, err := txApp.FindRecordById("target_pins", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("scope_type") != scopeType || record.GetString("scope_id") != scopeID ||
			strings.TrimSpace(record.GetString("revoked_at")) != "" {
			return nil
		}
		record.Set("revoked_at", pbNow())
		if err := txApp.Save(record); err != nil {
			return err
		}
		revoked = true
		return nil
	})
	return revoked, err
}

func (store *Store) RevokeTargetPinsForScope(ctx context.Context, scopeType, scopeID string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var revoked int64
	err := store.withTransaction("revoke target pins", func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM target_pins
WHERE scope_type = {:scopeType} AND scope_id = {:scopeID} AND revoked_at = ''`).
			Bind(dbx.Params{"scopeType": scopeType, "scopeID": scopeID}).Rows()
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		now := pbNow()
		for _, id := range ids {
			record, err := txApp.FindRecordById("target_pins", id)
			if err != nil {
				return err
			}
			record.Set("revoked_at", now)
			if err := txApp.Save(record); err != nil {
				return err
			}
			revoked++
		}
		return nil
	})
	return revoked, err
}

func (store *Store) TaskTargetGateState(ctx context.Context, taskID string) (TaskTargetGateState, error) {
	if err := ctx.Err(); err != nil {
		return TaskTargetGateState{}, err
	}
	var targetGate, optOut, scoped int
	err := store.NonconcurrentDB().NewQuery(`
SELECT target_gate, target_gate_opt_out,
       EXISTS (SELECT 1 FROM task_scope WHERE task_scope.task_id = tasks.id)
FROM tasks WHERE id = {:id} AND COALESCE(deleted_at, '') = ''`).
		Bind(dbx.Params{"id": taskID}).Row(&targetGate, &optOut, &scoped)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskTargetGateState{}, nil
	}
	if err != nil {
		return TaskTargetGateState{}, err
	}
	state := TaskTargetGateState{OptOut: optOut != 0}
	if targetGate != 0 || state.OptOut {
		configured := targetGate != 0
		state.Configured = &configured
		state.Effective = configured
		return state, nil
	}
	state.Effective = scoped != 0 && !state.OptOut
	return state, nil
}

func (store *Store) TaskTargetGateEnabled(ctx context.Context, taskID string) (bool, error) {
	state, err := store.TaskTargetGateState(ctx, taskID)
	return state.Effective, err
}

func (store *Store) ConversationTargetGateEnabled(ctx context.Context, conversationID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var enabled int
	err := store.NonconcurrentDB().NewQuery(
		`SELECT target_gate FROM conversations WHERE id = {:id}`,
	).Bind(dbx.Params{"id": conversationID}).Row(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return enabled != 0, nil
}

func (store *Store) SetTaskTargetGateMode(ctx context.Context, taskID string, mode string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	targetGate, optOut := false, false
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto":
	case "on", "true", "enabled":
		targetGate = true
	case "off", "false", "disabled":
		optOut = true
	default:
		return fmt.Errorf("target gate mode must be auto, on or off: %q", mode)
	}
	return store.withTransaction("set task target gate mode", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", taskID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("target_gate", targetGate)
		record.Set("target_gate_opt_out", optOut)
		return txApp.Save(record)
	})
}

func (store *Store) TargetAssetRules(ctx context.Context, taskID string) (block, allow []AssetInterceptRule, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	block, err = store.ListAssetInterceptRules()
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(taskID) == "" {
		return block, nil, nil
	}
	taskRules, err := store.Assets().ListTaskInterceptRules(taskID)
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

func (store *Store) TaskScopeGrants(ctx context.Context, taskID string) ([]TargetScopeGrant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scopeID := taskID
	var grants []TargetScopeGrant
	egressRows, err := store.NonconcurrentDB().NewQuery(
		`SELECT kind, COALESCE(value, '') FROM task_scope_egress WHERE task_id = {:task} ORDER BY rowid`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	for egressRows.Next() {
		var kind, value string
		if err := egressRows.Scan(&kind, &value); err != nil {
			egressRows.Close()
			return nil, err
		}
		grants = appendTargetScopeGrant(grants, "task", scopeID, kind, value)
	}
	if err := egressRows.Err(); err != nil {
		egressRows.Close()
		return nil, err
	}
	egressRows.Close()

	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT kind, COALESCE(domain, ''), COALESCE(net, ''), COALESCE(company_id, '')
FROM task_scope
WHERE task_id = {:task} AND approved_by_operator = 1 AND kind <> 'company'
ORDER BY rowid`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, domain, network, companyID string
		if err := rows.Scan(&kind, &domain, &network, &companyID); err != nil {
			rows.Close()
			return nil, err
		}
		switch kind {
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

	companyRows, err := store.NonconcurrentDB().NewQuery(`
SELECT scope.kind, COALESCE(scope.domain, ''), COALESCE(scope.net, '')
FROM task_scope taskScope
JOIN company_scope scope ON scope.company_id = taskScope.company_id
WHERE taskScope.task_id = {:task} AND taskScope.kind = 'company'
  AND scope.approved_by_operator = 1
ORDER BY scope.rowid`).Bind(dbx.Params{"task": taskID}).Rows()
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

func (store *Store) DenyTargetApproval(ctx context.Context, approvalID string, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("deny target approval", func(txApp core.App) error {
		record, err := txApp.FindRecordById("intercept_pending", approvalID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("status", "denied")
		if strings.TrimSpace(record.GetString("decided_at")) == "" {
			record.Set("decided_at", pbNow())
		}
		if strings.TrimSpace(record.GetString("decided_by")) == "" {
			record.Set("decided_by", "system")
		}
		record.Set("reason", reason)
		return txApp.Save(record)
	})
}

func (store *Store) ClosePendingTargetApprovals(ctx context.Context, taskID, reason string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var closed int64
	err := store.withTransaction("close pending target approvals", func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM intercept_pending
WHERE task_id = {:task} AND status = 'pending' AND tool_name = 'TargetGate'`).
			Bind(dbx.Params{"task": taskID}).Rows()
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		now := pbNow()
		for _, id := range ids {
			record, err := txApp.FindRecordById("intercept_pending", id)
			if err != nil {
				return err
			}
			record.Set("status", "denied")
			record.Set("decided_at", now)
			record.Set("decided_by", "system")
			record.Set("reason", reason)
			if err := txApp.Save(record); err != nil {
				return err
			}
			closed++
		}
		return nil
	})
	return closed, err
}

func (assets *AssetStore) TaskIDsForAsset(ctx context.Context, assetID string) ([]string, error) {
	if assets == nil || assets.store == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var raw string
	err := assets.builder().NewQuery(
		`SELECT COALESCE(task_ids, '[]') FROM assets WHERE id = {:id}`,
	).Bind(dbx.Params{"id": assetID}).Row(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var taskIDs []string
	if err := json.Unmarshal([]byte(raw), &taskIDs); err != nil {
		return nil, err
	}
	return taskIDs, nil
}

var _ = time.Now

type TargetGatePostureTask struct {
	ID          string
	Name        string
	Description string
	Status      string
	TargetGate  *bool
	OptOut      bool
	Effective   bool
	Turbo       bool
}

func (store *Store) TargetGatePostureTasks(ctx context.Context) ([]TargetGatePostureTask, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tasks, err := store.ListTasks()
	if err != nil {
		return nil, err
	}
	out := make([]TargetGatePostureTask, 0, len(tasks))
	for _, task := range tasks {
		if IsTerminal(task.Status) {
			continue
		}
		state, err := store.TaskTargetGateState(ctx, task.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, TargetGatePostureTask{
			ID: task.ID, Name: task.Name, Description: task.Description, Status: task.Status,
			TargetGate: state.Configured, OptOut: state.OptOut, Effective: state.Effective, Turbo: task.Turbo,
		})
	}
	return out, nil
}
