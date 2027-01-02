package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var argvDeniedPrograms = map[string]bool{
	"sqlmap": true, "sqlite": true, "nmap": true,
	"sh": true, "bash": true, "zsh": true, "dash": true, "ash": true,
	"ksh": true, "mksh": true, "rbash": true, "posh": true, "yash": true,
	"csh": true, "tcsh": true, "fish": true,
	"python": true, "perl": true, "ruby": true, "node": true, "php": true,
	"awk": true, "find": true, "xargs": true, "env": true, "sudo": true,
	"su": true, "doas": true, "busybox": true, "lua": true, "expect": true,
	"osascript": true, "pwsh": true, "powershell": true, "cmd": true,
}

func ArgvProgramDenied(program string) bool {
	return argvDeniedPrograms[normalizeArgvProgram(program)]
}

func normalizeArgvProgram(program string) string {
	base := path.Base(strings.TrimSpace(program))
	base = strings.ToLower(base)
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".py")
	for _, prefix := range []string{"sqlmap", "sqlite", "nmap"} {
		if strings.HasPrefix(base, prefix) {
			return prefix
		}
	}
	return strings.TrimRight(base, "0123456789.")
}

func ValidateInterceptRule(matchType, action, pattern string) error {
	if matchType != "argv" || action != "allow" {
		return nil
	}
	program := firstArgvPatternWord(pattern)
	if program == "" {
		return fmt.Errorf("argv rule pattern must start with a program name")
	}
	if ArgvProgramDenied(program) {
		return fmt.Errorf("argv allow rules cannot be created for %q: the program can execute arbitrary code", program)
	}
	return nil
}

func firstArgvPatternWord(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return ""
	}
	var builder strings.Builder
	var quote byte
	for index := 0; index < len(pattern); index++ {
		character := pattern[index]
		if quote != 0 {
			if character == quote {
				quote = 0
				continue
			}
			if character == '\\' && quote == '"' && index+1 < len(pattern) {
				index++
				builder.WriteByte(pattern[index])
				continue
			}
			builder.WriteByte(character)
			continue
		}
		switch character {
		case '\'', '"':
			quote = character
		case '\\':
			if index+1 < len(pattern) {
				index++
				builder.WriteByte(pattern[index])
			}
		case ' ', '\t', '\r', '\n':
			return builder.String()
		default:
			builder.WriteByte(character)
		}
	}
	return builder.String()
}

const interceptRuleColumns = `id, name, enabled, priority, match_target, match_type, pattern, action,
	message, timeout_enabled, timeout_seconds, timeout_action, COALESCE(created, ''), COALESCE(updated, '')`

func scanInterceptRule(row interface{ Scan(...any) error }) (InterceptRule, error) {
	rule := InterceptRule{}
	var enabled, timeoutEnabled int
	var created, updated string
	if err := row.Scan(
		&rule.ID, &rule.Name, &enabled, &rule.Priority, &rule.MatchTarget, &rule.MatchType,
		&rule.Pattern, &rule.Action, &rule.Message, &timeoutEnabled, &rule.TimeoutSeconds,
		&rule.TimeoutAction, &created, &updated,
	); err != nil {
		return rule, err
	}
	rule.Enabled = enabled != 0
	rule.TimeoutEnabled = timeoutEnabled != 0
	rule.CreatedAt = parsePBTime(created)
	rule.UpdatedAt = parsePBTime(updated)
	return rule, nil
}

func (store *Store) ListInterceptRules() ([]InterceptRule, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + interceptRuleColumns + ` FROM intercept_rules ORDER BY priority DESC, rowid`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []InterceptRule
	for rows.Next() {
		rule, err := scanInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func (store *Store) CreateInterceptRule(name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	if err := ValidateInterceptRule(matchType, action, pattern); err != nil {
		return InterceptRule{}, err
	}
	var id string
	err := store.withTransaction("create intercept rule", func(txApp core.App) error {
		record, err := createRecord(txApp, "intercept_rules", map[string]any{
			"name": name, "enabled": enabled, "priority": priority, "match_target": matchTarget,
			"match_type": matchType, "pattern": pattern, "action": action, "message": message,
			"timeout_enabled": timeoutEnabled, "timeout_seconds": timeoutSeconds, "timeout_action": timeoutAction,
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	if err != nil {
		return InterceptRule{}, err
	}
	return store.getInterceptRule(id)
}

func (store *Store) getInterceptRule(id string) (InterceptRule, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + interceptRuleColumns + ` FROM intercept_rules WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return InterceptRule{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		return InterceptRule{}, sql.ErrNoRows
	}
	return scanInterceptRule(rows)
}

func (store *Store) UpdateInterceptRule(id string, name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	if err := ValidateInterceptRule(matchType, action, pattern); err != nil {
		return InterceptRule{}, err
	}
	err := store.withTransaction("update intercept rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("intercept_rules", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInterceptRuleNotFound
		}
		if err != nil {
			return err
		}
		record.Set("name", name)
		record.Set("enabled", enabled)
		record.Set("priority", priority)
		record.Set("match_target", matchTarget)
		record.Set("match_type", matchType)
		record.Set("pattern", pattern)
		record.Set("action", action)
		record.Set("message", message)
		record.Set("timeout_enabled", timeoutEnabled)
		record.Set("timeout_seconds", timeoutSeconds)
		record.Set("timeout_action", timeoutAction)
		return txApp.Save(record)
	})
	if err != nil {
		return InterceptRule{}, err
	}
	return store.getInterceptRule(id)
}

var ErrInterceptRuleNotFound = errors.New("intercept rule not found")

func (store *Store) DeleteInterceptRule(id string) error {
	return store.withTransaction("delete intercept rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("intercept_rules", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}

func (store *Store) ToggleInterceptRule(id string, enabled bool) error {
	return store.withTransaction("toggle intercept rule", func(txApp core.App) error {
		record, err := txApp.FindRecordById("intercept_rules", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInterceptRuleNotFound
		}
		if err != nil {
			return err
		}
		record.Set("enabled", enabled)
		return txApp.Save(record)
	})
}

func interceptSource(ruleID string, reason string) string {
	if ruleID != "" {
		return "rule"
	}
	if hasModelPrefix(reason) {
		return "model"
	}
	return "unknown"
}

func hasModelPrefix(reason string) bool {
	return strings.HasPrefix(strings.ToLower(reason), "[model]")
}

func inferDecidedBy(ruleID string, reason string) string {
	if ruleID != "" {
		return "rule"
	}
	if hasModelPrefix(reason) {
		return "model"
	}
	return ""
}

func firstAudit(audits []*InterceptAudit) string {
	if len(audits) == 0 || audits[0] == nil {
		return ""
	}
	raw, err := json.Marshal(audits[0])
	if err != nil {
		return ""
	}
	return string(raw)
}

func rawToolInput(input []byte) string {
	raw := strings.TrimSpace(string(input))
	if raw == "" {
		return "{}"
	}
	return raw
}

func (store *Store) CreateInterceptPending(ruleID, convID, taskID, agentName, toolName string, input []byte, reason string, audits ...*InterceptAudit) (string, error) {
	return store.CreateInterceptPendingWithRisk(ruleID, convID, taskID, agentName, toolName, input, reason, "", audits...)
}

func (store *Store) CreateInterceptPendingWithRisk(ruleID, convID, taskID, agentName, toolName string, input []byte, reason, riskLevel string, audits ...*InterceptAudit) (string, error) {
	var id string
	err := store.withTransaction("create intercept pending", func(txApp core.App) error {
		fields := map[string]any{
			"rule_id": ruleID, "conversation_id": convID, "task_id": taskID, "agent_name": agentName,
			"tool_name": toolName, "tool_input": rawToolInput(input), "status": "pending",
			"reason": reason, "decision_source": interceptSource(ruleID, reason), "risk_level": riskLevel,
		}
		if audit := firstAudit(audits); audit != "" {
			fields["audit"] = audit
		}
		record, err := createRecord(txApp, "intercept_pending", fields)
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

func (store *Store) DecideInterceptPending(id string, status string) error {
	return store.withTransaction("decide intercept pending", func(txApp core.App) error {
		record, err := txApp.FindRecordById("intercept_pending", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("status", status)
		record.Set("decided_at", pbNow())
		return txApp.Save(record)
	})
}

func (store *Store) ResolveInterceptWithDecidedBy(id, status, action, reason, decidedBy string) (bool, error) {
	changed := false
	err := store.withTransaction("resolve intercept", func(txApp core.App) error {
		changed = false
		record, err := txApp.FindRecordById("intercept_pending", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("status") != "pending" {
			return nil
		}
		record.Set("status", status)
		record.Set("decided_at", pbNow())
		if decidedBy != "" {
			record.Set("decided_by", decidedBy)
		}
		audit := readAuditMap(record.GetString("audit"))
		if audit != nil {
			execution := "not_executed"
			if action == "allow" {
				execution = "awaiting_result"
				if correlation, _ := audit["correlation"].(string); correlation != "exact" {
					execution = "unknown"
				}
			}
			audit["effective_action"] = action
			audit["decision_reason"] = reason
			audit["execution_status"] = execution
			encoded, err := json.Marshal(audit)
			if err != nil {
				return err
			}
			record.Set("audit", string(encoded))
		}
		if err := txApp.Save(record); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed, err
}

func readAuditMap(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var audit map[string]any
	if json.Unmarshal([]byte(trimmed), &audit) != nil {
		return nil
	}
	return audit
}

func (store *Store) CreateDecidedIntercept(ruleID, convID, taskID, agentName, toolName string, input []byte, status, reason string, audits ...*InterceptAudit) (string, error) {
	decidedBy := ""
	if status != "pending" {
		decidedBy = inferDecidedBy(ruleID, reason)
	}
	return store.CreateDecidedInterceptWithMeta(ruleID, convID, taskID, agentName, toolName, input, status, reason, decidedBy, "", audits...)
}

func (store *Store) CreateDecidedInterceptWithMeta(ruleID, convID, taskID, agentName, toolName string, input []byte, status, reason, decidedBy, riskLevel string, audits ...*InterceptAudit) (string, error) {
	var id string
	err := store.withTransaction("create decided intercept", func(txApp core.App) error {
		fields := map[string]any{
			"rule_id": ruleID, "conversation_id": convID, "task_id": taskID, "agent_name": agentName,
			"tool_name": toolName, "tool_input": rawToolInput(input), "status": status,
			"reason": reason, "decided_at": pbNow(), "decision_source": interceptSource(ruleID, reason),
			"decided_by": decidedBy, "risk_level": riskLevel,
		}
		if audit := firstAudit(audits); audit != "" {
			fields["audit"] = audit
		}
		record, err := createRecord(txApp, "intercept_pending", fields)
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

const interceptPendingColumns = `id, COALESCE(rule_id, ''), COALESCE(conversation_id, ''), COALESCE(task_id, ''),
	agent_name, tool_name, COALESCE(tool_input, '{}'), status, COALESCE(reason, ''),
	COALESCE(decided_at, ''), COALESCE(created, ''), COALESCE(decision_source, ''),
	COALESCE(decided_by, ''), COALESCE(risk_level, '')`

func scanInterceptPending(row interface{ Scan(...any) error }, pending *InterceptPending) error {
	var ruleID, conversationID, taskID, decidedAt, createdAt, toolInput string
	if err := row.Scan(
		&pending.ID, &ruleID, &conversationID, &taskID, &pending.AgentName, &pending.ToolName,
		&toolInput, &pending.Status, &pending.Reason, &decidedAt, &createdAt,
		&pending.DecisionSource, &pending.DecidedBy, &pending.RiskLevel,
	); err != nil {
		return err
	}
	if toolInput == "" {
		toolInput = "{}"
	}
	pending.ToolInput = json.RawMessage(toolInput)
	if ruleID != "" {
		pending.RuleID = &ruleID
	}
	if conversationID != "" {
		pending.ConversationID = &conversationID
	}
	if taskID != "" {
		pending.TaskID = &taskID
	}
	if decidedAt != "" {
		parsed := parsePBTime(decidedAt)
		pending.DecidedAt = &parsed
	}
	pending.CreatedAt = parsePBTime(createdAt)
	return nil
}

func (store *Store) ListPendingIntercepts() ([]InterceptPending, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + interceptPendingColumns + ` FROM intercept_pending WHERE status = 'pending' ORDER BY created DESC, rowid DESC`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []InterceptPending
	for rows.Next() {
		pending := InterceptPending{}
		if err := scanInterceptPending(rows, &pending); err != nil {
			return nil, err
		}
		result = append(result, pending)
	}
	return result, rows.Err()
}

func (store *Store) GetInterceptPending(id string) (*InterceptPending, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + interceptPendingColumns + ` FROM intercept_pending WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	pending := InterceptPending{}
	if err := scanInterceptPending(rows, &pending); err != nil {
		return nil, err
	}
	return &pending, nil
}

const approvalDecisionSource = `COALESCE(NULLIF(ip.decision_source, ''), CASE
 WHEN COALESCE(ip.rule_id, '') != '' THEN 'rule'
 WHEN LOWER(COALESCE(ip.reason, '')) LIKE '[model]%' THEN 'model' ELSE 'unknown' END)`

const approvalRowColumns = `ip.id, COALESCE(ip.rule_id, ''), COALESCE(ip.conversation_id, ''), COALESCE(ip.task_id, ''),
	ip.agent_name, ip.tool_name, COALESCE(ip.tool_input, '{}'), ip.status, COALESCE(ip.reason, ''),
	COALESCE(ip.decided_at, ''), COALESCE(ip.created, ''), ` + approvalDecisionSource + `,
	COALESCE(c.title, ''), COALESCE(c.agent_key, ''), COALESCE(ir.name, ''),
	COALESCE(ip.decided_by, ''), COALESCE(ip.risk_level, '')`

const approvalRowJoins = `
FROM intercept_pending ip
LEFT JOIN conversations c ON c.id = ip.conversation_id
LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id`

const approvalRowSelect = `SELECT ` + approvalRowColumns + approvalRowJoins

func scanInterceptApprovalRow(row interface{ Scan(...any) error }, approval *InterceptApprovalRow) error {
	var ruleID, conversationID, taskID, decidedAt, createdAt, toolInput string
	if err := row.Scan(
		&approval.ID, &ruleID, &conversationID, &taskID, &approval.AgentName, &approval.ToolName,
		&toolInput, &approval.Status, &approval.Reason, &decidedAt, &createdAt,
		&approval.DecisionSource, &approval.ConvTitle, &approval.ConvAgentKey, &approval.RuleName,
		&approval.DecidedBy, &approval.RiskLevel,
	); err != nil {
		return err
	}
	if toolInput == "" {
		toolInput = "{}"
	}
	approval.ToolInput = json.RawMessage(toolInput)
	if ruleID != "" {
		approval.RuleID = &ruleID
	}
	if conversationID != "" {
		approval.ConversationID = &conversationID
	}
	if taskID != "" {
		approval.TaskID = &taskID
	}
	if decidedAt != "" {
		parsed := parsePBTime(decidedAt)
		approval.DecidedAt = &parsed
	}
	approval.CreatedAt = parsePBTime(createdAt)
	return nil
}

func (store *Store) ListAllIntercepts(limit int) ([]InterceptApprovalRow, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		approvalRowSelect + ` ORDER BY ip.created DESC, ip.rowid DESC LIMIT {:limit}`,
	).Bind(dbx.Params{"limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []InterceptApprovalRow
	for rows.Next() {
		approval := InterceptApprovalRow{}
		if err := scanInterceptApprovalRow(rows, &approval); err != nil {
			return nil, err
		}
		result = append(result, approval)
	}
	return result, rows.Err()
}

func (store *Store) ListAllInterceptsPage(page, size int, filter InterceptApprovalFilter) ([]InterceptApprovalRow, int, error) {
	return store.listInterceptsPage("", page, size, filter)
}

func (store *Store) ListTaskIntercepts(taskID string) ([]InterceptApprovalRow, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		approvalRowSelect + ` WHERE ip.task_id = {:task} ORDER BY ip.created DESC, ip.rowid DESC`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []InterceptApprovalRow
	for rows.Next() {
		approval := InterceptApprovalRow{}
		if err := scanInterceptApprovalRow(rows, &approval); err != nil {
			return nil, err
		}
		result = append(result, approval)
	}
	return result, rows.Err()
}

func (store *Store) ListTaskInterceptsPage(taskID string, page, size int, filter InterceptApprovalFilter) ([]InterceptApprovalRow, int, error) {
	return store.listInterceptsPage(taskID, page, size, filter)
}

func (store *Store) listInterceptsPage(taskID string, page, size int, filter InterceptApprovalFilter) ([]InterceptApprovalRow, int, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	conditions := []string{"1 = 1"}
	params := dbx.Params{}
	if taskID != "" {
		params["task"] = taskID
		conditions = append(conditions, "ip.task_id = {:task}")
	}
	if filter.Status != "" {
		params["status"] = filter.Status
		conditions = append(conditions, "ip.status = {:status}")
	}
	if filter.DecisionSource != "" {
		params["source"] = filter.DecisionSource
		conditions = append(conditions, approvalDecisionSource+" = {:source}")
	}
	if filter.DecidedBy == "legacy" {
		conditions = append(conditions, "COALESCE(ip.decided_by, '') = ''")
	} else if filter.DecidedBy != "" {
		params["decidedBy"] = filter.DecidedBy
		conditions = append(conditions, "COALESCE(ip.decided_by, '') = {:decidedBy}")
	}
	where := " WHERE " + strings.Join(conditions, " AND ")
	var total int
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM intercept_pending ip` + where,
	).Bind(params).Row(&total); err != nil {
		return nil, 0, err
	}
	params["limit"] = size
	params["offset"] = (page - 1) * size
	rows, err := store.NonconcurrentDB().NewQuery(
		approvalRowSelect + where + ` ORDER BY ip.created DESC, ip.rowid DESC LIMIT {:limit} OFFSET {:offset}`,
	).Bind(params).Rows()
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	result := []InterceptApprovalRow{}
	for rows.Next() {
		approval := InterceptApprovalRow{}
		if err := scanInterceptApprovalRow(rows, &approval); err != nil {
			return nil, 0, err
		}
		result = append(result, approval)
	}
	return result, total, rows.Err()
}

func (store *Store) GetInterceptDetail(id string) (*InterceptDetail, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + approvalRowColumns + `, COALESCE(ip.audit, '')` + approvalRowJoins + ` WHERE ip.id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	var ruleID, conversationID, taskID, decidedAt, createdAt, auditRaw, toolInput string
	detail := InterceptDetail{}
	if err := rows.Scan(
		&detail.ID, &ruleID, &conversationID, &taskID, &detail.AgentName, &detail.ToolName,
		&toolInput, &detail.Status, &detail.Reason, &decidedAt, &createdAt,
		&detail.DecisionSource, &detail.ConvTitle, &detail.ConvAgentKey, &detail.RuleName,
		&detail.DecidedBy, &detail.RiskLevel, &auditRaw,
	); err != nil {
		return nil, err
	}
	if ruleID != "" {
		detail.RuleID = &ruleID
	}
	if conversationID != "" {
		detail.ConversationID = &conversationID
	}
	if taskID != "" {
		detail.TaskID = &taskID
	}
	if decidedAt != "" {
		parsed := parsePBTime(decidedAt)
		detail.DecidedAt = &parsed
	}
	detail.CreatedAt = parsePBTime(createdAt)
	if toolInput == "" {
		toolInput = "{}"
	}
	detail.ToolInput = json.RawMessage(toolInput)
	if strings.TrimSpace(auditRaw) != "" && strings.TrimSpace(auditRaw) != "null" {
		if err := json.Unmarshal([]byte(auditRaw), &detail.Audit); err != nil {
			return nil, err
		}
	}
	return &detail, nil
}

func (store *Store) ResolveIntercept(id, status, action, reason string) (bool, error) {
	return store.ResolveInterceptWithDecidedBy(id, status, action, reason, "")
}

func (store *Store) CompleteIntercept(id, runID, toolUseID, status, output string, truncated bool) error {
	return store.withTransaction("complete intercept", func(txApp core.App) error {
		record, err := txApp.FindRecordById("intercept_pending", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		audit := readAuditMap(record.GetString("audit"))
		if audit == nil {
			return nil
		}
		if audit["run_id"] != runID || audit["tool_use_id"] != toolUseID ||
			audit["effective_action"] != "allow" || audit["execution_status"] != "awaiting_result" {
			return nil
		}
		audit["execution_status"] = status
		audit["output"] = output
		audit["output_truncated"] = truncated
		audit["execution_ended_at"] = time.Now().UTC().Format(time.RFC3339Nano)
		encoded, err := json.Marshal(audit)
		if err != nil {
			return err
		}
		record.Set("audit", string(encoded))
		return txApp.Save(record)
	})
}
