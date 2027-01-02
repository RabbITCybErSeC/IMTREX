package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	FindingPending       = "pending"
	FindingInProgress    = "in_progress"
	FindingConfirmed     = "confirmed"
	FindingResolved      = "resolved"
	FindingFixed         = "fixed"
	FindingFalsePositive = "false_positive"
	FindingIgnored       = "ignored"
	FindingDuplicate     = "duplicate"
	FindingRiskAccepted  = "risk_accepted"

	VerificationVerified      = "verified"
	VerificationUnverified    = "unverified"
	VerificationBlocked       = "blocked"
	VerificationNotAssessed   = "not_assessed"
	VerificationFalsePositive = "false_positive"

	ReportStateNone      = "none"
	ReportStateSubmitted = "submitted"
	ReportStateAccepted  = "accepted"
	ReportStateRejected  = "rejected"
	ReportStateDuplicate = "duplicate"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"

	MaxBulkFindingIDs      = 500
	FindingUnassignedTask  = "__unassigned__"
	FindingUnassignedAsset = "__none__"
)

func ValidFindingStatus(status string) bool {
	switch status {
	case FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted:
		return true
	}
	return false
}

func ValidVerificationStatus(status string) bool {
	switch status {
	case VerificationVerified, VerificationUnverified, VerificationBlocked, VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

func ValidPOELevel(level int) bool {
	return level >= 0 && level <= 4
}

func ValidReportState(state string) bool {
	switch state {
	case ReportStateNone, ReportStateSubmitted, ReportStateAccepted, ReportStateRejected, ReportStateDuplicate:
		return true
	}
	return false
}

func ValidSeverity(severity string) bool {
	switch severity {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return true
	}
	return false
}

func deleteFindingRecords(txApp core.App, id string) (bool, error) {
	record, err := txApp.FindRecordById("findings", id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	nodeID := record.GetString("node_id")
	if err := txApp.Delete(record); err != nil {
		return false, err
	}
	if nodeID != "" {
		if node, err := txApp.FindRecordById("exploration_nodes", nodeID); err == nil && node.GetString("kind") == KindFinding {
			if err := txApp.Delete(node); err != nil {
				return false, err
			}
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	return true, nil
}

func (store *Store) AddFinding(taskID, nodeID, vulnclass, name, severity, summary, evidence, worker string, assetIDs []string) (string, error) {
	fields := map[string]any{
		"vulnclass": vulnclass, "name": name, "severity": severity, "summary": summary,
		"evidence": evidence, "worker": worker, "asset_ids": assetIDs, "status": FindingPending,
		"evidence_version": 0, "report_evidence_version": 0, "poe_level": 0,
		"verification_status": VerificationUnverified, "verification_note": "",
		"counterevidence": "", "confidence_rationale": "", "report_state": ReportStateNone,
	}
	if taskID != "" {
		fields["task_id"] = taskID
	}
	if nodeID != "" {
		fields["node_id"] = nodeID
	}
	if fields["asset_ids"] == nil {
		fields["asset_ids"] = []string{}
	}
	var id string
	err := store.withTransaction("add finding", func(txApp core.App) error {
		record, err := createRecord(txApp, "findings", fields)
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

const findingSelectColumns = `f.id, COALESCE(f.task_id, ''), COALESCE(f.node_id, ''), COALESCE(f.vulnclass, ''),
	COALESCE(f.name, ''), COALESCE(f.severity, ''), COALESCE(f.summary, ''), COALESCE(f.evidence, ''),
	COALESCE(f.worker, ''), COALESCE(f.asset_ids, '[]'), COALESCE(f.status, 'pending'),
	COALESCE(f.created, ''), COALESCE(t.description, ''), COALESCE(f.evidence_version, 0),
	COALESCE(f.report_evidence_version, 0), COALESCE(f.poe_level, 0),
	COALESCE(f.verification_status, 'unverified'), COALESCE(f.verification_note, ''),
	COALESCE(f.counterevidence, ''), COALESCE(f.confidence_rationale, ''),
	COALESCE(f.report_state, 'none'),
	(SELECT COUNT(*) FROM finding_traffic_bindings b WHERE b.finding_id = f.id)`

func decodeStringArray(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var values []string
	if json.Unmarshal([]byte(trimmed), &values) == nil {
		return values
	}
	var quoted string
	if json.Unmarshal([]byte(trimmed), &quoted) == nil {
		if json.Unmarshal([]byte(quoted), &values) == nil {
			return values
		}
	}
	return nil
}

func scanFindings(rows *dbx.Rows) ([]*DBFinding, error) {
	var out []*DBFinding
	for rows.Next() {
		finding := &DBFinding{}
		var taskID, nodeID, assetIDsRaw, createdAt string
		if err := rows.Scan(&finding.ID, &taskID, &nodeID, &finding.VulnClass, &finding.Name,
			&finding.Severity, &finding.Summary, &finding.Evidence, &finding.Worker, &assetIDsRaw,
			&finding.Status, &createdAt, &finding.TaskDescription, &finding.EvidenceVersion,
			&finding.ReportEvidenceVersion, &finding.POELevel, &finding.VerificationStatus,
			&finding.VerificationNote, &finding.Counterevidence, &finding.ConfidenceRationale,
			&finding.ReportState, &finding.TrafficCount); err != nil {
			return nil, err
		}
		if taskID != "" {
			finding.TaskID = &taskID
		}
		if nodeID != "" {
			finding.NodeID = &nodeID
		}
		finding.AssetIDs = decodeStringArray(assetIDsRaw)
		if finding.AssetIDs == nil {
			finding.AssetIDs = []string{}
		}
		finding.CreatedAt = parsePBTime(createdAt)
		out = append(out, finding)
	}
	return out, rows.Err()
}

func (store *Store) ListFindings(limit int) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + findingSelectColumns + `
FROM findings f LEFT JOIN tasks t ON f.task_id = t.id
ORDER BY f.created DESC, f.rowid DESC LIMIT {:limit}`).Bind(dbx.Params{"limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

func (filter FindingFilter) where() (string, dbx.Params) {
	conds := []string{"1 = 1"}
	params := dbx.Params{}
	add := func(column, value string) {
		if value == "" {
			return
		}
		name := strings.ReplaceAll(column, ".", "_")
		params[name] = value
		conds = append(conds, "f."+column+" = {:"+name+"}")
	}
	add("severity", filter.Severity)
	add("status", filter.Status)
	add("vulnclass", filter.VulnClass)
	add("verification_status", filter.VerificationStatus)
	add("report_state", filter.ReportState)
	if filter.TaskID == FindingUnassignedTask {
		conds = append(conds, "COALESCE(f.task_id, '') = ''")
	} else if strings.TrimSpace(filter.TaskID) != "" {
		params["task_id"] = filter.TaskID
		conds = append(conds, "f.task_id = {:task_id}")
	}
	switch {
	case filter.assetMiss:
		conds = append(conds, "0 = 1")
	case filter.assetNone:
		conds = append(conds, `(json_array_length(CASE WHEN json_valid(f.asset_ids) THEN f.asset_ids ELSE '[]' END) = 0
			OR NOT EXISTS (
				SELECT 1 FROM json_each(CASE WHEN json_valid(f.asset_ids) THEN f.asset_ids ELSE '[]' END) e
				JOIN assets a ON a.id = e.value
			))`)
	case len(filter.assetIDs) > 0:
		encoded, _ := json.Marshal(filter.assetIDs)
		params["asset_ids"] = string(encoded)
		conds = append(conds, `EXISTS (
			SELECT 1 FROM json_each(CASE WHEN json_valid(f.asset_ids) THEN f.asset_ids ELSE '[]' END) e
			WHERE e.value IN (SELECT value FROM json_each({:asset_ids}))
		)`)
	}
	if query := strings.TrimSpace(filter.Query); query != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
		params["query"] = "%" + escaped + "%"
		conds = append(conds, `(
			LOWER(COALESCE(f.name, '')) LIKE LOWER({:query}) ESCAPE '\' OR
			LOWER(COALESCE(f.vulnclass, '')) LIKE LOWER({:query}) ESCAPE '\' OR
			LOWER(COALESCE(f.summary, '')) LIKE LOWER({:query}) ESCAPE '\' OR
			LOWER(COALESCE(f.evidence, '')) LIKE LOWER({:query}) ESCAPE '\' OR
			LOWER(COALESCE(f.report, '')) LIKE LOWER({:query}) ESCAPE '\'
		)`)
	}
	return " WHERE " + strings.Join(conds, " AND "), params
}

func (store *Store) ListFindingsPage(filter FindingFilter, page, pageSize int) ([]*DBFinding, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	filter, err := store.applyAssetScope(filter)
	if err != nil {
		return nil, 0, err
	}
	where, params := filter.where()
	var total int
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id = t.id` + where,
	).Bind(params).Row(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*DBFinding{}, total, nil
	}
	order := "f.created DESC, f.rowid DESC"
	if filter.Sort == "severity" {
		order = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created DESC, f.rowid DESC`
	}
	params["limit"] = pageSize
	params["offset"] = (page - 1) * pageSize
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + findingSelectColumns + `
FROM findings f LEFT JOIN tasks t ON f.task_id = t.id` + where + `
ORDER BY ` + order + ` LIMIT {:limit} OFFSET {:offset}`).Bind(params).Rows()
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanFindings(rows)
	return out, total, err
}

func (store *Store) ListFindingGroups(filter FindingFilter, page, pageSize int) ([]FindingGroup, int, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	filter, err := store.applyAssetScope(filter)
	if err != nil {
		return nil, 0, 0, err
	}
	where, params := filter.where()
	grouped := ` FROM findings f LEFT JOIN tasks t ON f.task_id = t.id` + where +
		` GROUP BY f.task_id, t.name, t.description, t.status, t.paused, t.queued`
	var groupTotal, findingTotal int
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*), COALESCE(SUM(finding_count), 0) FROM (SELECT COUNT(*) AS finding_count`+grouped+`) grouped_findings`,
	).Bind(params).Row(&groupTotal, &findingTotal); err != nil {
		return nil, 0, 0, err
	}
	if groupTotal == 0 || page > (groupTotal-1)/pageSize+1 {
		return []FindingGroup{}, groupTotal, findingTotal, nil
	}
	order := "MAX(f.created) DESC, COALESCE(f.task_id, '') DESC"
	if filter.Sort == "severity" {
		order = `MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, MAX(f.created) DESC, COALESCE(f.task_id, '') DESC`
	}
	params["limit"] = pageSize
	params["offset"] = (page - 1) * pageSize
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(t.id, ''), COALESCE(t.name, ''), COALESCE(t.description, ''),
       CASE
         WHEN COALESCE(t.status, '') IN ('done', 'failed', 'timeout') THEN t.status
         WHEN t.queued = true THEN 'queued'
         WHEN t.paused = true THEN 'paused'
         ELSE COALESCE(t.status, '')
       END,
       COUNT(*),
       COALESCE(SUM(CASE WHEN f.severity = 'critical' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN f.severity = 'high' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN f.severity = 'medium' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN f.severity = 'low' THEN 1 ELSE 0 END), 0),
       COALESCE(MAX(f.created), '')` + grouped + `
ORDER BY ` + order + ` LIMIT {:limit} OFFSET {:offset}`).Bind(params).Rows()
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	groups := []FindingGroup{}
	for rows.Next() {
		group := FindingGroup{}
		var taskID, createdAt string
		if err := rows.Scan(&taskID, &group.TaskName, &group.TaskDescription, &group.TaskStatus,
			&group.Count, &group.Critical, &group.High, &group.Medium, &group.Low, &createdAt); err != nil {
			return nil, 0, 0, err
		}
		if taskID != "" {
			group.TaskID = &taskID
		}
		group.LastFoundAt = parsePBTime(createdAt)
		groups = append(groups, group)
	}
	return groups, groupTotal, findingTotal, rows.Err()
}

var ErrFindingOriginUnavailable = errors.New("finding origin is no longer available")

func (exploration *ExplorationStore) AddFindingFollowUpIntent(findingID, findingNodeID, description string, audit Activity) (string, Activity, error) {
	var intentID string
	var committed Activity
	err := exploration.store.withTransaction("add finding follow-up intent", func(txApp core.App) error {
		intentID, committed = "", Activity{}
		var liveNodeID string
		err := txApp.NonconcurrentDB().NewQuery(`
SELECT n.id
FROM findings f
JOIN tasks t ON t.id = f.task_id
JOIN exploration_nodes n ON n.id = f.node_id AND n.exploration_id = t.exploration_id
WHERE f.id = {:finding} AND f.node_id = {:node} AND t.exploration_id = {:exploration} AND n.kind = 'finding'
LIMIT 1`).Bind(dbx.Params{"finding": findingID, "node": findingNodeID, "exploration": exploration.explorationID}).Row(&liveNodeID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingOriginUnavailable
		}
		if err != nil {
			return err
		}
		var anchors []string
		anchorRows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT asset_id FROM exploration_anchors WHERE node_id = {:node} ORDER BY asset_id`,
		).Bind(dbx.Params{"node": liveNodeID}).Rows()
		if err != nil {
			return err
		}
		for anchorRows.Next() {
			var assetID string
			if err := anchorRows.Scan(&assetID); err != nil {
				anchorRows.Close()
				return err
			}
			anchors = append(anchors, assetID)
		}
		if err := anchorRows.Err(); err != nil {
			anchorRows.Close()
			return err
		}
		anchorRows.Close()
		payload := map[string]any{
			"summary": description, "source_finding_id": findingID, "source_finding_node_id": liveNodeID,
		}
		if len(anchors) > 0 {
			payload["asset_ids"] = anchors
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		intentRecord, err := createRecord(txApp, "exploration_nodes", map[string]any{
			"exploration_id": exploration.explorationID, "kind": KindIntent, "payload": string(raw),
			"priority": 10, "state": "open", "origin": "human",
		})
		if err != nil {
			return err
		}
		intentID = intentRecord.Id
		for _, assetID := range anchors {
			if err := saveExplorationAnchor(txApp, intentID, assetID); err != nil {
				return err
			}
		}
		if err := saveExplorationEdge(txApp, exploration.explorationID, liveNodeID, RelDerivedFrom, intentID); err != nil {
			return err
		}
		audit.NodeID = &intentID
		if summary := strings.TrimSpace(audit.Summary); summary != "" {
			audit.Summary = fmt.Sprintf("%s #%s", summary, intentID)
		} else {
			audit.Summary = ""
		}
		metadata := audit.Metadata
		if len(metadata) == 0 {
			metadata = json.RawMessage(`{}`)
		}
		fields := map[string]any{
			"exploration_id": exploration.explorationID, "node_id": intentID,
			"worker": audit.Worker, "kind": audit.Kind, "tool": audit.Tool,
			"tool_use_id": audit.ToolUseID, "is_error": audit.IsError,
			"summary": audit.Summary, "detail": audit.Detail, "metadata": string(metadata),
			"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0, "main_seg": 0,
		}
		if audit.InputTokens != nil {
			fields["input_tokens"] = *audit.InputTokens
		}
		if audit.OutputTokens != nil {
			fields["output_tokens"] = *audit.OutputTokens
		}
		if audit.CacheReadTokens != nil {
			fields["cache_read_tokens"] = *audit.CacheReadTokens
		}
		if audit.CacheWriteTokens != nil {
			fields["cache_write_tokens"] = *audit.CacheWriteTokens
		}
		activityRecord, err := createRecord(txApp, "activity", fields)
		if err != nil {
			return err
		}
		committed = audit
		committed.ID = activityRecord.Id
		committed.Seq = int64(activityRecord.GetInt("seq"))
		committed.CreatedAt = parsePBTime(activityRecord.GetString("created"))
		committed.Metadata = metadata
		committed.Summary = audit.Summary
		return nil
	})
	return intentID, committed, err
}

func (store *Store) ListFindingsForExport(filter FindingFilter, ids []string) ([]*DBFinding, error) {
	order := ` ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created DESC, f.rowid DESC`
	columns := findingSelectColumns + `, COALESCE(f.report, '')`
	var query string
	params := dbx.Params{}
	if len(ids) > 0 {
		placeholders := make([]string, len(ids))
		for index, id := range ids {
			name := fmt.Sprintf("id%d", index)
			params[name] = id
			placeholders[index] = "{:" + name + "}"
		}
		query = `SELECT ` + columns + ` FROM findings f LEFT JOIN tasks t ON f.task_id = t.id WHERE f.id IN (` + strings.Join(placeholders, ",") + `)` + order
	} else {
		scoped, err := store.applyAssetScope(filter)
		if err != nil {
			return nil, err
		}
		where, whereParams := scoped.where()
		params = whereParams
		query = `SELECT ` + columns + ` FROM findings f LEFT JOIN tasks t ON f.task_id = t.id` + where + order
	}
	rows, err := store.NonconcurrentDB().NewQuery(query).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBFinding
	for rows.Next() {
		finding := &DBFinding{}
		var taskID, nodeID, assetIDsRaw, createdAt, report string
		if err := rows.Scan(&finding.ID, &taskID, &nodeID, &finding.VulnClass, &finding.Name,
			&finding.Severity, &finding.Summary, &finding.Evidence, &finding.Worker, &assetIDsRaw,
			&finding.Status, &createdAt, &finding.TaskDescription, &finding.EvidenceVersion,
			&finding.ReportEvidenceVersion, &finding.POELevel, &finding.VerificationStatus,
			&finding.VerificationNote, &finding.Counterevidence, &finding.ConfidenceRationale,
			&finding.ReportState, &finding.TrafficCount, &report); err != nil {
			return nil, err
		}
		if taskID != "" {
			finding.TaskID = &taskID
		}
		if nodeID != "" {
			finding.NodeID = &nodeID
		}
		finding.AssetIDs = decodeStringArray(assetIDsRaw)
		if finding.AssetIDs == nil {
			finding.AssetIDs = []string{}
		}
		finding.CreatedAt = parsePBTime(createdAt)
		finding.Report = report
		out = append(out, finding)
	}
	return out, rows.Err()
}

func (store *Store) FindingStats() (*FindingStats, error) {
	stats := &FindingStats{VulnClasses: []string{}, Tasks: []FindingTaskOption{}}
	row := store.NonconcurrentDB().NewQuery(`
SELECT COUNT(*),
       COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END), 0)
FROM findings`)
	if err := row.Row(&stats.Total, &stats.Pending, &stats.Critical, &stats.High, &stats.Medium, &stats.Low); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT DISTINCT COALESCE(vulnclass, '') FROM findings WHERE COALESCE(vulnclass, '') != '' ORDER BY vulnclass`,
	).Rows()
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var vulnclass string
		if err := rows.Scan(&vulnclass); err != nil {
			rows.Close()
			return nil, err
		}
		stats.VulnClasses = append(stats.VulnClasses, vulnclass)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	taskRows, err := store.NonconcurrentDB().NewQuery(`
SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*)
FROM findings f LEFT JOIN tasks t ON f.task_id = t.id
WHERE COALESCE(f.task_id, '') != ''
GROUP BY f.task_id, t.name, t.description
ORDER BY MAX(f.created) DESC`).Rows()
	if err != nil {
		return nil, err
	}
	defer taskRows.Close()
	for taskRows.Next() {
		option := FindingTaskOption{}
		if err := taskRows.Scan(&option.ID, &option.Name, &option.Description, &option.Count); err != nil {
			return nil, err
		}
		stats.Tasks = append(stats.Tasks, option)
	}
	if err := taskRows.Err(); err != nil {
		return nil, err
	}
	archived, err := store.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	vulnclasses := make(map[string]bool, len(stats.VulnClasses))
	for _, vulnclass := range stats.VulnClasses {
		vulnclasses[vulnclass] = true
	}
	for _, aggregate := range archived {
		cold := aggregate.FindingStats
		stats.Total += cold.Total
		stats.Pending += cold.Pending
		stats.Critical += cold.Critical
		stats.High += cold.High
		stats.Medium += cold.Medium
		stats.Low += cold.Low
		for _, vulnclass := range cold.VulnClasses {
			if vulnclass != "" {
				vulnclasses[vulnclass] = true
			}
		}
	}
	stats.VulnClasses = stats.VulnClasses[:0]
	for vulnclass := range vulnclasses {
		stats.VulnClasses = append(stats.VulnClasses, vulnclass)
	}
	sort.Strings(stats.VulnClasses)
	return stats, nil
}

func (store *Store) GetFinding(id string) (*DBFinding, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + findingSelectColumns + `, COALESCE(f.report, '')
FROM findings f LEFT JOIN tasks t ON f.task_id = t.id WHERE f.id = {:id}`).
		Bind(dbx.Params{"id": id}).Rows()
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
	finding := &DBFinding{}
	var taskID, nodeID, assetIDsRaw, createdAt, report string
	if err := rows.Scan(&finding.ID, &taskID, &nodeID, &finding.VulnClass, &finding.Name,
		&finding.Severity, &finding.Summary, &finding.Evidence, &finding.Worker, &assetIDsRaw,
		&finding.Status, &createdAt, &finding.TaskDescription, &finding.EvidenceVersion,
		&finding.ReportEvidenceVersion, &finding.POELevel, &finding.VerificationStatus,
		&finding.VerificationNote, &finding.Counterevidence, &finding.ConfidenceRationale,
		&finding.ReportState, &finding.TrafficCount, &report); err != nil {
		return nil, err
	}
	if taskID != "" {
		finding.TaskID = &taskID
	}
	if nodeID != "" {
		finding.NodeID = &nodeID
	}
	finding.AssetIDs = decodeStringArray(assetIDsRaw)
	if finding.AssetIDs == nil {
		finding.AssetIDs = []string{}
	}
	finding.CreatedAt = parsePBTime(createdAt)
	finding.Report = report
	return finding, nil
}

func (store *Store) DeleteFinding(id string) (int64, error) {
	deleted := false
	err := store.withTransaction("delete finding", func(txApp core.App) error {
		removed, err := deleteFindingRecords(txApp, id)
		deleted = removed
		return err
	})
	if err != nil {
		return 0, err
	}
	if deleted {
		return 1, nil
	}
	return 0, nil
}

func (store *Store) DeleteFindingsByTask(taskID string) (int64, error) {
	var deleted int64
	err := store.withTransaction("delete findings by task", func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM findings WHERE task_id = {:task}`,
		).Bind(dbx.Params{"task": taskID}).Rows()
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
		for _, id := range ids {
			if err := deleteRecordsWhere(txApp, "findings", "id = {:id}", dbx.Params{"id": id}); err != nil {
				return err
			}
			deleted++
		}
		return nil
	})
	return deleted, err
}

func (store *Store) SetFindingStatus(id, status string) (int64, error) {
	updated := false
	err := store.withTransaction("set finding status", func(txApp core.App) error {
		updated = false
		record, err := txApp.FindRecordById("findings", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("status", status)
		if err := txApp.Save(record); err != nil {
			return err
		}
		updated = true
		return nil
	})
	if err != nil {
		return 0, err
	}
	if updated {
		return 1, nil
	}
	return 0, nil
}

func (store *Store) SetFindingReportByNodeID(nodeID string, report string) (int64, error) {
	return store.SetFindingReportVersionByNodeID(context.Background(), nodeID, report, nil)
}

func (store *Store) setFindingCol(id, column, jsonKey, value string) (int64, error) {
	updated := false
	err := store.withTransaction("update finding column", func(txApp core.App) error {
		updated = false
		record, err := txApp.FindRecordById("findings", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set(column, value)
		if err := txApp.Save(record); err != nil {
			return err
		}
		updated = true
		if nodeID := record.GetString("node_id"); nodeID != "" {
			if err := mirrorFindingNodePayload(txApp, nodeID, map[string]string{jsonKey: value}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if updated {
		return 1, nil
	}
	return 0, nil
}

func (store *Store) SetFindingSeverity(id, severity string) (int64, error) {
	return store.setFindingCol(id, "severity", "severity", severity)
}

func (store *Store) SetFindingName(id, name string) (int64, error) {
	return store.setFindingCol(id, "name", "name", name)
}

func (store *Store) SetFindingVulnClass(id, vulnclass string) (int64, error) {
	return store.setFindingCol(id, "vulnclass", "vulnclass", vulnclass)
}

func (store *Store) FindingMetaByNodeID(taskID string) (map[string]FindingMeta, error) {
	out := map[string]FindingMeta{}
	if taskID == "" {
		return out, nil
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT node_id, id, COALESCE(status, 'pending'), COALESCE(asset_ids, '[]'),
       (SELECT COUNT(*) FROM finding_traffic_bindings b WHERE b.finding_id = findings.id),
       COALESCE(poe_level, 0), COALESCE(verification_status, 'unverified'),
       COALESCE(verification_note, ''), COALESCE(counterevidence, ''),
       COALESCE(confidence_rationale, ''), COALESCE(report_state, 'none')
FROM findings WHERE task_id = {:task} AND COALESCE(node_id, '') != ''`).
		Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID, assetIDsRaw string
		meta := FindingMeta{}
		if err := rows.Scan(&nodeID, &meta.ID, &meta.Status, &assetIDsRaw, &meta.TrafficCount,
			&meta.POELevel, &meta.VerificationStatus, &meta.VerificationNote, &meta.Counterevidence,
			&meta.ConfidenceRationale, &meta.ReportState); err != nil {
			return out, err
		}
		meta.AssetIDs = decodeStringArray(assetIDsRaw)
		if meta.AssetIDs == nil {
			meta.AssetIDs = []string{}
		}
		out[nodeID] = meta
	}
	return out, rows.Err()
}

func (assets *AssetStore) FindingMetaByNodeID(taskID string) (map[string]FindingMeta, error) {
	return assets.store.FindingMetaByNodeID(taskID)
}

func (store *Store) UpdateFindingVerification(ctx context.Context, findingID string, update FindingVerificationUpdate) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	updated := false
	err := store.withTransaction("update finding verification", func(txApp core.App) error {
		updated = false
		record, err := txApp.FindRecordById("findings", findingID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		fields := map[string]string{}
		if update.POELevel != nil {
			record.Set("poe_level", *update.POELevel)
			fields["poe_level"] = strconv.Itoa(*update.POELevel)
		}
		if update.VerificationStatus != nil {
			record.Set("verification_status", *update.VerificationStatus)
			fields["verification_status"] = *update.VerificationStatus
		}
		if update.VerificationNote != nil {
			record.Set("verification_note", *update.VerificationNote)
			fields["verification_note"] = *update.VerificationNote
		}
		if update.Counterevidence != nil {
			record.Set("counterevidence", *update.Counterevidence)
			fields["counterevidence"] = *update.Counterevidence
		}
		if update.ConfidenceRationale != nil {
			record.Set("confidence_rationale", *update.ConfidenceRationale)
			fields["confidence_rationale"] = *update.ConfidenceRationale
		}
		if update.ReportState != nil {
			record.Set("report_state", *update.ReportState)
			fields["report_state"] = *update.ReportState
		}
		if err := txApp.Save(record); err != nil {
			return err
		}
		updated = true
		if nodeID := record.GetString("node_id"); nodeID != "" {
			return mirrorFindingNodePayload(txApp, nodeID, fields)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if updated {
		return 1, nil
	}
	return 0, nil
}

func (store *Store) SyncFindingNodeStatus(ctx context.Context, findingID, status string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("sync finding node status", func(txApp core.App) error {
		record, err := txApp.FindRecordById("findings", findingID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		nodeID := record.GetString("node_id")
		if nodeID == "" {
			return nil
		}
		return mirrorFindingNodePayload(txApp, nodeID, map[string]string{
			"status": status, "disposition": status,
		})
	})
}

func (store *Store) BulkUpdateFindings(ctx context.Context, ids []string, status, reportState *string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, errors.New("no findings selected")
	}
	if len(ids) > MaxBulkFindingIDs {
		return 0, fmt.Errorf("at most %d findings may be updated at once", MaxBulkFindingIDs)
	}
	if status == nil && reportState == nil {
		return 0, errors.New("provide status and/or report_state")
	}
	if status != nil && !ValidFindingStatus(*status) {
		return 0, fmt.Errorf("bad status: %s", *status)
	}
	if reportState != nil && !ValidReportState(*reportState) {
		return 0, fmt.Errorf("bad report_state: %s", *reportState)
	}
	uniqueIDs := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return 0, fmt.Errorf("invalid finding id: %s", id)
		}
		if !seen[id] {
			seen[id] = true
			uniqueIDs = append(uniqueIDs, id)
		}
	}
	updated := 0
	err := store.withTransaction("bulk update findings", func(txApp core.App) error {
		updated = 0
		for _, id := range uniqueIDs {
			found := false
			if status != nil {
				_, rowFound, _, _, err := setFindingStatusInTransaction(ctx, txApp, id, *status)
				if err != nil {
					return err
				}
				found = rowFound
			}
			record, err := txApp.FindRecordById("findings", id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if reportState != nil {
				record.Set("report_state", *reportState)
				if err := txApp.Save(record); err != nil {
					return err
				}
				found = true
			}
			if !found {
				continue
			}
			if nodeID := record.GetString("node_id"); nodeID != "" {
				fields := map[string]string{}
				if status != nil {
					fields["status"] = *status
					fields["disposition"] = *status
				}
				if reportState != nil {
					fields["report_state"] = *reportState
				}
				if err := mirrorFindingNodePayload(txApp, nodeID, fields); err != nil {
					return err
				}
			}
			updated++
		}
		return nil
	})
	return updated, err
}

func mirrorFindingNodePayload(txApp core.App, nodeID string, fields map[string]string) error {
	if len(fields) == 0 {
		return nil
	}
	record, err := txApp.FindRecordById("exploration_nodes", nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	payload := map[string]any{}
	if raw := strings.TrimSpace(rawJSONString(record.GetRaw("payload"))); raw != "" {
		_ = json.Unmarshal([]byte(raw), &payload)
	}
	if payload == nil {
		payload = map[string]any{}
	}
	for key, value := range fields {
		payload[key] = value
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	record.Set("payload", string(encoded))
	return txApp.Save(record)
}

var _ = sort.Strings
var _ = time.Now
