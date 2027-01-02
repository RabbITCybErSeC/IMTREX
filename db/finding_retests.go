package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const FindingRetestAgentKey = "retester"

var ErrRetestNotRunning = errors.New("this retest has finished or has not started; start a new one from the finding detail page")

const retestColumns = `id, COALESCE(finding_id, ''), COALESCE(conversation_id, ''), COALESCE(status, ''),
	COALESCE(verdict, ''), COALESCE(notes, ''), COALESCE(summary, ''), COALESCE(evidence, ''),
	COALESCE(error, ''), COALESCE(created, ''), COALESCE(started_at, ''), COALESCE(finished_at, '')`

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	retest := &FindingRetest{}
	var conversationID, createdAt, startedAt, finishedAt string
	if err := row.Scan(&retest.ID, &retest.FindingID, &conversationID, &retest.Status, &retest.Verdict,
		&retest.Notes, &retest.Summary, &retest.Evidence, &retest.Error, &createdAt, &startedAt, &finishedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if conversationID != "" {
		retest.ConversationID = &conversationID
	}
	retest.CreatedAt = parsePBTime(createdAt)
	retest.StartedAt = optionalPBTime(startedAt)
	retest.FinishedAt = optionalPBTime(finishedAt)
	return retest, nil
}

func (store *Store) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, finding_id, conversation_id, status FROM finding_retests
WHERE status IN ('pending', 'running') AND COALESCE(conversation_id, '') != ''
ORDER BY rowid`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		item := ActiveFindingRetest{}
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (store *Store) CreateFindingRetest(ctx context.Context, findingID string, notes string) (*FindingRetest, *Conversation, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}
	var retest *FindingRetest
	var conversation *Conversation
	created := false
	err := store.withTransaction("create finding retest", func(txApp core.App) error {
		retest, conversation, created = nil, nil, false
		finding, err := txApp.FindRecordById("findings", findingID)
		if errors.Is(err, sql.ErrNoRows) {
			return sql.ErrNoRows
		}
		if err != nil {
			return err
		}
		title := strings.TrimSpace(finding.GetString("name"))
		if title == "" {
			title = strings.TrimSpace(finding.GetString("vulnclass"))
		}
		if title == "" {
			title = "Uncategorized"
		}
		snapshot, err := buildRetestSnapshot(txApp, finding)
		if err != nil {
			return err
		}
		existingRows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT ` + retestColumns + ` FROM finding_retests
WHERE finding_id = {:finding} AND status IN ('pending', 'running') LIMIT 1`).
			Bind(dbx.Params{"finding": findingID}).Rows()
		if err != nil {
			return err
		}
		if existingRows.Next() {
			existing, err := scanRetest(existingRows)
			existingRows.Close()
			if err != nil {
				return err
			}
			if existing != nil {
				retest = existing
				return nil
			}
		}
		if err := existingRows.Err(); err != nil {
			existingRows.Close()
			return err
		}
		existingRows.Close()
		if runes := []rune(title); len(runes) > 100 {
			title = string(runes[:100])
		}
		conversationRecord, err := createRecord(txApp, "conversations", map[string]any{
			"agent_key": FindingRetestAgentKey,
			"title":     fmt.Sprintf("retest #%s - %s", findingID, title),
		})
		if err != nil {
			return err
		}
		retestRecord, err := createRecord(txApp, "finding_retests", map[string]any{
			"finding_id": findingID, "conversation_id": conversationRecord.Id,
			"notes": strings.TrimSpace(notes), "snapshot": snapshot,
			"status": "pending", "verdict": "", "summary": "", "evidence": "", "error": "",
		})
		if err != nil {
			return err
		}
		savedRetest, err := store.scanRetestRecord(retestRecord)
		if err != nil {
			return err
		}
		savedConversation := Conversation{
			ID: conversationRecord.Id, AgentKey: FindingRetestAgentKey,
			Title: conversationRecord.GetString("title"),
		}
		if createdText := conversationRecord.GetString("created"); createdText != "" {
			savedConversation.CreatedAt = parsePBTime(createdText)
		}
		if updatedText := conversationRecord.GetString("updated"); updatedText != "" {
			savedConversation.UpdatedAt = parsePBTime(updatedText)
		}
		if _, err := createRecord(txApp, "conversation_activities", map[string]any{
			"conversation_id": conversationRecord.Id, "worker": FindingRetestAgentKey,
			"kind": "user", "summary": fmt.Sprintf("please retest finding #%s", findingID),
			"detail": savedRetest.InitialMessage(), "is_error": false,
			"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0,
		}); err != nil {
			return err
		}
		retest = savedRetest
		conversation = &savedConversation
		created = true
		return nil
	})
	return retest, conversation, created, err
}

func (store *Store) scanRetestRecord(record *core.Record) (*FindingRetest, error) {
	retest := &FindingRetest{
		ID: record.Id, FindingID: record.GetString("finding_id"), Status: record.GetString("status"),
		Verdict: record.GetString("verdict"), Notes: record.GetString("notes"),
		Summary: record.GetString("summary"), Evidence: record.GetString("evidence"),
		Error: record.GetString("error"),
	}
	if conversationID := record.GetString("conversation_id"); conversationID != "" {
		retest.ConversationID = &conversationID
	}
	if created := record.GetString("created"); created != "" {
		retest.CreatedAt = parsePBTime(created)
	}
	retest.StartedAt = optionalPBTime(record.GetString("started_at"))
	retest.FinishedAt = optionalPBTime(record.GetString("finished_at"))
	if snapshot := record.GetString("snapshot"); snapshot != "" {
		retest.Snapshot = json.RawMessage(snapshot)
	}
	return retest, nil
}

func buildRetestSnapshot(txApp core.App, finding *core.Record) (string, error) {
	findingMap := map[string]any{
		"id": finding.Id, "task_id": finding.GetString("task_id"), "node_id": finding.GetString("node_id"),
		"vulnclass": finding.GetString("vulnclass"), "name": finding.GetString("name"),
		"severity": finding.GetString("severity"), "summary": finding.GetString("summary"),
		"evidence": finding.GetString("evidence"), "worker": finding.GetString("worker"),
		"asset_ids": decodeStringArray(rawJSONString(finding.GetRaw("asset_ids"))),
		"status":    finding.GetString("status"), "report": finding.GetString("report"),
		"poe_level":               finding.GetInt("poe_level"),
		"verification_status":     finding.GetString("verification_status"),
		"verification_note":       finding.GetString("verification_note"),
		"counterevidence":         finding.GetString("counterevidence"),
		"confidence_rationale":    finding.GetString("confidence_rationale"),
		"report_state":            finding.GetString("report_state"),
		"evidence_version":        finding.GetInt("evidence_version"),
		"report_evidence_version": finding.GetInt("report_evidence_version"),
		"created":                 finding.GetString("created"),
	}
	assetIDs := decodeStringArray(rawJSONString(finding.GetRaw("asset_ids")))
	assets := []map[string]any{}
	if len(assetIDs) > 0 {
		encoded, _ := json.Marshal(assetIDs)
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(type, ''), COALESCE(domain, ''), COALESCE(ip, ''), COALESCE(url, ''),
       COALESCE(app_name, ''), COALESCE(bundle_id, ''), COALESCE(page_title, ''), COALESCE(service_name, '')
FROM assets WHERE id IN (SELECT value FROM json_each({:ids})) ORDER BY rowid`).
			Bind(dbx.Params{"ids": string(encoded)}).Rows()
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var id, assetType, domain, ip, url, appName, bundleID, pageTitle, serviceName string
			if err := rows.Scan(&id, &assetType, &domain, &ip, &url, &appName, &bundleID, &pageTitle, &serviceName); err != nil {
				rows.Close()
				return "", err
			}
			assets = append(assets, map[string]any{
				"id": id, "type": assetType, "domain": domain, "ip": ip, "url": url,
				"app_name": appName, "bundle_id": bundleID, "page_title": pageTitle, "service_name": serviceName,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return "", err
		}
		rows.Close()
	}
	constraints := []map[string]any{}
	taskID := finding.GetString("task_id")
	if taskID != "" {
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT c.kind, c.text, COALESCE(c.origin, '')
FROM task_constraints c JOIN tasks t ON t.exploration_id = c.exploration_id
WHERE t.id = {:task} ORDER BY c.rowid`).Bind(dbx.Params{"task": taskID}).Rows()
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var kind, text, origin string
			if err := rows.Scan(&kind, &text, &origin); err != nil {
				rows.Close()
				return "", err
			}
			constraints = append(constraints, map[string]any{"kind": kind, "text": text, "origin": origin})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return "", err
		}
		rows.Close()
	}
	encoded, err := json.Marshal(map[string]any{
		"finding": findingMap, "assets": assets, "constraints": constraints,
	})
	return string(encoded), err
}

func (retest *FindingRetest) InitialMessage() string {
	message := fmt.Sprintf("Please retest finding #%s. First call get_finding_retest_context to read the original evidence and constraints linked to this session, then run targeted verification, and finally call record_finding_retest_result to save the conclusion.", retest.FindingID)
	if retest.Notes != "" {
		message += "\n\nAdditional notes for this retest:\n" + retest.Notes
	}
	return message
}

func (store *Store) ListFindingRetests(findingID string) ([]*FindingRetest, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + retestColumns + ` FROM finding_retests WHERE finding_id = {:finding} ORDER BY rowid DESC`,
	).Bind(dbx.Params{"finding": findingID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		retest, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		if retest != nil {
			out = append(out, retest)
		}
	}
	return out, rows.Err()
}

func (store *Store) FindingRetestForConversation(ctx context.Context, conversationID string) (*FindingRetest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + retestColumns + `, COALESCE(snapshot, '') FROM finding_retests WHERE conversation_id = {:conversation}`,
	).Bind(dbx.Params{"conversation": conversationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	retest := &FindingRetest{}
	var conversation string
	var createdAt, startedAt, finishedAt, snapshot string
	if err := rows.Scan(&retest.ID, &retest.FindingID, &conversation, &retest.Status, &retest.Verdict,
		&retest.Notes, &retest.Summary, &retest.Evidence, &retest.Error, &createdAt, &startedAt, &finishedAt, &snapshot); err != nil {
		return nil, err
	}
	if conversation != "" {
		retest.ConversationID = &conversation
	}
	retest.CreatedAt = parsePBTime(createdAt)
	retest.StartedAt = optionalPBTime(startedAt)
	retest.FinishedAt = optionalPBTime(finishedAt)
	if snapshot != "" {
		retest.Snapshot = json.RawMessage(snapshot)
	}
	return retest, nil
}

func (store *Store) FailPendingRetestForConversation(conversationID, reason string) error {
	return store.withTransaction("fail pending retest", func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM finding_retests
WHERE conversation_id = {:conversation} AND status IN ('pending', 'running')`).
			Bind(dbx.Params{"conversation": conversationID}).Rows()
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
			record, err := txApp.FindRecordById("finding_retests", id)
			if err != nil {
				return err
			}
			record.Set("status", "failed")
			record.Set("error", reason)
			record.Set("finished_at", pbNow())
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) StartFindingRetest(ctx context.Context, id string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	started := false
	err := store.withTransaction("start finding retest", func(txApp core.App) error {
		started = false
		record, err := txApp.FindRecordById("finding_retests", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("status") != "pending" {
			return nil
		}
		record.Set("status", "running")
		record.Set("started_at", pbNow())
		if err := txApp.Save(record); err != nil {
			return err
		}
		started = true
		return nil
	})
	return started, err
}

func (store *Store) RecordFindingRetestResult(ctx context.Context, conversationID, verdict, summary, evidence string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if verdict != "reproduced" && verdict != "fixed" && verdict != "inconclusive" {
		return errors.New("verdict must be reproduced / fixed / inconclusive")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary and evidence must not be empty; when it cannot be confirmed, describe what was actually checked and what blocked it")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("the retest conclusion is too long (summary <= 16KB, evidence <= 128KB)")
	}
	found := false
	err := store.withTransaction("record finding retest result", func(txApp core.App) error {
		found = false
		record, err := findByFilter(txApp, "finding_retests",
			"conversation_id = {:conversation} && status = 'running'",
			dbx.Params{"conversation": conversationID})
		if err != nil || record == nil {
			return err
		}
		existingVerdict := record.GetString("verdict")
		if existingVerdict != "" && (existingVerdict != verdict || record.GetString("summary") != summary || record.GetString("evidence") != evidence) {
			return nil
		}
		record.Set("verdict", verdict)
		record.Set("summary", summary)
		record.Set("evidence", evidence)
		if err := txApp.Save(record); err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return err
	}
	if !found {
		return ErrRetestNotRunning
	}
	return nil
}

func (store *Store) FinishFindingRetest(id, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	return store.withTransaction("finish finding retest", func(txApp core.App) error {
		retest, err := txApp.FindRecordById("finding_retests", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		findingID := retest.GetString("finding_id")
		finding, err := txApp.FindRecordById("findings", findingID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		currentStatus := retest.GetString("status")
		if currentStatus != "pending" && currentStatus != "running" {
			return nil
		}
		verdict := retest.GetString("verdict")
		finalStatus := status
		errorMessage := reason
		if status == "completed" && verdict == "" {
			finalStatus = "failed"
			errorMessage = "the agent saved no retest conclusion; review the session and retest"
		}
		retest.Set("status", finalStatus)
		retest.Set("error", errorMessage)
		retest.Set("finished_at", pbNow())
		if err := txApp.Save(retest); err != nil {
			return err
		}
		if finalStatus == "completed" && verdict == "fixed" {
			if _, _, _, _, err := setFindingStatusInTransaction(context.Background(), txApp, findingID, FindingFixed); err != nil {
				return err
			}
		}
		if finalStatus == "completed" && (verdict == "reproduced" || verdict == "fixed") {
			if statusValue := finding.GetString("verification_status"); statusValue == VerificationUnverified || statusValue == VerificationNotAssessed || statusValue == VerificationBlocked {
				note := fmt.Sprintf("verified by retest #%s (%s)", id, verdict)
				finding.Set("verification_status", VerificationVerified)
				finding.Set("verification_note", note)
				if err := txApp.Save(finding); err != nil {
					return err
				}
				if nodeID := finding.GetString("node_id"); nodeID != "" {
					return mirrorFindingNodePayload(txApp, nodeID, map[string]string{
						"verification_status": VerificationVerified, "verification_note": note,
					})
				}
			}
		}
		return nil
	})
}

func (store *Store) RecoverFindingRetests() error {
	return store.withTransaction("recover finding retests", func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM finding_retests WHERE status IN ('pending', 'running')`,
		).Rows()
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
			record, err := txApp.FindRecordById("finding_retests", id)
			if err != nil {
				return err
			}
			record.Set("status", "stopped")
			record.Set("error", "the service restarted and the retest was interrupted; please start it again")
			record.Set("finished_at", pbNow())
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}
