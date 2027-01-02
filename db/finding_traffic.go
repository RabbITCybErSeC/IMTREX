package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/RabbITCybErSeC/IMTREX/notify"
)

var (
	ErrEvidenceConflict = errors.New("the traffic evidence has changed, please refresh and try again")
	ErrFindingNotFound  = errors.New("the finding does not exist")
	ErrEvidenceNotFound = errors.New("the traffic evidence does not exist")
)

func (store *Store) WithEvidenceTx(ctx context.Context, fn func(txApp core.App) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("evidence transaction", fn)
}

func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out := make([]TrafficRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref.TrafficID = strings.TrimSpace(ref.TrafficID)
		if ref.TrafficID == "" {
			return nil, errors.New("traffic_id must not be empty")
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("invalid traffic role %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out = append(out, ref)
			seen[ref.TrafficID] = true
		}
	}
	return out, nil
}

func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

func (snapshot TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	snapshot.SourceTrafficID = cleanUTF8(snapshot.SourceTrafficID)
	snapshot.URL = cleanUTF8(snapshot.URL)
	snapshot.Method = cleanUTF8(snapshot.Method)
	snapshot.ContentType = cleanUTF8(snapshot.ContentType)
	snapshot.ReqHead = cleanUTF8(snapshot.ReqHead)
	snapshot.RespHead = cleanUTF8(snapshot.RespHead)
	return snapshot
}

func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	raw, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func LockTaskEvidenceTx(ctx context.Context, txApp core.App, taskID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(taskID) == "" {
		return nil
	}
	record, err := txApp.FindRecordById("tasks", taskID)
	if err != nil {
		return err
	}
	if record.GetString("deleted_at") != "" {
		return ErrTaskArchiveState
	}
	archives, err := findByField(txApp, "task_archives", "task_id", taskID)
	if err != nil {
		return err
	}
	if archives != nil && archives.GetString("state") != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

func LockFindingEvidenceTx(ctx context.Context, txApp core.App, findingID string, version *int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record, err := txApp.FindRecordById("findings", findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFindingNotFound
	}
	if err != nil {
		return err
	}
	if err := LockTaskEvidenceTx(ctx, txApp, record.GetString("task_id")); err != nil {
		return err
	}
	if version != nil && *version != int64(record.GetInt("evidence_version")) {
		return ErrEvidenceConflict
	}
	return nil
}

func InsertEvidenceSnapshotTx(txApp core.App, snapshot TrafficEvidenceSnapshot) error {
	if snapshot.ID != TrafficSnapshotID(snapshot) {
		return errors.New("the evidence snapshot metadata hash does not match")
	}
	id := snapshot.ID
	snapshot = snapshot.Normalize()
	snapshot.ID = id
	existing, err := findByField(txApp, "traffic_evidence_snapshots", "snapshot_id", id)
	if err != nil {
		return err
	}
	if existing != nil {
		if existing.GetString("unreferenced_at") != "" {
			existing.Set("unreferenced_at", "")
			return txApp.Save(existing)
		}
		return nil
	}
	_, err = createRecord(txApp, "traffic_evidence_snapshots", map[string]any{
		"snapshot_id": id, "source_traffic_id": snapshot.SourceTrafficID,
		"captured_at": snapshot.CapturedAt, "url": snapshot.URL, "method": snapshot.Method,
		"status": snapshot.Status, "content_type": snapshot.ContentType,
		"req_head": snapshot.ReqHead, "resp_head": snapshot.RespHead,
		"req_hash": snapshot.ReqHash, "resp_hash": snapshot.RespHash,
		"req_len": snapshot.ReqLen, "resp_len": snapshot.RespLen,
	})
	return err
}

func AddFindingTrafficTx(txApp core.App, findingID string, prepared []PreparedTrafficEvidence) error {
	if len(prepared) == 0 {
		return nil
	}
	var maxPosition int
	_ = txApp.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(MAX(position), -1) FROM finding_traffic_bindings WHERE finding_id = {:finding}`,
	).Bind(dbx.Params{"finding": findingID}).Row(&maxPosition)
	position := maxPosition + 1
	changed := false
	for _, item := range prepared {
		if err := InsertEvidenceSnapshotTx(txApp, item.Snapshot); err != nil {
			return err
		}
		snapshotRecord, err := findByField(txApp, "traffic_evidence_snapshots", "snapshot_id", item.Snapshot.ID)
		if err != nil {
			return err
		}
		if snapshotRecord == nil {
			return fmt.Errorf("evidence snapshot %s not found after insert", item.Snapshot.ID)
		}
		existing, err := findByFilter(txApp, "finding_traffic_bindings",
			"finding_id = {:finding} && snapshot_id = {:snapshot}",
			dbx.Params{"finding": findingID, "snapshot": snapshotRecord.Id})
		if err != nil {
			return err
		}
		if existing != nil {
			continue
		}
		if _, err := createRecord(txApp, "finding_traffic_bindings", map[string]any{
			"finding_id": findingID, "snapshot_id": snapshotRecord.Id,
			"role": item.Ref.Role, "note": item.Ref.Note, "position": position,
		}); err != nil {
			return err
		}
		position++
		changed = true
	}
	if changed {
		return bumpEvidenceVersionTx(txApp, findingID)
	}
	return nil
}

func bumpEvidenceVersionTx(txApp core.App, findingID string) error {
	record, err := txApp.FindRecordById("findings", findingID)
	if err != nil {
		return err
	}
	record.Set("evidence_version", record.GetInt("evidence_version")+1)
	return txApp.Save(record)
}

func FindingTrafficTx(txApp core.App, findingID string) (*FindingTraffic, error) {
	out := &FindingTraffic{FindingID: findingID, Bindings: []FindingTrafficBinding{}}
	finding, err := txApp.FindRecordById("findings", findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	out.Version = int64(finding.GetInt("evidence_version"))
	out.ReportVersion = int64(finding.GetInt("report_evidence_version"))
	rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT b.id, b.finding_id, COALESCE(s.snapshot_id, ''), COALESCE(b.role, ''), COALESCE(b.note, ''),
       COALESCE(b.position, 0), COALESCE(b.created, ''),
       COALESCE(s.snapshot_id, ''), COALESCE(s.source_traffic_id, ''), COALESCE(s.captured_at, 0),
       COALESCE(s.url, ''), COALESCE(s.method, ''), COALESCE(s.status, 0), COALESCE(s.content_type, ''),
       COALESCE(s.req_head, ''), COALESCE(s.resp_head, ''), COALESCE(s.req_hash, ''),
       COALESCE(s.resp_hash, ''), COALESCE(s.req_len, 0), COALESCE(s.resp_len, 0), COALESCE(s.created, '')
FROM finding_traffic_bindings b
JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
WHERE b.finding_id = {:finding}
ORDER BY b.position, b.rowid`).Bind(dbx.Params{"finding": findingID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		binding := FindingTrafficBinding{}
		var snapshot TrafficEvidenceSnapshot
		var bindingCreated, snapshotHash, snapshotCreated string
		if err := rows.Scan(&binding.ID, &binding.FindingID, &snapshotHash, &binding.Role, &binding.Note,
			&binding.Position, &bindingCreated, &snapshot.ID, &snapshot.SourceTrafficID,
			&snapshot.CapturedAt, &snapshot.URL, &snapshot.Method, &snapshot.Status, &snapshot.ContentType,
			&snapshot.ReqHead, &snapshot.RespHead, &snapshot.ReqHash, &snapshot.RespHash,
			&snapshot.ReqLen, &snapshot.RespLen, &snapshotCreated); err != nil {
			return nil, err
		}
		binding.SnapshotID = snapshotHash
		binding.CreatedAt = parsePBTime(bindingCreated)
		snapshot.ID = snapshotHash
		snapshot.CreatedAt = parsePBTime(snapshotCreated)
		binding.Snapshot = snapshot
		binding.FindingID = findingID
		out.Bindings = append(out.Bindings, binding)
	}
	return out, rows.Err()
}

func (store *Store) GetFindingTraffic(ctx context.Context, findingID string) (*FindingTraffic, error) {
	var out *FindingTraffic
	err := store.WithEvidenceTx(ctx, func(txApp core.App) error {
		var err error
		out, err = FindingTrafficTx(txApp, findingID)
		return err
	})
	return out, err
}

func (store *Store) EditFindingTraffic(ctx context.Context, findingID, bindingID string, version int64, role, note *string, remove bool, order []string) error {
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("invalid traffic role")
	}
	return store.WithEvidenceTx(ctx, func(txApp core.App) error {
		if err := LockFindingEvidenceTx(ctx, txApp, findingID, &version); err != nil {
			return err
		}
		if order != nil {
			current, err := FindingTrafficTx(txApp, findingID)
			if err != nil {
				return err
			}
			if len(order) != len(current.Bindings) {
				return ErrEvidenceConflict
			}
			byID := map[string]bool{}
			for _, binding := range current.Bindings {
				byID[binding.ID] = true
			}
			for position, id := range order {
				if !byID[id] {
					return ErrEvidenceConflict
				}
				delete(byID, id)
				record, err := txApp.FindRecordById("finding_traffic_bindings", id)
				if err != nil {
					return err
				}
				record.Set("position", position)
				if err := txApp.Save(record); err != nil {
					return err
				}
			}
		} else {
			record, err := txApp.FindRecordById("finding_traffic_bindings", bindingID)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrEvidenceNotFound
			}
			if err != nil {
				return err
			}
			if record.GetString("finding_id") != findingID {
				return ErrEvidenceNotFound
			}
			if remove {
				if err := txApp.Delete(record); err != nil {
					return err
				}
			} else {
				if role != nil {
					record.Set("role", *role)
				}
				if note != nil {
					record.Set("note", *note)
				}
				if err := txApp.Save(record); err != nil {
					return err
				}
			}
		}
		return bumpEvidenceVersionTx(txApp, findingID)
	})
}

func RecordFindingTx(ctx context.Context, txApp core.App, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	if err := LockTaskEvidenceTx(ctx, txApp, in.TaskID); err != nil {
		return nil, err
	}
	if in.TaskID != "" {
		task, err := txApp.FindRecordById("tasks", in.TaskID)
		if err != nil {
			return nil, err
		}
		if task.GetString("exploration_id") != in.ExplorationID {
			return nil, errors.New("the finding's task does not match the exploration record")
		}
	}
	if in.IntentID != "" {
		intent, err := findByFilter(txApp, "exploration_nodes",
			"id = {:id} && exploration_id = {:exploration} && kind = 'intent'",
			dbx.Params{"id": in.IntentID, "exploration": in.ExplorationID})
		if err != nil {
			return nil, err
		}
		if intent == nil {
			return nil, errors.New("intent_id must be an intent of this task (linked task intents are read-only)")
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity, "summary": in.Summary,
		"evidence": map[string]any{"by": in.Worker, "poc": in.Evidence},
	})
	nodeRecord, err := createRecord(txApp, "exploration_nodes", map[string]any{
		"exploration_id": in.ExplorationID, "kind": KindFinding, "payload": string(payload),
		"priority": 9, "state": "confirmed", "origin": in.Worker,
	})
	if err != nil {
		return nil, err
	}
	out := &RecordedFinding{NodeID: nodeRecord.Id}
	for _, assetID := range in.AssetIDs {
		if strings.TrimSpace(assetID) == "" {
			continue
		}
		if err := saveExplorationAnchor(txApp, out.NodeID, assetID); err != nil {
			return nil, err
		}
	}
	if in.IntentID != "" {
		if err := saveExplorationEdge(txApp, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	assetIDs := in.AssetIDs
	if assetIDs == nil {
		assetIDs = []string{}
	}
	fields := map[string]any{
		"node_id": out.NodeID, "vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity,
		"summary": in.Summary, "evidence": in.Evidence, "worker": in.Worker, "asset_ids": assetIDs,
		"status": FindingPending, "evidence_version": 0, "report_evidence_version": 0, "poe_level": 0,
		"verification_status": VerificationUnverified, "verification_note": "",
		"counterevidence": "", "confidence_rationale": "", "report_state": ReportStateNone,
	}
	if in.TaskID != "" {
		fields["task_id"] = in.TaskID
	}
	findingRecord, err := createRecord(txApp, "findings", fields)
	if err != nil {
		return nil, err
	}
	out.FindingID = findingRecord.Id
	recordNotificationEvent(txApp, notify.EventFindingCreated, out.FindingID, notify.Snapshot{
		Kind: notify.EventFindingCreated, FindingID: out.FindingID, TaskID: in.TaskID,
		VulnClass: in.VulnClass, Name: in.Name, Severity: in.Severity, Summary: in.Summary,
		AssetIDs: assetIDs,
	})
	if err := AddFindingTrafficTx(txApp, out.FindingID, prepared); err != nil {
		return nil, err
	}
	out.Traffic, err = FindingTrafficTx(txApp, out.FindingID)
	return out, err
}

func (exploration *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (out *RecordedFinding, err error) {
	in.ExplorationID = exploration.explorationID
	err = exploration.store.WithEvidenceTx(ctx, func(txApp core.App) error {
		var recordErr error
		out, recordErr = RecordFindingTx(ctx, txApp, in, nil)
		return recordErr
	})
	return
}

func (store *Store) FindingIDByNodeID(nodeID string) (string, error) {
	var id string
	err := store.NonconcurrentDB().NewQuery(
		`SELECT id FROM findings WHERE node_id = {:node}`,
	).Bind(dbx.Params{"node": nodeID}).Row(&id)
	return id, err
}

func (exploration *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) error {
	byNodeID := map[string]*Node{}
	var ids []string
	for _, node := range nodes {
		if node == nil || node.Kind != KindFinding || byNodeID[node.ID] != nil {
			continue
		}
		byNodeID[node.ID] = node
		ids = append(ids, node.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	params := dbx.Params{}
	placeholders := make([]string, len(ids))
	for index, id := range ids {
		name := fmt.Sprintf("id%d", index)
		params[name] = id
		placeholders[index] = "{:" + name + "}"
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT f.id, f.node_id, (SELECT COUNT(*) FROM finding_traffic_bindings b WHERE b.finding_id = f.id)
FROM findings f WHERE f.node_id IN (` + strings.Join(placeholders, ",") + `)`).Bind(params).Rows()
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID, nodeID string
		var count int
		if err := rows.Scan(&findingID, &nodeID, &count); err != nil {
			return err
		}
		if node := byNodeID[nodeID]; node != nil {
			node.FindingID, node.FindingNodeID, node.TrafficCount = findingID, nodeID, count
		}
	}
	return rows.Err()
}

func (store *Store) SetFindingReportVersionByNodeID(ctx context.Context, nodeID, report string, version *int64) (int64, error) {
	updated := false
	err := store.WithEvidenceTx(ctx, func(txApp core.App) error {
		updated = false
		finding, err := findByField(txApp, "findings", "node_id", nodeID)
		if err != nil {
			return err
		}
		if finding == nil {
			return nil
		}
		if err := LockFindingEvidenceTx(ctx, txApp, finding.Id, version); err != nil {
			return err
		}
		finding.Set("report", report)
		switch {
		case version != nil:
			finding.Set("report_evidence_version", *version)
		case finding.GetInt("evidence_version") == 0:
			finding.Set("report_evidence_version", 0)
		default:
			finding.Set("report_evidence_version", -1)
		}
		if err := txApp.Save(finding); err != nil {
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

func (store *Store) CollectEvidenceSnapshots(ctx context.Context, now time.Time) (map[string]bool, error) {
	hashes := map[string]bool{}
	err := store.WithEvidenceTx(ctx, func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(snapshot_id, '') FROM traffic_evidence_snapshots`).Rows()
		if err != nil {
			return err
		}
		type snapshotRow struct{ id, hash string }
		var snapshots []snapshotRow
		for rows.Next() {
			item := snapshotRow{}
			if err := rows.Scan(&item.id, &item.hash); err != nil {
				rows.Close()
				return err
			}
			snapshots = append(snapshots, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		bindings, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT DISTINCT COALESCE(snapshot_id, '') FROM finding_traffic_bindings`,
		).Rows()
		if err != nil {
			return err
		}
		referenced := map[string]bool{}
		for bindings.Next() {
			var id string
			if err := bindings.Scan(&id); err != nil {
				bindings.Close()
				return err
			}
			referenced[id] = true
		}
		if err := bindings.Err(); err != nil {
			bindings.Close()
			return err
		}
		bindings.Close()
		for _, snapshot := range snapshots {
			record, err := txApp.FindRecordById("traffic_evidence_snapshots", snapshot.id)
			if err != nil {
				return err
			}
			if !referenced[snapshot.id] {
				if record.GetString("unreferenced_at") == "" {
					record.Set("unreferenced_at", formatPBTime(now))
					if err := txApp.Save(record); err != nil {
						return err
					}
				}
				unreferenced := parsePBTime(record.GetString("unreferenced_at"))
				if !unreferenced.IsZero() && unreferenced.Before(now.Add(-24*time.Hour)) {
					if err := txApp.Delete(record); err != nil {
						return err
					}
					continue
				}
			}
			hashes[snapshot.hash] = true
		}
		rows, err = txApp.NonconcurrentDB().NewQuery(`
SELECT COALESCE(req_hash, '') FROM traffic_evidence_snapshots
UNION SELECT COALESCE(resp_hash, '') FROM traffic_evidence_snapshots`).Rows()
		if err != nil {
			return err
		}
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				rows.Close()
				return err
			}
			hashes[hash] = true
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		return nil
	})
	return hashes, err
}
