package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func ArchiveEvidenceSnapshots(snapshot *TaskArchiveSnapshot) ([]TrafficEvidenceSnapshot, error) {
	if snapshot == nil {
		return nil, nil
	}
	if snapshot.FormatVersion != TaskArchiveFormatVersion {
		return nil, ErrTaskArchiveFormatMismatch
	}
	if _, streamed := snapshot.StreamedTables["traffic_evidence_snapshots"]; streamed {
		return nil, fmt.Errorf("%w: streamed evidence snapshot data requires the archive directory", ErrTaskArchiveFormatMismatch)
	}
	raw := snapshot.Tables["traffic_evidence_snapshots"]
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "[]" {
		return nil, nil
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	return evidenceSnapshotsFromRows(rows)
}

func ArchiveEvidenceSnapshotsFromDirectory(snapshot *TaskArchiveSnapshot, extractedDir string) ([]TrafficEvidenceSnapshot, error) {
	if snapshot == nil {
		return nil, nil
	}
	if snapshot.FormatVersion != TaskArchiveFormatVersion {
		return nil, ErrTaskArchiveFormatMismatch
	}
	if relative, streamed := snapshot.StreamedTables["traffic_evidence_snapshots"]; streamed && relative != "" {
		path := filepath.Join(extractedDir, filepath.FromSlash(relative))
		resolved, err := filepath.Rel(extractedDir, path)
		if err != nil || resolved == ".." || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("%w: unsafe streamed archive path %q", ErrTaskArchiveFormatMismatch, relative)
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		rows, err := decodeJSONLArchiveRows(file)
		if err != nil {
			return nil, err
		}
		return evidenceSnapshotsFromRows(rows)
	}
	return ArchiveEvidenceSnapshots(snapshot)
}

func evidenceSnapshotsFromRows(rows []map[string]any) ([]TrafficEvidenceSnapshot, error) {
	out := make([]TrafficEvidenceSnapshot, 0, len(rows))
	for _, row := range rows {
		snapshot := TrafficEvidenceSnapshot{
			ID:              archiveRowString(row, "snapshot_id"),
			SourceTrafficID: archiveRowString(row, "source_traffic_id"),
			CapturedAt:      archiveRowInt64(row, "captured_at"),
			URL:             archiveRowString(row, "url"),
			Method:          archiveRowString(row, "method"),
			Status:          int(archiveRowInt64(row, "status")),
			ContentType:     archiveRowString(row, "content_type"),
			ReqHead:         archiveRowString(row, "req_head"),
			RespHead:        archiveRowString(row, "resp_head"),
			ReqHash:         archiveRowString(row, "req_hash"),
			RespHash:        archiveRowString(row, "resp_hash"),
			ReqLen:          archiveRowInt64(row, "req_len"),
			RespLen:         archiveRowInt64(row, "resp_len"),
			CreatedAt:       parsePBTime(archiveRowString(row, "created")),
		}
		if snapshot.ID == "" || snapshot.ID != TrafficSnapshotID(snapshot) {
			return nil, errors.New("the evidence snapshot metadata hash does not match")
		}
		out = append(out, snapshot)
	}
	return out, nil
}

func restoreFindingTrafficTx(txApp core.App, archive *TaskArchiveSnapshot, evidenceRows, bindingRows []map[string]any) error {
	if archive.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	snapshots, err := evidenceSnapshotsFromRows(evidenceRows)
	if err != nil {
		return err
	}
	allowedHashes := map[string]bool{}
	byPBID := map[string]string{}
	byHash := map[string]string{}
	for index, snapshot := range snapshots {
		if allowedHashes[snapshot.ID] {
			return errors.New("duplicate archived evidence snapshot")
		}
		allowedHashes[snapshot.ID] = true
		existing, err := findByField(txApp, "traffic_evidence_snapshots", "snapshot_id", snapshot.ID)
		if err != nil {
			return err
		}
		var restoredID string
		if existing != nil {
			restoredID = existing.Id
			if existing.GetString("unreferenced_at") != "" {
				existing.Set("unreferenced_at", "")
				if err := txApp.Save(existing); err != nil {
					return err
				}
			}
		} else {
			fields := map[string]any{
				"snapshot_id": snapshot.ID, "source_traffic_id": snapshot.SourceTrafficID,
				"captured_at": snapshot.CapturedAt, "url": snapshot.URL, "method": snapshot.Method,
				"status": snapshot.Status, "content_type": snapshot.ContentType,
				"req_head": snapshot.ReqHead, "resp_head": snapshot.RespHead,
				"req_hash": snapshot.ReqHash, "resp_hash": snapshot.RespHash,
				"req_len": snapshot.ReqLen, "resp_len": snapshot.RespLen,
				"unreferenced_at": "",
			}
			if !snapshot.CreatedAt.IsZero() {
				fields["created"] = formatPBTime(snapshot.CreatedAt)
			}
			record, err := createRecord(txApp, "traffic_evidence_snapshots", fields)
			if err != nil {
				return err
			}
			restoredID = record.Id
		}
		if index < len(evidenceRows) {
			if oldID := archiveRowString(evidenceRows[index], "id"); oldID != "" {
				byPBID[oldID] = restoredID
			}
		}
		byHash[snapshot.ID] = restoredID
	}
	for _, row := range bindingRows {
		findingID := archiveRowString(row, "finding_id")
		if findingID == "" {
			return errors.New("invalid archived evidence finding id")
		}
		snapshotID := archiveRowString(row, "snapshot_id")
		role := archiveRowString(row, "role")
		restoredSnapshotID := byPBID[snapshotID]
		if restoredSnapshotID == "" {
			restoredSnapshotID = byHash[snapshotID]
		}
		if restoredSnapshotID == "" || !ValidTrafficRole(role) {
			return errors.New("invalid archived evidence binding")
		}
		var owned int
		if err := txApp.NonconcurrentDB().NewQuery(
			`SELECT EXISTS(SELECT 1 FROM findings WHERE id = {:finding} AND task_id = {:task})`,
		).Bind(dbx.Params{"finding": findingID, "task": archive.TaskID}).Row(&owned); err != nil {
			return err
		}
		if owned == 0 {
			return fmt.Errorf("evidence references finding outside archived task: %s", findingID)
		}
		row["snapshot_id"] = restoredSnapshotID
		row["finding_id"] = findingID
		if err := insertArchiveRecord(txApp, "finding_traffic_bindings", row, true, false); err != nil {
			return err
		}
	}
	return nil
}
