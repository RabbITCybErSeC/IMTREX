package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type archiveJSONTestRows struct {
	values [][]byte
	next   int
}

func (r *archiveJSONTestRows) Next() bool {
	if r.next >= len(r.values) {
		return false
	}
	r.next++
	return true
}

func (r *archiveJSONTestRows) Scan(dest ...any) error {
	if len(dest) != 1 || r.next == 0 || r.next > len(r.values) {
		return fmt.Errorf("invalid archive test row scan")
	}
	target, ok := dest[0].(*[]byte)
	if !ok {
		return fmt.Errorf("archive test row destination is %T", dest[0])
	}
	*target = append((*target)[:0], r.values[r.next-1]...)
	return nil
}

func (r *archiveJSONTestRows) Err() error { return nil }

func TestQueryArchiveRowsStreamsJSON(t *testing.T) {
	payload := strings.Repeat("large request/response payload ", 64*1024)
	values := make([][]byte, 2)
	var err error
	values[0], err = json.Marshal(map[string]any{"id": "abcdefghijklmno", "body": payload})
	if err != nil {
		t.Fatal(err)
	}
	values[1], err = json.Marshal(map[string]any{"id": "abcdefghijklmnp", "body": "quoted: \"value\"\nline"})
	if err != nil {
		t.Fatal(err)
	}
	raw, count, err := encodeArchiveRows(&archiveJSONTestRows{values: values})
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("row count=%d, want 2", count)
	}
	var rows []struct {
		ID   string `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("decoded row count=%d, want 2", len(rows))
	}
	if rows[0].ID != "abcdefghijklmno" || rows[0].Body != payload || rows[1].ID != "abcdefghijklmnp" || rows[1].Body != "quoted: \"value\"\nline" {
		t.Fatal("streamed rows were reordered or truncated")
	}
}

func TestWriteArchiveRowsProducesJSONSequence(t *testing.T) {
	values := [][]byte{
		json.RawMessage(`{"id":"abcdefghijklmno","body":"first"}`),
		json.RawMessage(`{"id":"abcdefghijklmnp","body":"second\\nline"}`),
	}
	var output bytes.Buffer
	count, err := writeArchiveRows(&archiveJSONTestRows{values: values}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("streamed row count=%d, want 2", count)
	}
	decoder := json.NewDecoder(&output)
	for _, wantID := range []string{"abcdefghijklmno", "abcdefghijklmnp"} {
		var row struct {
			ID string `json:"id"`
		}
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.ID != wantID {
			t.Fatalf("streamed row id=%s, want %s", row.ID, wantID)
		}
	}
}

func TestTaskArchiveFormatCompatibility(t *testing.T) {
	if !IsTaskArchiveFormatSupported(TaskArchiveFormatVersion) {
		t.Fatalf("archive format %d should be supported", TaskArchiveFormatVersion)
	}
	for _, version := range []int{0, TaskArchiveLegacyFormatVersion, 2, 3, TaskArchiveFormatVersion + 1} {
		if IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be rejected", version)
		}
	}
	invalidSnapshots := []*TaskArchiveSnapshot{
		{FormatVersion: 1},
		{FormatVersion: 2},
		{FormatVersion: 3},
		{FormatVersion: TaskArchiveFormatVersion, StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath}},
		{FormatVersion: TaskArchiveFormatVersion, StreamedTables: map[string]string{"unknown": "database/unknown.ndjson"}},
	}
	for _, snapshot := range invalidSnapshots {
		if _, err := (&DB{}).RestoreTaskArchive("abcdefghijklmno", snapshot, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
			t.Fatalf("invalid snapshot version=%d returned %v, want ErrTaskArchiveFormatMismatch", snapshot.FormatVersion, err)
		}
	}
	if _, err := ArchiveEvidenceSnapshots(&TaskArchiveSnapshot{FormatVersion: 3, Tables: map[string]json.RawMessage{
		"traffic_evidence_snapshots": json.RawMessage(`[{"id":"abc"}]`),
	}}); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
		t.Fatalf("v3 evidence snapshot returned %v, want ErrTaskArchiveFormatMismatch", err)
	}
}

func TestTaskArchiveDatabaseRoundTrip(t *testing.T) {
	store := OpenTest(t)
	task, err := store.CreateTaskWithOptions("archive database roundtrip", "restore exact graph", TaskCreateOptions{Name: "cold task"})
	if err != nil {
		t.Fatal(err)
	}
	companyID, _, err := store.Companies().UpsertCompany(fmt.Sprintf("archive-company-%s", task.ID), "")
	if err != nil {
		t.Fatal(err)
	}
	profileID, err := store.SaveProfile(&LLMProfile{Name: fmt.Sprintf("archive-chain-%s", task.ID), Format: "openai", Model: "archive-model"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceTaskLLMProfiles(task.ID, []string{profileID}, profileID); err != nil {
		t.Fatal(err)
	}
	exhaustedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	chainCreatedAt := exhaustedAt.Add(-time.Hour)
	if err := store.withTransaction("prepare archived task", func(txApp core.App) error {
		taskRecord, err := txApp.FindRecordById("tasks", task.ID)
		if err != nil {
			return err
		}
		taskRecord.Set("company_id", companyID)
		if err := txApp.Save(taskRecord); err != nil {
			return err
		}
		chain, err := txApp.FindFirstRecordByFilter("task_llm_profiles",
			"task_id = {:task} && profile_id = {:profile}",
			dbx.Params{"task": task.ID, "profile": profileID})
		if err != nil {
			return err
		}
		chain.Set("status", "quota_exhausted")
		chain.Set("last_error", "balance exhausted")
		if err := applyArchiveRecordFields(chain, map[string]any{
			"exhausted_at": formatPBTime(exhaustedAt),
			"created":      formatPBTime(chainCreatedAt),
			"updated":      formatPBTime(exhaustedAt),
		}); err != nil {
			return err
		}
		return txApp.SaveNoValidate(chain)
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	assetID, err := store.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("archive-%s.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(task.ExplorationID)
	nodeID, err := exploration.AddNode(KindFact, map[string]any{"summary": "archived fact", "asset_ids": []string{assetID}}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exploration.Anchor(nodeID, assetID); err != nil {
		t.Fatal(err)
	}
	profileName := fmt.Sprintf("archive-profile-%s", task.ID)
	skillName := fmt.Sprintf("archive-skill-%s", task.ID)
	toolName := fmt.Sprintf("archive-tool-%s", task.ID)
	vulnclass := fmt.Sprintf("archive-vuln-%s", task.ID)
	if err := store.InsertLLMUsage(&LLMUsage{TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "worker", Model: "test", ProfileName: profileName, InputTokens: 11, OutputTokens: 7}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertSkillUsage(&SkillUsage{Skill: skillName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID, Found: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertToolUsage(&ToolUsage{ToolKey: toolName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertLLMRecord(&LLMRecord{
		TaskID: task.ID, Model: "archive-model", SessionID: "archive-session",
		Status: "ok", RawRequest: strings.Repeat("request", 1024), RawResponse: strings.Repeat("response", 1024),
	}); err != nil {
		t.Fatal(err)
	}
	findingID, err := store.AddFinding(task.ID, nodeID, vulnclass, "archive finding", SeverityCritical, "summary", "evidence", "worker", []string{assetID})
	if err != nil {
		t.Fatal(err)
	}
	archive, err := store.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	payloadDir := t.TempDir()
	snapshot, err := store.SnapshotTaskArchiveToDirectory(task.ID, payloadDir)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.FormatVersion != TaskArchiveFormatVersion {
		t.Fatalf("snapshot version = %d, want %d", snapshot.FormatVersion, TaskArchiveFormatVersion)
	}
	if snapshot.StreamedTables["llm_records"] != TaskArchiveLLMRecordsPath ||
		snapshot.StreamedTables["llm_usage"] != "database/llm_usage.ndjson" {
		t.Fatalf("unexpected streamed tables: %#v", snapshot.StreamedTables)
	}
	if snapshot.DataCounts["llm_records"] != 1 || snapshot.DataCounts["llm_usage"] != 1 {
		t.Fatalf("unexpected streamed counts: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["llm_records"]) != 0 || rawRowCount(snapshot.Tables["llm_usage"]) != 0 {
		t.Fatal("streamed collection rows were also retained in manifest memory")
	}
	for _, relative := range []string{
		TaskArchiveLLMRecordsPath,
		"database/llm_usage.ndjson",
	} {
		raw, err := os.ReadFile(filepath.Join(payloadDir, filepath.FromSlash(relative)))
		if err != nil {
			t.Fatalf("read streamed dump %s: %v", relative, err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 1 {
			t.Fatalf("streamed dump %s line count = %d, want 1", relative, len(lines))
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &row); err != nil {
			t.Fatalf("decode streamed dump %s: %v", relative, err)
		}
		id, _ := row["id"].(string)
		if !archiveRecordID(id) {
			t.Fatalf("streamed dump %s id = %q, want 15-char PB id", relative, id)
		}
	}
	if snapshot.DataCounts["assets"] != 1 || snapshot.DataCounts["exploration_nodes"] < 2 {
		t.Fatalf("unexpected snapshot counts: %#v", snapshot.DataCounts)
	}
	if err := store.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if live, err := store.GetTask(task.ID); err != nil || live != nil {
		t.Fatalf("archived task must be hidden, got %+v, %v", live, err)
	}
	var nodes, assets, usage int
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = {:exp}`).Bind(dbx.Params{"exp": task.ExplorationID}).Row(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM assets WHERE id = {:id}`).Bind(dbx.Params{"id": assetID}).Row(&assets); err != nil {
		t.Fatal(err)
	}
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM llm_usage WHERE task_id = {:task}`).Bind(dbx.Params{"task": task.ID}).Row(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || assets != 0 || usage != 0 {
		t.Fatalf("hot compaction left nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	ready, err := store.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != ArchiveReady || ready.FormatVersion != TaskArchiveFormatVersion {
		t.Fatalf("ready archive = %+v, %v", ready, err)
	}
	var stats map[string]any
	if err := json.Unmarshal(ready.AggregateStats, &stats); err != nil {
		t.Fatal(err)
	}
	if _, ok := stats["tokens"]; !ok {
		t.Fatalf("archive token summary missing: %#v", stats)
	}
	assertArchiveGlobalStats(t, store, profileName, skillName, toolName, vulnclass)
	if err := store.Companies().DeleteCompany(companyID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = store.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	warnings, err := store.RestoreTaskArchiveFromDirectory(archive.ID, snapshot, int64((10 * time.Minute).Seconds()), payloadDir)
	if err != nil {
		t.Fatal(err)
	}
	warningFound := false
	for _, warning := range warnings {
		if strings.Contains(warning, fmt.Sprintf("task company %s was deleted", companyID)) {
			warningFound = true
		}
	}
	if !warningFound {
		t.Fatalf("missing deleted company warning: %v", warnings)
	}
	live, err := store.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	if live.Name != "cold task" || !live.Paused {
		t.Fatalf("restored task metadata mismatch: %+v", live)
	}
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = {:exp}`).Bind(dbx.Params{"exp": task.ExplorationID}).Row(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM assets WHERE id = {:id} AND EXISTS (SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})`).
		Bind(dbx.Params{"id": assetID, "task": task.ID}).Row(&assets); err != nil {
		t.Fatal(err)
	}
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM llm_usage WHERE task_id = {:task}`).Bind(dbx.Params{"task": task.ID}).Row(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes < 2 || assets != 1 || usage != 1 {
		t.Fatalf("restore incomplete nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	var restoredRawRequest, restoredRawResponse string
	if err := store.NonconcurrentDB().NewQuery(`SELECT COALESCE(raw_request, ''), COALESCE(raw_response, '') FROM llm_records WHERE task_id = {:task}`).
		Bind(dbx.Params{"task": task.ID}).Row(&restoredRawRequest, &restoredRawResponse); err != nil {
		t.Fatal(err)
	}
	if restoredRawRequest != strings.Repeat("request", 1024) || restoredRawResponse != strings.Repeat("response", 1024) {
		t.Fatal("restored streamed LLM record body was truncated")
	}
	if _, err := store.GetFinding(findingID); err != nil {
		t.Fatalf("load restored finding: %v", err)
	}
	var restoredCompanyID string
	if err := store.NonconcurrentDB().NewQuery(`SELECT COALESCE(company_id, '') FROM tasks WHERE id = {:id}`).Bind(dbx.Params{"id": task.ID}).Row(&restoredCompanyID); err != nil {
		t.Fatal(err)
	}
	if restoredCompanyID != "" {
		t.Fatalf("deleted legacy company restored as %s", restoredCompanyID)
	}
	profiles, err := store.TaskLLMProfiles(task.ID)
	if err != nil || len(profiles) != 1 {
		t.Fatalf("restored task LLM profiles = %+v, %v", profiles, err)
	}
	if profiles[0].Status != "quota_exhausted" || profiles[0].LastError != "balance exhausted" ||
		profiles[0].ExhaustedAt == nil || !profiles[0].ExhaustedAt.Equal(exhaustedAt) {
		t.Fatalf("LLM chain state/time mismatch: %+v", profiles[0])
	}
	var restoredChainCreated string
	if err := store.NonconcurrentDB().NewQuery(`SELECT COALESCE(created, '') FROM task_llm_profiles WHERE task_id = {:task}`).
		Bind(dbx.Params{"task": task.ID}).Row(&restoredChainCreated); err != nil {
		t.Fatal(err)
	}
	if !parsePBTime(restoredChainCreated).Equal(chainCreatedAt) {
		t.Fatalf("LLM chain created timestamp = %s, want %s", restoredChainCreated, formatPBTime(chainCreatedAt))
	}
	assertArchiveGlobalStats(t, store, profileName, skillName, toolName, vulnclass)
	if err := store.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if item, err := store.GetTaskArchive(archive.ID); err != nil || item != nil {
		t.Fatalf("archive metadata must be consumed: %+v, %v", item, err)
	}
}

func TestTaskArchiveBlockersIgnoreQueuedDependents(t *testing.T) {
	store := OpenTest(t)
	source, err := store.CreateTaskWithOptions("archive blocker source", "source", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := store.CreateTaskWithOptions("archive blocker dependent", "dependent", TaskCreateOptions{
		SourceTaskIDs: []string{source.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	blockers, err := store.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blockers[source.ID] != dependent.ID {
		t.Fatalf("source blocker=%s, want dependent %s", blockers[source.ID], dependent.ID)
	}
	if err := store.SetPaused(dependent.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.QueueTaskArchive(dependent.ID); err != nil {
		t.Fatal(err)
	}
	blockers, err = store.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blocker := blockers[source.ID]; blocker != "" {
		t.Fatalf("queued dependent must not block source, got %s", blocker)
	}
}

func TestTaskArchiveFindingTrafficRoundTrip(t *testing.T) {
	store := OpenTest(t)
	task, err := store.CreateTaskWithOptions("archive finding traffic", "restore evidence bindings", TaskCreateOptions{Name: "evidence task"})
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.Exploration(task.ExplorationID).AddNode(KindFinding, map[string]any{"summary": "evidence node"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := store.AddFinding(task.ID, nodeID, "evidence-vuln", "evidence finding", SeverityHigh, "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := TrafficEvidenceSnapshot{
		SourceTrafficID: "traffic-1", CapturedAt: 1700000000, URL: "https://example.test/login",
		Method: "POST", Status: 200, ContentType: "text/plain", ReqHead: "POST /login",
		RespHead: "HTTP/1.1 200 OK", ReqHash: strings.Repeat("a", 64), RespHash: strings.Repeat("b", 64),
		ReqLen: 12, RespLen: 24, CreatedAt: time.Now().UTC(),
	}
	snapshot.ID = TrafficSnapshotID(snapshot)
	if err := store.WithEvidenceTx(context.Background(), func(txApp core.App) error {
		return AddFindingTrafficTx(txApp, findingID, []PreparedTrafficEvidence{{
			Ref: TrafficRef{TrafficID: "traffic-1", Role: "proof"}, Snapshot: snapshot,
		}})
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := store.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	var streamed bytes.Buffer
	archived, err := store.SnapshotTaskArchiveWithLLMRecords(task.ID, &streamed)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := ArchiveEvidenceSnapshots(archived)
	if err != nil || len(evidence) != 1 || evidence[0].ID != snapshot.ID {
		t.Fatalf("archived evidence snapshots = %+v, %v", evidence, err)
	}
	if err := store.CompleteTaskArchive(archive.ID, archived, "/tmp/evidence-task.tar.zst", "abc", 10, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := store.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RestoreTaskArchiveWithLLMRecords(archive.ID, archived, 0, bytes.NewReader(streamed.Bytes())); err != nil {
		t.Fatal(err)
	}
	traffic, err := store.GetFindingTraffic(context.Background(), findingID)
	if err != nil || traffic == nil || len(traffic.Bindings) != 1 {
		t.Fatalf("restored finding traffic = %+v, %v", traffic, err)
	}
	if traffic.Bindings[0].SnapshotID != snapshot.ID || traffic.Bindings[0].Role != "proof" {
		t.Fatalf("restored binding = %+v, want snapshot %s proof", traffic.Bindings[0], snapshot.ID)
	}
	if err := store.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverInterruptedArchiveRequiresManualRetry(t *testing.T) {
	store := OpenTest(t)
	task, err := store.CreateTaskWithOptions("interrupted archive", "must not restart automatically", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := store.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.withTransaction("mark archiving", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_archives", queued.ID)
		if err != nil {
			return err
		}
		record.Set("state", Archiving)
		record.Set("phase", "snapshot_database")
		record.Set("progress", 10)
		return txApp.Save(record)
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecoverTaskArchiveJobs(); err != nil {
		t.Fatal(err)
	}
	recovered, err := store.GetTaskArchive(queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered == nil || recovered.State != ArchiveFailed || recovered.Phase != "interrupted" || recovered.Error == "" {
		t.Fatalf("recovered archive=%+v, want explicit-retry failure", recovered)
	}
}

func assertArchiveGlobalStats(t *testing.T, store *Store, profileName, skillName, toolName, vulnclass string) {
	t.Helper()
	profiles, err := store.UsageByProfile()
	if err != nil {
		t.Fatal(err)
	}
	matchedProfile := false
	for _, profile := range profiles {
		if profile.ProfileName != profileName {
			continue
		}
		matchedProfile = true
		if profile.Calls != 1 || profile.Tasks != 1 || profile.InputTokens != 11 || profile.OutputTokens != 7 {
			t.Fatalf("archive profile aggregate double-counted or missing: %+v", profile)
		}
	}
	if !matchedProfile {
		t.Fatalf("archive profile aggregate %q missing", profileName)
	}
	skills, err := store.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	matchedSkill := false
	for _, skill := range skills {
		if skill.Skill == skillName {
			matchedSkill = skill.Calls == 1 && skill.Tasks == 1
		}
	}
	if !matchedSkill {
		t.Fatalf("archive skill aggregate %q missing or double-counted: %+v", skillName, skills)
	}
	tools, err := store.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if tools[toolName] != 1 {
		t.Fatalf("archive tool aggregate %q=%d, want 1", toolName, tools[toolName])
	}
	findings, err := store.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	foundClass := false
	for _, item := range findings.VulnClasses {
		if item == vulnclass {
			foundClass = true
		}
	}
	if !foundClass {
		t.Fatalf("archive finding class %q missing", vulnclass)
	}
}
