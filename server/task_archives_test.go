package server

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/RabbITCybErSeC/IMTREX/archivestore"
	pgdb "github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/klauspost/compress/zstd"
)

type fakeArchiveStore struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newFakeArchiveStore() *fakeArchiveStore {
	return &fakeArchiveStore{objects: map[string][]byte{}}
}

func (store *fakeArchiveStore) Put(ctx context.Context, key string, reader io.Reader, size int64) error {
	data, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return fmt.Errorf("payload size %d does not match declared %d", len(data), size)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.objects[key] = data
	return nil
}

func (store *fakeArchiveStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	data, ok := store.objects[key]
	if !ok {
		return nil, archivestore.ErrObjectNotFound
	}
	return io.NopCloser(bytes.NewReader(append([]byte(nil), data...))), nil
}

func (store *fakeArchiveStore) Delete(ctx context.Context, key string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	delete(store.objects, key)
	return nil
}

func (store *fakeArchiveStore) Exists(ctx context.Context, key string) (bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	_, ok := store.objects[key]
	return ok, nil
}

func (store *fakeArchiveStore) has(key string) bool {
	exists, _ := store.Exists(context.Background(), key)
	return exists
}

func newTaskArchiveTestServer(m *Manager) *Server {
	return &Server{
		m: m, engine: NewEngine(m), ctx: context.Background(),
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1),
	}
}

func newTaskArchiveTestManager(t *testing.T) *Manager {
	t.Helper()
	pbDir, err := os.MkdirTemp("", "imtrex-arch-pb-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pbDir) })
	keyDir, err := os.MkdirTemp("", "imtrex-arch-key-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(keyDir) })
	t.Setenv("IMTREX_PB_DATA_DIR", pbDir)
	t.Setenv("IMTREX_JWT_KEY_DIR", keyDir)
	t.Setenv("IMTREX_SECRET_KEY", "")
	t.Setenv("IMTREX_SECRET_KEY_FILE", filepath.Join(keyDir, "secret.key"))
	t.Setenv("IMTREX_CONFIG", filepath.Join(t.TempDir(), "missing-config.json"))
	t.Setenv("IMTREX_ARCHIVE_S3_BUCKET", "")
	t.Setenv("IMTREX_ARCHIVE_S3_REGION", "")
	t.Setenv("IMTREX_ARCHIVE_S3_ENDPOINT", "")
	t.Setenv("IMTREX_ARCHIVE_S3_PREFIX", "")
	t.Setenv("IMTREX_ARCHIVE_S3_ACCESS_KEY", "")
	t.Setenv("IMTREX_ARCHIVE_S3_SECRET_KEY", "")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func setTaskArchiveJobState(t *testing.T, m *Manager, archiveID string, state string) *pgdb.TaskArchive {
	t.Helper()
	if err := m.pg.RunInTransaction(func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_archives", archiveID)
		if err != nil {
			return err
		}
		record.Set("state", state)
		record.Set("phase", "starting")
		record.Set("progress", 1)
		record.Set("error", "")
		return txApp.Save(record)
	}); err != nil {
		t.Fatal(err)
	}
	job, err := m.pg.GetTaskArchive(archiveID)
	if err != nil || job == nil {
		t.Fatalf("load archive job %s: %v", archiveID, err)
	}
	return job
}

func writeTaskArchiveWorkspaceFile(t *testing.T, dataDir, taskID, body string) string {
	t.Helper()
	path := filepath.Join(dataDir, "tasks", taskID, "uploads", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readTaskArchiveZip(t *testing.T, path string) map[string][]byte {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	decoder, err := zstd.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	entries := map[string][]byte{}
	reader := tar.NewReader(decoder)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !header.FileInfo().Mode().IsRegular() {
			continue
		}
		content, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		entries[header.Name] = content
	}
	return entries
}

func TestTaskArchivePackageRoundTripV4(t *testing.T) {
	m := newTaskArchiveTestManager(t)
	store := m.pg
	task, err := store.CreateTaskWithOptions("archive package v4", "verify task archive round trip", pgdb.TaskCreateOptions{Name: "cold v4 task"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	workspaceFile := writeTaskArchiveWorkspaceFile(t, m.dir, task.ID, "v4 archive evidence")
	assetID, err := store.Assets().UpsertRootDomain(pgdb.UpsertRootDomainReq{Domain: fmt.Sprintf("archive-%s.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(task.ExplorationID)
	nodeID, err := exploration.AddNode(pgdb.KindFact, map[string]any{"summary": "archived fact", "asset_ids": []string{assetID}}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exploration.Anchor(nodeID, assetID); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertLLMUsage(&pgdb.LLMUsage{TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "worker", Model: "test", ProfileName: "archive-profile", InputTokens: 11, OutputTokens: 7}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertLLMRecord(&pgdb.LLMRecord{
		TaskID: task.ID, Model: "archive-model", SessionID: "archive-session",
		Status: "ok", RawRequest: strings.Repeat("request", 512), RawResponse: strings.Repeat("response", 512),
	}); err != nil {
		t.Fatal(err)
	}
	findingID, err := store.AddFinding(task.ID, nodeID, "archive-vuln", "archive finding", pgdb.SeverityCritical, "summary", "evidence", "worker", []string{assetID})
	if err != nil {
		t.Fatal(err)
	}
	archive, err := store.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	s := newTaskArchiveTestServer(m)
	job := setTaskArchiveJobState(t, m, archive.ID, pgdb.Archiving)
	if err := s.archiveTask(job); err != nil {
		t.Fatalf("archive task: %v", err)
	}
	ready, err := store.GetTaskArchive(archive.ID)
	if err != nil || ready == nil {
		t.Fatalf("load ready archive: %v", err)
	}
	archivePath := taskArchivePath(m.dir, archive.ID, task.ID)
	if ready.State != pgdb.ArchiveReady || ready.FormatVersion != pgdb.TaskArchiveFormatVersion || ready.ArchivePath != archivePath {
		t.Fatalf("ready archive state=%q version=%d path=%q, want ready v4 %q", ready.State, ready.FormatVersion, ready.ArchivePath, archivePath)
	}
	entries := readTaskArchiveZip(t, archivePath)
	var manifest pgdb.TaskArchiveSnapshot
	if err := json.Unmarshal(entries["manifest.json"], &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.FormatVersion != pgdb.TaskArchiveFormatVersion {
		t.Fatalf("manifest format_version = %d, want %d", manifest.FormatVersion, pgdb.TaskArchiveFormatVersion)
	}
	for _, relative := range []string{
		pgdb.TaskArchiveLLMRecordsPath,
		"database/llm_usage.ndjson",
	} {
		if manifest.StreamedTables["llm_usage"] == "" && relative == "database/llm_usage.ndjson" {
			t.Fatalf("llm_usage is missing from streamed tables: %#v", manifest.StreamedTables)
		}
		content, ok := entries[relative]
		if !ok {
			t.Fatalf("archive package missing %s", relative)
		}
		var row map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(content), &row); err != nil {
			t.Fatalf("decode %s JSONL row: %v", relative, err)
		}
	}
	if _, err := os.Stat(workspaceFile); !os.IsNotExist(err) {
		t.Fatalf("workspace file remained hot after archive: %v", err)
	}
	var nodes int
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = {:exp}`).
		Bind(map[string]any{"exp": task.ExplorationID}).Row(&nodes); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 {
		t.Fatalf("exploration nodes remained hot after archive: %d", nodes)
	}

	if _, err := store.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	restoreJob := setTaskArchiveJobState(t, m, archive.ID, pgdb.Restoring)
	if err := s.restoreTaskArchive(restoreJob); err != nil {
		t.Fatalf("restore task archive: %v", err)
	}
	if remaining, err := store.GetTaskArchive(archive.ID); err != nil || remaining != nil {
		t.Fatalf("restored archive row=%+v err=%v, want deleted metadata", remaining, err)
	}
	if _, err := os.Stat(archivePath); !os.IsNotExist(err) {
		t.Fatalf("archive package was not consumed by restore: %v", err)
	}
	if restored, err := os.ReadFile(workspaceFile); err != nil || string(restored) != "v4 archive evidence" {
		t.Fatalf("restored workspace file=%q err=%v", restored, err)
	}
	live, err := store.GetTask(task.ID)
	if err != nil || live == nil || live.Name != "cold v4 task" || !live.Paused {
		t.Fatalf("restored task=%+v err=%v", live, err)
	}
	if finding, err := store.GetFinding(findingID); err != nil || finding == nil {
		t.Fatalf("restored finding=%+v err=%v", finding, err)
	}
	var usageCount, recordCount int
	_ = store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM llm_usage WHERE task_id = {:task}`).Bind(map[string]any{"task": task.ID}).Row(&usageCount)
	_ = store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM llm_records WHERE task_id = {:task}`).Bind(map[string]any{"task": task.ID}).Row(&recordCount)
	if usageCount != 1 || recordCount != 1 {
		t.Fatalf("restored llm_usage=%d llm_records=%d, want 1/1", usageCount, recordCount)
	}
	var restoredAssetTask string
	if err := store.NonconcurrentDB().NewQuery(`SELECT COALESCE((SELECT json_each.value FROM json_each(task_ids) WHERE json_each.value = {:task}), '') FROM assets WHERE id = {:id}`).
		Bind(map[string]any{"task": task.ID, "id": assetID}).Row(&restoredAssetTask); err != nil {
		t.Fatal(err)
	}
	if restoredAssetTask != task.ID {
		t.Fatalf("restored asset task link = %q, want %q", restoredAssetTask, task.ID)
	}
}

func TestTaskArchiveRejectsLegacyV3Archive(t *testing.T) {
	m := newTaskArchiveTestManager(t)
	store := m.pg
	task, err := store.CreateTaskWithOptions("legacy archive", "reject v1-v3", pgdb.TaskCreateOptions{Name: "legacy task"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := store.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimTaskArchiveJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	archivePath := taskArchivePath(m.dir, archive.ID, task.ID)
	snapshot, err := store.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteTaskArchive(archive.ID, snapshot, archivePath, "", 0, 0); err != nil {
		t.Fatal(err)
	}
	s := newTaskArchiveTestServer(m)
	for _, version := range []int{1, 2, 3} {
		payloadDir := t.TempDir()
		legacy := *snapshot
		legacy.FormatVersion = version
		path := filepath.Join(taskArchiveRoot(m.dir), fmt.Sprintf("legacy-v%d-%s.tar.zst", version, archive.ID))
		if err := os.MkdirAll(filepath.Dir(path), archiveDirMode); err != nil {
			t.Fatal(err)
		}
		_, _, checksum, err := writeTaskArchivePackage(path, payloadDir, &legacy)
		if err != nil {
			t.Fatalf("write legacy package v%d: %v", version, err)
		}
		if err := store.RunInTransaction(func(txApp core.App) error {
			record, err := txApp.FindRecordById("task_archives", archive.ID)
			if err != nil {
				return err
			}
			record.Set("state", pgdb.Restoring)
			record.Set("archive_path", path)
			record.Set("sha256", checksum)
			return txApp.Save(record)
		}); err != nil {
			t.Fatal(err)
		}
		job, err := store.GetTaskArchive(archive.ID)
		if err != nil || job == nil {
			t.Fatal(err)
		}
		if err := s.restoreTaskArchive(job); !errors.Is(err, pgdb.ErrTaskArchiveFormatMismatch) {
			t.Fatalf("restore legacy v%d archive error = %v, want ErrTaskArchiveFormatMismatch", version, err)
		}
		if live, err := store.GetTask(task.ID); err != nil || live != nil {
			t.Fatalf("legacy v%d restore mutated archived task: %+v, %v", version, live, err)
		}
		var nodes int
		if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = {:exp}`).
			Bind(map[string]any{"exp": task.ExplorationID}).Row(&nodes); err != nil {
			t.Fatal(err)
		}
		if nodes != 0 {
			t.Fatalf("legacy v%d restore mutated exploration nodes: %d", version, nodes)
		}
		stillArchived, err := store.GetTaskArchive(archive.ID)
		if err != nil || stillArchived == nil || stillArchived.State != pgdb.Restoring {
			t.Fatalf("legacy v%d restore changed archive record: %+v, %v", version, stillArchived, err)
		}
	}
}

func TestArchiveS3Lifecycle(t *testing.T) {
	m := newTaskArchiveTestManager(t)
	store := newFakeArchiveStore()
	m.archiveStore = store
	s := newTaskArchiveTestServer(m)
	task, err := m.CreateTask("s3 archive lifecycle", "verify storage round trip", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	workspaceFile := writeTaskArchiveWorkspaceFile(t, m.dir, task.ID, "s3 archive evidence")
	if err := m.pg.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := m.pg.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	job := setTaskArchiveJobState(t, m, archive.ID, pgdb.Archiving)
	if err := s.archiveTask(job); err != nil {
		t.Fatalf("archive task: %v", err)
	}
	ready, err := m.pg.GetTaskArchive(archive.ID)
	if err != nil || ready == nil {
		t.Fatalf("load ready archive: %v", err)
	}
	key := taskArchiveObjectKey(archive.ID, task.ID)
	if ready.State != pgdb.ArchiveReady || ready.ArchivePath != taskArchiveS3Reference(key) {
		t.Fatalf("ready archive state=%q path=%q, want ready and s3 reference", ready.State, ready.ArchivePath)
	}
	if !store.has(key) {
		t.Fatalf("archive object %q missing from store", key)
	}
	if _, err := os.Stat(taskArchivePath(m.dir, archive.ID, task.ID)); !os.IsNotExist(err) {
		t.Fatalf("local temporary archive package was not removed: %v", err)
	}
	if _, err := os.Stat(workspaceFile); !os.IsNotExist(err) {
		t.Fatalf("workspace file remained hot after archive: %v", err)
	}

	if _, err := m.pg.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	restoreJob := setTaskArchiveJobState(t, m, archive.ID, pgdb.Restoring)
	if err := s.restoreTaskArchive(restoreJob); err != nil {
		t.Fatalf("restore task archive: %v", err)
	}
	if remaining, err := m.pg.GetTaskArchive(archive.ID); err != nil || remaining != nil {
		t.Fatalf("restored archive row=%+v err=%v, want deleted metadata", remaining, err)
	}
	if store.has(key) {
		t.Fatalf("archive object %q was not consumed by restore", key)
	}
	if restored, err := os.ReadFile(workspaceFile); err != nil || string(restored) != "s3 archive evidence" {
		t.Fatalf("restored workspace file=%q err=%v", restored, err)
	}

	if err := m.pg.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	second, err := m.pg.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	secondJob := setTaskArchiveJobState(t, m, second.ID, pgdb.Archiving)
	if err := s.archiveTask(secondJob); err != nil {
		t.Fatalf("second archive task: %v", err)
	}
	secondKey := taskArchiveObjectKey(second.ID, task.ID)
	if !store.has(secondKey) {
		t.Fatalf("second archive object %q missing from store", secondKey)
	}
	if _, err := m.pg.QueueTaskArchiveDelete(second.ID); err != nil {
		t.Fatal(err)
	}
	deleteJob := setTaskArchiveJobState(t, m, second.ID, pgdb.Deleting)
	if err := s.deleteTaskArchive(deleteJob); err != nil {
		t.Fatalf("delete archived task: %v", err)
	}
	if store.has(secondKey) {
		t.Fatalf("archive object %q was not deleted", secondKey)
	}
	if remaining, err := m.pg.GetTaskArchive(second.ID); err != nil || remaining != nil {
		t.Fatalf("deleted archive row=%+v err=%v, want nil", remaining, err)
	}
}

func TestTaskArchiveAPIQueueListAndLimits(t *testing.T) {
	m := newTaskArchiveTestManager(t)
	task, err := m.CreateTask("archive api", "verify v4", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defaultAuthLimiter.reset()
	defaultSessionCache.clear()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	createPBUserRecord(t, m.pg, "alice", "alice@example.test", "correct-horse-battery")
	token := loginPBUser(t, s.Handler(), "alice", "correct-horse-battery")
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		s.Handler().ServeHTTP(recorder, req)
		return recorder
	}
	recorder := request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusConflict {
		t.Fatalf("running archive status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if err := m.pg.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	recorder = request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("archive queue status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var queued struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.ID == "" || queued.State != "archive_queued" {
		t.Fatalf("unexpected queue response: %+v", queued)
	}
	recorder = request(http.MethodGet, "/api/task-archives?page=1&size=10&q="+task.ID, "")
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), fmt.Sprintf(`"task_id":"%s"`, task.ID)) {
		t.Fatalf("archive list status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	ids := make([]string, 101)
	for index := range ids {
		ids[index] = fmt.Sprintf("task%011d", index+1)
	}
	body, _ := json.Marshal(map[string]any{"task_ids": ids})
	recorder = request(http.MethodPost, "/api/tasks/archive/batch", string(body))
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "100") {
		t.Fatalf("oversized batch status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}
