package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/archivestore"
	pgdb "github.com/RabbITCybErSeC/IMTREX/db"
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

func setTaskArchiveJobState(t *testing.T, m *Manager, archiveID int64, state string) *pgdb.TaskArchive {
	t.Helper()
	if _, err := m.pg.Exec(`UPDATE task_archives SET state=$2,phase='starting',progress=1,error='' WHERE id=$1`, archiveID, state); err != nil {
		t.Fatal(err)
	}
	job, err := m.pg.GetTaskArchive(archiveID)
	if err != nil || job == nil {
		t.Fatalf("load archive job %d: %v", archiveID, err)
	}
	return job
}

func cleanupTaskArchiveTestTask(t *testing.T, m *Manager, taskID int64) {
	t.Helper()
	_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
	_ = m.pg.DeleteTask(taskID)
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

func TestTaskArchiveAPIQueueListAndLimits(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("archive api", "verify 202", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = m.pg.DeleteTask(taskID)
	}()

	// Start with an already-cancelled context so the background archive worker
	// exits before these route-contract assertions enqueue work.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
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
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	recorder = request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("archive queue status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var queued struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.ID <= 0 || queued.State != "archive_queued" {
		t.Fatalf("unexpected queue response: %+v", queued)
	}

	recorder = request(http.MethodGet, "/api/task-archives?page=1&size=10&q="+task.ID, "")
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), fmt.Sprintf(`"task_id":%d`, taskID)) {
		t.Fatalf("archive list status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	ids := make([]string, 101)
	for index := range ids {
		ids[index] = strconv.Itoa(index + 1)
	}
	body, _ := json.Marshal(map[string]any{"task_ids": ids})
	recorder = request(http.MethodPost, "/api/tasks/archive/batch", string(body))
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "100") {
		t.Fatalf("oversized batch status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestArchiveS3Lifecycle(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	store := newFakeArchiveStore()
	m.archiveStore = store
	s := newTaskArchiveTestServer(m)

	task, err := m.CreateTask("s3 archive lifecycle", "verify storage round trip", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupTaskArchiveTestTask(t, m, taskID)
	workspaceFile := writeTaskArchiveWorkspaceFile(t, m.dir, task.ID, "s3 archive evidence")
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := m.pg.QueueTaskArchive(taskID)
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
	key := taskArchiveObjectKey(archive.ID, taskID)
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

	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	second, err := m.pg.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	secondJob := setTaskArchiveJobState(t, m, second.ID, pgdb.Archiving)
	if err := s.archiveTask(secondJob); err != nil {
		t.Fatalf("second archive task: %v", err)
	}
	secondKey := taskArchiveObjectKey(second.ID, taskID)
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

func TestArchiveStartupRecoveryReconcilesInterruptedJobs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	store := newFakeArchiveStore()
	m.archiveStore = store
	s := newTaskArchiveTestServer(m)

	interruptedTask, err := m.CreateTask("interrupted archive", "recover safely", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	interruptedID, err := strconv.ParseInt(interruptedTask.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupTaskArchiveTestTask(t, m, interruptedID)
	if err := m.pg.SetPaused(interruptedID, true); err != nil {
		t.Fatal(err)
	}
	interruptedArchive, err := m.pg.QueueTaskArchive(interruptedID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE task_archives SET state=$2,phase='snapshot_database',progress=40 WHERE id=$1`, interruptedArchive.ID, pgdb.Archiving); err != nil {
		t.Fatal(err)
	}
	orphanKey := taskArchiveObjectKey(interruptedArchive.ID, interruptedID)
	if err := store.Put(context.Background(), orphanKey, bytes.NewReader([]byte("orphan upload")), int64(len("orphan upload"))); err != nil {
		t.Fatal(err)
	}
	if err := s.recoverTaskArchiveStartup(); err != nil {
		t.Fatalf("startup recovery: %v", err)
	}
	recovered, err := m.pg.GetTaskArchive(interruptedArchive.ID)
	if err != nil || recovered == nil {
		t.Fatalf("load recovered archive: %v", err)
	}
	if recovered.State != pgdb.ArchiveFailed || recovered.Phase != "interrupted" || recovered.Error == "" {
		t.Fatalf("recovered interrupted archive state=%q phase=%q error=%q, want archive_failed/interrupted", recovered.State, recovered.Phase, recovered.Error)
	}
	if store.has(orphanKey) {
		t.Fatalf("orphan S3 object %q survived startup recovery", orphanKey)
	}

	restoreTask, err := m.CreateTask("interrupted restore", "resume restore", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	restoreTaskID, err := strconv.ParseInt(restoreTask.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupTaskArchiveTestTask(t, m, restoreTaskID)
	restoreWorkspaceFile := writeTaskArchiveWorkspaceFile(t, m.dir, restoreTask.ID, "resume restore evidence")
	if err := m.pg.SetPaused(restoreTaskID, true); err != nil {
		t.Fatal(err)
	}
	restoreArchive, err := m.pg.QueueTaskArchive(restoreTaskID)
	if err != nil {
		t.Fatal(err)
	}
	archiveJob := setTaskArchiveJobState(t, m, restoreArchive.ID, pgdb.Archiving)
	if err := s.archiveTask(archiveJob); err != nil {
		t.Fatalf("archive task before interrupted restore: %v", err)
	}
	restoreKey := taskArchiveObjectKey(restoreArchive.ID, restoreTaskID)
	if !store.has(restoreKey) {
		t.Fatalf("archive object %q missing before interrupted restore", restoreKey)
	}
	if _, err := m.pg.QueueTaskArchiveRestore(restoreArchive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE task_archives SET state=$2,phase='restore_database',progress=65 WHERE id=$1`, restoreArchive.ID, pgdb.Restoring); err != nil {
		t.Fatal(err)
	}
	staleDownloadDir := filepath.Join(taskArchiveRoot(m.dir), ".restore", fmt.Sprintf("%d-package-stale", restoreArchive.ID))
	if err := os.MkdirAll(staleDownloadDir, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDownloadDir, "package.tar.zst"), []byte("partial download"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := s.recoverTaskArchiveStartup(); err != nil {
		t.Fatalf("second startup recovery: %v", err)
	}
	if _, err := os.Stat(staleDownloadDir); !os.IsNotExist(err) {
		t.Fatalf("stale S3 download directory survived startup recovery: %v", err)
	}
	recoveredRestore, err := m.pg.GetTaskArchive(restoreArchive.ID)
	if err != nil || recoveredRestore == nil {
		t.Fatalf("load recovered restore: %v", err)
	}
	if recoveredRestore.State != pgdb.RestoreQueued {
		t.Fatalf("recovered restore state=%q, want restore_queued", recoveredRestore.State)
	}
	if !store.has(restoreKey) {
		t.Fatalf("S3 object %q was lost during startup recovery", restoreKey)
	}
	resumeJob := setTaskArchiveJobState(t, m, restoreArchive.ID, pgdb.Restoring)
	if err := s.restoreTaskArchive(resumeJob); err != nil {
		t.Fatalf("resume interrupted restore: %v", err)
	}
	if restored, err := os.ReadFile(restoreWorkspaceFile); err != nil || string(restored) != "resume restore evidence" {
		t.Fatalf("resumed workspace file=%q err=%v", restored, err)
	}
	if store.has(restoreKey) {
		t.Fatalf("resume consumed archive object %q still exists", restoreKey)
	}
}

func TestArchiveLocalDefaultWhenS3Unset(t *testing.T) {
	dsn, _, err := pgdb.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Setenv("IMTREX_CONFIG", filepath.Join(t.TempDir(), "missing-config.json"))
	t.Setenv("IMTREX_PG_DSN", dsn)
	t.Setenv("IMTREX_ARCHIVE_S3_BUCKET", "")
	t.Setenv("IMTREX_ARCHIVE_S3_REGION", "")
	t.Setenv("IMTREX_ARCHIVE_S3_ENDPOINT", "")
	t.Setenv("IMTREX_ARCHIVE_S3_PREFIX", "")
	t.Setenv("IMTREX_ARCHIVE_S3_ACCESS_KEY", "")
	t.Setenv("IMTREX_ARCHIVE_S3_SECRET_KEY", "")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	if m.archiveStore != nil {
		t.Fatal("S3 archive store was enabled while IMTREX_ARCHIVE_S3_BUCKET is unset")
	}
	s := newTaskArchiveTestServer(m)
	task, err := m.CreateTask("local archive default", "keep local disk storage", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupTaskArchiveTestTask(t, m, taskID)
	workspaceFile := writeTaskArchiveWorkspaceFile(t, m.dir, task.ID, "local archive evidence")
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := m.pg.QueueTaskArchive(taskID)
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
	localPath := taskArchivePath(m.dir, archive.ID, task.ID)
	if ready.State != pgdb.ArchiveReady || ready.ArchivePath != localPath {
		t.Fatalf("ready archive state=%q path=%q, want ready and local path %q", ready.State, ready.ArchivePath, localPath)
	}
	if info, err := os.Stat(localPath); err != nil || info.Size() == 0 {
		t.Fatalf("local archive package missing or empty: info=%v err=%v", info, err)
	}
	if _, err := m.pg.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	restoreJob := setTaskArchiveJobState(t, m, archive.ID, pgdb.Restoring)
	if err := s.restoreTaskArchive(restoreJob); err != nil {
		t.Fatalf("restore local task archive: %v", err)
	}
	if restored, err := os.ReadFile(workspaceFile); err != nil || string(restored) != "local archive evidence" {
		t.Fatalf("restored workspace file=%q err=%v", restored, err)
	}
	if _, err := os.Stat(localPath); !os.IsNotExist(err) {
		t.Fatalf("local archive package was not consumed by restore: %v", err)
	}
}
