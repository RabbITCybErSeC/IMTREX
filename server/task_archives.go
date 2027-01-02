package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/archivestore"
	pgdb "github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/traffic"
)

const (
	taskArchivePollInterval = 2 * time.Second
	taskArchiveS3Scheme     = "s3://"
)

type archiveBatchItem struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Queued  bool   `json:"queued"`
	Error   string `json:"error,omitempty"`
	Archive string `json:"archive_id,omitempty"`
}

func (s *Server) startTaskArchiveWorker() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.recoverTaskArchiveStartup(); err != nil {
		log.Printf("[task-archive] worker disabled because startup recovery is incomplete: %v", err)
		return
	}
	s.archiveWG.Add(1)
	go func() {
		defer s.archiveWG.Done()
		ticker := time.NewTicker(taskArchivePollInterval)
		defer ticker.Stop()
		for {
			if err := s.runOneTaskArchiveJob(); err != nil {
				log.Printf("[task-archive] worker: %v", err)
			}
			select {
			case <-s.ctx.Done():
				return
			case <-s.archiveWake:
			case <-ticker.C:
			}
		}
	}()
	s.notifyTaskArchiveWorker()
}

func (s *Server) recoverTaskArchiveStartup() error {
	if err := s.m.pg.RecoverTaskArchiveJobs(); err != nil {
		log.Printf("[task-archive] recover jobs: %v", err)
	}
	var recoveryErrors []error
	if err := recoverTaskArchiveStages(s.m.dir, s.m.pg); err != nil {
		log.Printf("[task-archive] recover file staging: %v", err)
		recoveryErrors = append(recoveryErrors, err)
	}
	if err := recoverTaskArchiveRestoreStages(s.m.dir, s.m.pg); err != nil {
		log.Printf("[task-archive] recover restore staging: %v", err)
		recoveryErrors = append(recoveryErrors, err)
	}
	if err := recoverTaskArchiveDeletePackages(s.m.dir, s.m.pg); err != nil {
		log.Printf("[task-archive] recover delete packages: %v", err)
		recoveryErrors = append(recoveryErrors, err)
	}
	if err := reconcileInterruptedTaskArchiveObjects(s.m.pg, s.m.archiveStore); err != nil {
		log.Printf("[task-archive] recover S3 objects: %v", err)
		recoveryErrors = append(recoveryErrors, err)
	}
	return errors.Join(recoveryErrors...)
}

func reconcileInterruptedTaskArchiveObjects(pg *pgdb.DB, store archivestore.Store) error {
	if store == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var failures []error
	for page := 1; ; page++ {
		archives, err := pg.ListTaskArchives("", pgdb.ArchiveFailed, page, 100)
		if err != nil {
			return err
		}
		for _, archive := range archives.Items {
			key := taskArchiveObjectKey(archive.ID, archive.TaskID)
			if err := store.Delete(ctx, key); err != nil {
				failures = append(failures, fmt.Errorf("archive %s: %w", archive.ID, err))
			}
		}
		if page*100 >= archives.Total {
			break
		}
	}
	return errors.Join(failures...)
}

func (s *Server) notifyTaskArchiveWorker() {
	if s == nil || s.archiveWake == nil {
		return
	}
	select {
	case s.archiveWake <- struct{}{}:
	default:
	}
}

func (s *Server) runOneTaskArchiveJob() error {
	job, err := s.m.pg.ClaimTaskArchiveJob(s.ctx)
	if err != nil || job == nil {
		return err
	}
	var runErr error
	switch job.State {
	case pgdb.Archiving:
		runErr = s.archiveTask(job)
	case pgdb.Restoring:
		runErr = s.restoreTaskArchive(job)
	case pgdb.Deleting:
		runErr = s.deleteTaskArchive(job)
	default:
		runErr = fmt.Errorf("unknown claimed archive state %q", job.State)
	}
	if runErr != nil {
		if failErr := s.m.pg.FailTaskArchiveJob(job.ID, job.State, runErr); failErr != nil {
			return errors.Join(runErr, failErr)
		}
		return fmt.Errorf("archive job %s (%s): %w", job.ID, job.State, runErr)
	}
	// Drain another queued item without waiting for the periodic poll.
	s.notifyTaskArchiveWorker()
	return nil
}

func (s *Server) archiveTask(job *pgdb.TaskArchive) (runErr error) {
	taskID := job.TaskID
	if !s.beginTaskDelete(taskID) {
		return errors.New("the task is already being archived or deleted")
	}
	committed := false
	defer func() {
		if !committed {
			s.abortTaskDelete(taskID)
		}
	}()
	s.cancelTaskChat(taskID, agent.AbortTaskDeleted)
	drainCtx, cancel := context.WithTimeout(s.ctx, taskDeleteDrainTimeout)
	defer cancel()
	if err := s.waitTaskQuiescent(drainCtx, taskID); err != nil {
		return errors.New("the task still has running agents; pause it and retry the archive")
	}
	if err := s.drainTaskSideQuestions(drainCtx, taskID); err != nil {
		return err
	}
	task, err := s.m.pg.GetTask(job.TaskID)
	if err != nil {
		return err
	}
	if task == nil {
		return pgdb.ErrTaskArchiveNotFound
	}
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "stage_files", 10)
	fileStage, err := stageTaskArchiveFiles(s.m.dir, job.ID, taskID, task.ExplorationID)
	if err != nil {
		return err
	}
	defer func() {
		if !committed {
			runErr = errors.Join(runErr, fileStage.rollback())
		}
	}()
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "snapshot_database", 20)
	snapshot, err := s.m.pg.SnapshotTaskArchiveToDirectory(job.TaskID, fileStage.payload)
	if err != nil {
		return err
	}
	if snapshot.ExplorationID != task.ExplorationID {
		return errors.New("the task's exploration record changed while the archive snapshot was being taken")
	}
	if s.m.traffic != nil && len(snapshot.Hosts) > 0 {
		_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "snapshot_traffic", 38)
		trafficCount, err := s.m.traffic.ExportHosts(snapshot.Hosts, filepath.Join(fileStage.payload, "traffic"))
		if err != nil {
			return err
		}
		snapshot.DataCounts["traffic"] = trafficCount
	}
	archivePath := taskArchivePath(s.m.dir, job.ID, taskID)
	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshotsFromDirectory(snapshot, fileStage.payload)
	if err != nil {
		return err
	}
	if err = s.evidenceStore().CopySnapshots(s.ctx, evidenceSnapshots, filepath.Join(fileStage.payload, "evidence")); err != nil {
		return err
	}
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "compress", 50)
	originalSize, compressedSize, checksum, err := writeTaskArchivePackage(archivePath, fileStage.payload, snapshot)
	if err != nil {
		return err
	}
	removePackage := true
	defer func() {
		if removePackage {
			_ = os.Remove(archivePath)
		}
	}()
	archiveReference := archivePath
	if store := s.m.archiveStore; store != nil {
		key := taskArchiveObjectKey(job.ID, job.TaskID)
		defer func() {
			if committed {
				return
			}
			deleteCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := store.Delete(deleteCtx, key); err != nil {
				log.Printf("[task-archive] cleanup uploaded package for archive %s: %v", job.ID, err)
			}
		}()
		file, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		info, statErr := file.Stat()
		if statErr == nil {
			statErr = store.Put(s.ctx, key, file, info.Size())
		}
		closeErr := file.Close()
		if err := errors.Join(statErr, closeErr); err != nil {
			return fmt.Errorf("upload task archive package: %w", err)
		}
		archiveReference = taskArchiveS3Reference(key)
	}
	var trafficStage *traffic.HostDeleteStage
	if s.m.traffic != nil && len(snapshot.ExclusiveHosts) > 0 {
		_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "compact_traffic", 68)
		trafficStage, err = s.m.traffic.StageDeleteHostsExactForArchive(snapshot.ExclusiveHosts, job.ID, job.TaskID)
		if err != nil {
			return err
		}
		defer func() {
			if !committed {
				runErr = errors.Join(runErr, trafficStage.Rollback())
			}
		}()
	}
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "compact_database", 78)
	if err := s.m.pg.CompleteTaskArchive(job.ID, snapshot, archiveReference, checksum, originalSize, compressedSize); err != nil {
		return err
	}
	committed = true
	if s.m.archiveStore == nil {
		removePackage = false
	}
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			warning := "the archive completed, but cleaning up the exclusively owned traffic from hot storage failed (the archive package can still be restored): " + err.Error()
			log.Printf("[task-archive] task %s: %s", taskID, warning)
			_ = s.m.pg.AppendTaskArchiveWarning(job.ID, warning)
		}
	}
	if err := fileStage.commit(); err != nil {
		warning := "the archive completed, but cleaning up the staging directory failed: " + err.Error()
		log.Printf("[task-archive] task %s: %s", taskID, warning)
		_ = s.m.pg.AppendTaskArchiveWarning(job.ID, warning)
	}
	s.engine.StopTask(taskID)
	s.taskAgentMu.Lock()
	delete(s.taskAgents, taskID)
	s.taskAgentMu.Unlock()
	s.m.forgetTask(taskID)
	return nil
}

func (s *Server) restoreTaskArchive(job *pgdb.TaskArchive) (runErr error) {
	s3Key, isS3, locateErr := parseTaskArchiveS3Reference(job.ArchivePath)
	if locateErr != nil {
		return locateErr
	}
	if isS3 {
		if s.m.archiveStore == nil {
			return errors.New("the archive package is stored in S3 but S3 archive storage is not configured")
		}
	} else if err := validateArchivePath(s.m.dir, job.ArchivePath); err != nil {
		return err
	}
	// A prior attempt may have committed PostgreSQL and files, then failed only
	// while consuming the package. Finish that cleanup without replaying rows.
	if restored, err := s.m.pg.IsTaskArchiveRestored(job.ID); err != nil {
		return err
	} else if restored {
		if err := s.removeTaskArchivePackage(s.ctx, job.ArchivePath); err != nil {
			return err
		}
		if err := s.m.pg.CompleteTaskArchiveRestore(job.ID); err != nil {
			return err
		}
		s.loadRestoredTask(job.TaskID)
		return nil
	}
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "verify_package", 10)
	restoreParent := filepath.Join(taskArchiveRoot(s.m.dir), ".restore")
	if err := os.MkdirAll(restoreParent, archiveDirMode); err != nil {
		return err
	}
	extracted, err := os.MkdirTemp(restoreParent, fmt.Sprintf("%s-", job.ID))
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(extracted) }()
	packagePath := job.ArchivePath
	if isS3 {
		downloadedPath, cleanup, downloadErr := downloadTaskArchiveFromStore(s.ctx, s.m.archiveStore, s3Key, restoreParent, job.ID)
		if downloadErr != nil {
			return downloadErr
		}
		defer cleanup()
		packagePath = downloadedPath
	}
	if err := extractTaskArchivePackage(packagePath, job.SHA256, extracted); err != nil {
		return err
	}
	manifestRaw, err := os.ReadFile(filepath.Join(extracted, "manifest.json"))
	if err != nil {
		return err
	}
	var snapshot pgdb.TaskArchiveSnapshot
	if err := json.Unmarshal(manifestRaw, &snapshot); err != nil {
		return err
	}
	if snapshot.TaskID != job.TaskID || snapshot.FormatVersion != pgdb.TaskArchiveFormatVersion || !pgdb.IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return pgdb.ErrTaskArchiveFormatMismatch
	}
	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshotsFromDirectory(&snapshot, extracted)
	if err != nil {
		return err
	}
	return s.evidenceStore().WithInstalledSnapshots(s.ctx, evidenceSnapshots, filepath.Join(extracted, "evidence"), func() error {
		return s.restoreTaskArchivePayload(job, &snapshot, extracted)
	})
}

func (s *Server) restoreTaskArchivePayload(job *pgdb.TaskArchive, snapshot *pgdb.TaskArchiveSnapshot, extracted string) (runErr error) {
	var err error
	if s.m.traffic != nil {
		_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "restore_traffic", 35)
		if _, err := s.m.traffic.ImportArchive(filepath.Join(extracted, "traffic")); err != nil {
			return err
		}
	}
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "restore_files", 55)
	files, err := installTaskArchiveFiles(s.m.dir, extracted, job.TaskID, job.ID)
	if err != nil {
		return err
	}
	databaseRestored := false
	defer func() {
		if !databaseRestored {
			runErr = errors.Join(runErr, files.rollback())
		}
	}()
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "restore_database", 70)
	warnings, err := s.m.pg.RestoreTaskArchiveFromDirectory(job.ID, snapshot, job.RemainingTimeoutSeconds, extracted)
	if err != nil {
		return err
	}
	for _, warning := range warnings {
		log.Printf("[task-archive] restored task %s with warning: %s", job.TaskID, warning)
	}
	if len(warnings) > 0 {
		if _, err := s.m.pg.Exploration(snapshot.ExplorationID).AppendActivity(pgdb.Activity{
			Worker: "system", Kind: "system", Summary: "the task was restored, but some links were degraded", Detail: strings.Join(warnings, "\n"),
		}); err != nil {
			log.Printf("[task-archive] persist restore warnings for task %s: %v", job.TaskID, err)
		}
	}
	databaseRestored = true
	if err := files.commit(); err != nil {
		return err
	}
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "consume_package", 95)
	if err := s.removeTaskArchivePackage(s.ctx, job.ArchivePath); err != nil {
		return err
	}
	if err := s.m.pg.CompleteTaskArchiveRestore(job.ID); err != nil {
		return err
	}
	s.loadRestoredTask(job.TaskID)
	return nil
}

func (s *Server) loadRestoredTask(taskID string) {
	id := taskID
	var restored *Task
	for _, task := range s.m.LoadExisting() {
		if task.ID == id {
			restored = task
			break
		}
	}
	if restored == nil {
		if task, ok := s.m.Task(id); ok {
			restored = task
		}
	}
	if restored == nil {
		return
	}
	lifecycle := restored.lifecycleSnapshot()
	if lifecycle.Paused {
		s.engine.Pause(id, agent.AbortPausedOnReload)
	}
	if !isTerminalStatus(lifecycle.Status) {
		s.engine.startDeadlineCoordinator(s.ctx, restored)
	}
}

func (s *Server) deleteTaskArchive(job *pgdb.TaskArchive) error {
	s3Key, isS3, locateErr := parseTaskArchiveS3Reference(job.ArchivePath)
	if locateErr != nil {
		return locateErr
	}
	if isS3 {
		if s.m.archiveStore == nil {
			return errors.New("the archive package is stored in S3 but S3 archive storage is not configured")
		}
		_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "stage_package_delete", 35)
		if err := s.m.archiveStore.Delete(s.ctx, s3Key); err != nil {
			return fmt.Errorf("delete S3 archive package: %w", err)
		}
		_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "delete_metadata", 70)
		return s.m.pg.DeleteTaskArchiveStub(job.ID)
	}
	if err := validateArchivePath(s.m.dir, job.ArchivePath); err != nil {
		return err
	}
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "stage_package_delete", 35)
	staged, moved, err := stageTaskArchivePackageDelete(job.ArchivePath, job.ID)
	if err != nil {
		return err
	}
	_ = s.m.pg.UpdateTaskArchiveProgress(job.ID, "delete_metadata", 70)
	if err := s.m.pg.DeleteTaskArchiveStub(job.ID); err != nil {
		if moved {
			_ = os.Rename(staged, job.ArchivePath)
		}
		return err
	}
	if moved {
		if err := os.Remove(staged); err != nil && !os.IsNotExist(err) {
			log.Printf("[task-archive] archived task %s metadata deleted; stale package cleanup failed: %v", job.TaskID, err)
		}
	}
	return nil
}

func taskArchiveObjectKey(archiveID, taskID string) string {
	return fmt.Sprintf("task-%s-%s.tar.zst", taskID, archiveID)
}

func taskArchiveS3Reference(key string) string {
	return taskArchiveS3Scheme + key
}

func parseTaskArchiveS3Reference(reference string) (key string, isS3 bool, err error) {
	if !strings.HasPrefix(reference, taskArchiveS3Scheme) {
		return reference, false, nil
	}
	key = strings.TrimPrefix(reference, taskArchiveS3Scheme)
	if strings.TrimSpace(key) == "" {
		return "", true, fmt.Errorf("invalid S3 archive reference %q", reference)
	}
	for _, segment := range strings.Split(key, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.Contains(segment, "\\") {
			return "", true, fmt.Errorf("invalid S3 archive reference %q", reference)
		}
	}
	return key, true, nil
}

func downloadTaskArchiveFromStore(ctx context.Context, store archivestore.Store, key, restoreParent string, archiveID string) (string, func(), error) {
	directory, err := os.MkdirTemp(restoreParent, fmt.Sprintf("%s-package-", archiveID))
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(directory) }
	reader, err := store.Get(ctx, key)
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("download task archive package: %w", err)
	}
	packagePath := filepath.Join(directory, "package.tar.zst")
	file, err := os.OpenFile(packagePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, archiveFileMode)
	if err != nil {
		_ = reader.Close()
		cleanup()
		return "", nil, err
	}
	_, copyErr := io.Copy(file, reader)
	readerCloseErr := reader.Close()
	fileCloseErr := file.Close()
	if err := errors.Join(copyErr, readerCloseErr, fileCloseErr); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("download task archive package: %w", err)
	}
	return packagePath, cleanup, nil
}

func (s *Server) removeTaskArchivePackage(ctx context.Context, archivePath string) error {
	key, isS3, err := parseTaskArchiveS3Reference(archivePath)
	if err != nil {
		return err
	}
	if isS3 {
		if s.m.archiveStore == nil {
			return errors.New("the archive package is stored in S3 but S3 archive storage is not configured")
		}
		if err := s.m.archiveStore.Delete(ctx, key); err != nil {
			return fmt.Errorf("delete S3 archive package: %w", err)
		}
		return nil
	}
	if err := os.Remove(archivePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func validateArchivePath(dataDir, candidate string) error {
	if strings.TrimSpace(candidate) == "" {
		return errors.New("the archive package path is empty")
	}
	root, err := filepath.Abs(taskArchiveRoot(dataDir))
	if err != nil {
		return err
	}
	path, err := filepath.Abs(candidate)
	if err != nil {
		return err
	}
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("the archive package path is outside the managed directory")
	}
	return nil
}

func normalizeArchiveIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, errors.New("archive_ids must not be empty")
	}
	if len(ids) > 100 {
		return nil, errors.New("at most 100 archives can be processed at once")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" {
			return nil, fmt.Errorf("archive id %s is invalid", id)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *Server) orderLiveTaskArchiveBatch(ids []string) []string {
	sources := map[string][]string{}
	for _, id := range ids {
		if task, ok := s.m.Task(id); ok {
			for _, sourceID := range task.lifecycleSnapshot().SourceTaskIDs {
				sources[id] = append(sources[id], sourceID)
			}
		}
	}
	return topoTaskIDs(ids, sources, false)
}

func (s *Server) orderColdTaskArchiveBatch(ids []string, restore bool) []string {
	taskToArchive := map[string]string{}
	sources := map[string][]string{}
	var taskIDs []string
	for _, id := range ids {
		archive, err := s.m.pg.GetTaskArchive(id)
		if err != nil || archive == nil {
			continue
		}
		taskID := archive.TaskID
		taskToArchive[taskID] = id
		taskIDs = append(taskIDs, taskID)
		for _, sourceID := range archive.SourceTaskIDs {
			sources[taskID] = append(sources[taskID], sourceID)
		}
	}
	orderedTasks := topoTaskIDs(taskIDs, sources, restore)
	ordered := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, taskID := range orderedTasks {
		id := taskToArchive[taskID]
		ordered = append(ordered, id)
		seen[id] = true
	}
	for _, id := range ids {
		if !seen[id] {
			ordered = append(ordered, id)
		}
	}
	return ordered
}

// topoTaskIDs orders source->dependent for restore and dependent->source for
// archive/delete. Cycles are impossible at creation, but stable fallback keeps a
// damaged database operable.
func topoTaskIDs(ids []string, sources map[string][]string, restore bool) []string {
	set := map[string]bool{}
	for _, id := range ids {
		set[id] = true
	}
	adjacency := map[string][]string{}
	indegree := map[string]int{}
	for id := range set {
		indegree[id] = 0
	}
	for dependent, sourceIDs := range sources {
		for _, source := range sourceIDs {
			if !set[dependent] || !set[source] {
				continue
			}
			from, to := dependent, source
			if restore {
				from, to = source, dependent
			}
			adjacency[from] = append(adjacency[from], to)
			indegree[to]++
		}
	}
	queue := []string{}
	for _, id := range ids {
		if indegree[id] == 0 {
			queue = append(queue, id)
		}
	}
	ordered := make([]string, 0, len(ids))
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		ordered = append(ordered, id)
		for _, next := range adjacency[id] {
			indegree[next]--
			if indegree[next] == 0 {
				queue = append(queue, next)
			}
		}
	}
	if len(ordered) != len(ids) {
		seen := map[string]bool{}
		for _, id := range ordered {
			seen[id] = true
		}
		for _, id := range ids {
			if !seen[id] {
				ordered = append(ordered, id)
			}
		}
	}
	return ordered
}
