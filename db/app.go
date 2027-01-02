package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"

	_ "github.com/RabbITCybErSeC/IMTREX/db/migrations"
)

// Open validates pbDataDir, takes .imtrex.lock, boots PocketBase, and starts
// the cron runner, WAL monitor, and local admin socket.
func Open(pbDataDir string) (*Store, error) {
	return openStore(pbDataDir, defaultCronInterval)
}

func openStore(pbDataDir string, cronInterval time.Duration) (*Store, error) {
	dataDir, err := validateDataDir(pbDataDir)
	if err != nil {
		return nil, err
	}
	lock, err := lockDataDir(filepath.Join(dataDir, lockFileName))
	if err != nil {
		return nil, err
	}
	store := &Store{
		dataDir:           dataDir,
		lock:              lock,
		logger:            log.Printf,
		sleep:             time.Sleep,
		walInterval:       defaultWALCheckInterval,
		walThreshold:      walWarnThresholdBytes,
		adminHandlers:     make(map[AdminOperation]AdminHandler),
		cronInterval:      cronInterval,
		logFlushInterval:  defaultLogFlushInterval,
		logBatchSize:      defaultLogBatchSize,
		logRetentionLimit: defaultLogRetentionLimit,
	}
	store.adminAllowedUID.Store(currentUserID())
	if err := store.bootstrap(); err != nil {
		_ = store.Close()
		return nil, err
	}
	if err := registerDefaultAdminHandlers(store); err != nil {
		_ = store.Close()
		return nil, err
	}
	if err := store.startAdminSocket(); err != nil {
		_ = store.Close()
		return nil, err
	}
	store.startWALMonitor()
	return store, nil
}

func OpenTest(t testing.TB) *Store {
	t.Helper()
	// t.TempDir includes the test name and can exceed the 104-byte Unix socket limit.
	dataDir, err := os.MkdirTemp("", "imtrex-pb-")
	if err != nil {
		t.Fatalf("create test pb_data directory: %v", err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		_ = os.RemoveAll(dataDir)
		t.Fatalf("restrict test pb_data directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dataDir) })
	// Short-lived tests do not need minute-boundary cron ticks; delaying the
	// PocketBase ticker avoids a start/stop race in the cron package on close.
	store, err := openStore(dataDir, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("open pbstore: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close pbstore: %v", err)
		}
	})
	return store
}

func AdminSocketPath(pbDataDir string) string {
	return filepath.Join(pbDataDir, adminSocketFileName)
}

func validateDataDir(pbDataDir string) (string, error) {
	dataDir := filepath.Clean(strings.TrimSpace(pbDataDir))
	if dataDir == "" || dataDir == "." {
		return "", fmt.Errorf("%w: path is empty", ErrUnsafeDataDir)
	}
	if _, err := os.Lstat(dataDir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return "", fmt.Errorf("create pb_data directory %s: %w", dataDir, err)
		}
	} else if err != nil {
		return "", fmt.Errorf("inspect pb_data directory %s: %w", dataDir, err)
	}
	info, err := os.Lstat(dataDir)
	if err != nil {
		return "", fmt.Errorf("inspect pb_data directory %s: %w", dataDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s is a symlink", ErrUnsafeDataDir, dataDir)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: %s is not a directory", ErrUnsafeDataDir, dataDir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("%w: %s is group or world writable (%04o)", ErrUnsafeDataDir, dataDir, info.Mode().Perm())
	}
	return dataDir, nil
}

func (store *Store) bootstrap() error {
	store.App = core.NewBaseApp(core.BaseAppConfig{
		DataDir:   store.dataDir,
		DBConnect: secureDBConnect,
	})
	if store.cronInterval > 0 {
		store.App.Cron().SetInterval(store.cronInterval)
	}
	if err := loadStoreSecretBox(store); err != nil {
		return fmt.Errorf("load secret key: %w", err)
	}
	store.App.OnModelCreate(core.LogsTableName).BindFunc(sanitizeLogModel)
	store.App.OnBackupCreate().BindFunc(func(event *core.BackupEvent) error {
		event.Exclude = append(event.Exclude, adminSocketFileName)
		return event.Next()
	})
	registerSequenceHooks(store.App)
	registerDefaultHooks(store.App)
	registerModelHooks(store)
	registerRequestHooks(store)
	if err := store.App.Bootstrap(); err != nil {
		return fmt.Errorf("bootstrap pocketbase: %w", err)
	}
	if err := store.App.RunAppMigrations(); err != nil {
		return fmt.Errorf("run app migrations: %w", err)
	}
	if err := store.tightenDatabaseModes(); err != nil {
		return err
	}
	if err := configureAuditLogs(store.App); err != nil {
		return err
	}
	if err := store.verifySecretKey(); err != nil {
		return err
	}
	if err := Seed(store.App); err != nil {
		return fmt.Errorf("seed builtins: %w", err)
	}
	var probe int
	if err := store.App.NonconcurrentDB().NewQuery("SELECT 1").Row(&probe); err != nil {
		return fmt.Errorf("ping pocketbase database: %w", err)
	}
	store.App.Cron().Start()
	return nil
}

func configureAuditLogs(app core.App) error {
	settings := app.Settings()
	if settings.Logs.MaxDays == auditLogRetentionDays && !settings.Logs.LogIP && !settings.Logs.LogAuthId {
		return nil
	}
	settings.Logs.MaxDays = auditLogRetentionDays
	settings.Logs.LogIP = false
	settings.Logs.LogAuthId = false
	if err := app.Save(settings); err != nil {
		return fmt.Errorf("configure audit log retention: %w", err)
	}
	return nil
}

func sanitizeLogModel(event *core.ModelEvent) error {
	logRecord, ok := event.Model.(*core.Log)
	if ok && logRecord != nil {
		logRecord.Message = stripLoggedQuery(logRecord.Message)
		if logRecord.Data != nil {
			delete(logRecord.Data, "authId")
			delete(logRecord.Data, "userIP")
			delete(logRecord.Data, "remoteIP")
			delete(logRecord.Data, "headers")
			for _, key := range []string{"url", "referer"} {
				if value, ok := logRecord.Data[key].(string); ok {
					logRecord.Data[key] = stripLoggedQuery(value)
				}
			}
		}
	}
	return event.Next()
}

func stripLoggedQuery(value string) string {
	for _, marker := range []string{"?", "#"} {
		index := strings.Index(value, marker)
		if index < 0 {
			continue
		}
		end := index + len(marker)
		for end < len(value) && !strings.ContainsRune(" \t\r\n\"'", rune(value[end])) {
			end++
		}
		value = value[:index] + value[end:]
	}
	return value
}

// secureDBConnect pre-creates SQLite files with owner-only permissions because
// PocketBase opens them without an explicit file mode.
func secureDBConnect(dbPath string) (*dbx.DB, error) {
	file, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return core.DefaultDBConnect(dbPath)
}

func (store *Store) tightenDatabaseModes() error {
	for _, name := range []string{dataDBFileName, auxiliaryDBFileName} {
		basePath := filepath.Join(store.dataDir, name)
		for _, path := range []string{basePath, basePath + "-wal", basePath + "-shm"} {
			if err := os.Chmod(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("restrict database file mode %s: %w", path, err)
			}
		}
	}
	return nil
}

func openLockFile(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrUnsafeDataDir, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect lock file %s: %w", path, err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, fmt.Errorf("restrict lock file %s: %w", path, err)
	}
	return file, nil
}

// Close stops the admin socket and WAL monitor, runs PocketBase terminate
// hooks, resets bootstrap state, and releases the process lock.
func (store *Store) Close() error {
	store.closeOnce.Do(func() {
		var errs []error
		runCloseHooks(store)
		if err := store.closeAdminSocket(); err != nil {
			errs = append(errs, err)
		}
		store.stopWALMonitor()
		store.stopLogFlusher()
		if store.App != nil {
			event := &core.TerminateEvent{App: store.App}
			if err := store.App.OnTerminate().Trigger(event, func(e *core.TerminateEvent) error {
				return e.App.ResetBootstrapState()
			}); err != nil {
				errs = append(errs, err)
			}
		}
		if store.lock != nil {
			if err := store.lock.release(); err != nil {
				errs = append(errs, err)
			}
		}
		store.closeErr = errors.Join(errs...)
	})
	return store.closeErr
}

// RetryBusy retries transient SQLite busy errors up to three times with
// bounded backoff, logging each retry with a cumulative counter.
func (store *Store) RetryBusy(operation string, action func() error) error {
	err := action()
	for attempt, delay := range defaultBusyRetryDelays {
		if err == nil || !isBusyError(err) {
			return err
		}
		total := store.busyRetries.Add(1)
		store.logMessage("[db] busy retry op=%s attempt=%d delay=%s total=%d error=%v", operation, attempt+1, delay, total, err)
		store.sleepFor(delay)
		err = action()
	}
	return err
}

func (store *Store) BusyRetryCount() int64 {
	return store.busyRetries.Load()
}

func isBusyError(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "database is locked") ||
		strings.Contains(message, "table is locked") ||
		strings.Contains(message, "SQLITE_BUSY")
}

func (store *Store) sleepFor(delay time.Duration) {
	if store.sleep != nil {
		store.sleep(delay)
		return
	}
	time.Sleep(delay)
}

func (store *Store) withTransaction(operation string, action func(txApp core.App) error) error {
	return store.RetryBusy(operation, func() error {
		return store.RunInTransaction(action)
	})
}

func createRecord(app core.App, collectionName string, fields map[string]any) (*core.Record, error) {
	collection, err := app.FindCollectionByNameOrId(collectionName)
	if err != nil {
		return nil, fmt.Errorf("find collection %s: %w", collectionName, err)
	}
	record := core.NewRecord(collection)
	for name, value := range fields {
		record.Set(name, value)
	}
	if err := app.Save(record); err != nil {
		return nil, fmt.Errorf("save %s: %w", collectionName, err)
	}
	return record, nil
}

func formatPBTime(value time.Time) string {
	return value.UTC().Format(pbDateLayout)
}

func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}

func (store *Store) logMessage(format string, args ...any) {
	if store.logger != nil {
		store.logger(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (store *Store) startWALMonitor() {
	interval := store.walInterval
	if interval <= 0 {
		interval = defaultWALCheckInterval
	}
	stop := make(chan struct{})
	store.walStop = stop
	store.walWait.Add(1)
	go func() {
		defer store.walWait.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				store.checkWALSize()
			}
		}
	}()
}

func (store *Store) stopWALMonitor() {
	if store.walStop == nil {
		return
	}
	close(store.walStop)
	store.walWait.Wait()
	store.walStop = nil
}

func (store *Store) checkWALSize() {
	walPath := filepath.Join(store.dataDir, dataDBFileName+"-wal")
	info, err := os.Stat(walPath)
	if err != nil {
		return
	}
	threshold := store.walThreshold
	if threshold <= 0 {
		threshold = walWarnThresholdBytes
	}
	if info.Size() > threshold {
		store.logMessage("[db] WAL growth warning path=%s size=%d threshold=%d", walPath, info.Size(), threshold)
	}
}

func isAllowedAdminOperation(operation AdminOperation) bool {
	switch operation {
	case AdminBackup, AdminResetPassword, AdminSuperuserUpsert, AdminUserCreate, AdminUserDisable, AdminUserEnable:
		return true
	default:
		return false
	}
}

func (store *Store) registerAdminHandler(operation AdminOperation, handler AdminHandler) error {
	if !isAllowedAdminOperation(operation) {
		return ErrAdminOperationDenied
	}
	store.adminHandlersMutex.Lock()
	defer store.adminHandlersMutex.Unlock()
	if store.adminHandlers == nil {
		store.adminHandlers = make(map[AdminOperation]AdminHandler)
	}
	store.adminHandlers[operation] = handler
	return nil
}

func (store *Store) dispatchAdminRequest(request AdminRequest) AdminResponse {
	if !isAllowedAdminOperation(request.Operation) {
		return AdminResponse{Error: ErrAdminOperationDenied.Error()}
	}
	store.adminHandlersMutex.RLock()
	handler := store.adminHandlers[request.Operation]
	store.adminHandlersMutex.RUnlock()
	if handler == nil {
		return AdminResponse{Error: ErrAdminUnavailable.Error()}
	}
	response, err := handler(request)
	if err != nil {
		return AdminResponse{Error: err.Error()}
	}
	return response
}

func writeAdminResponse(writer io.Writer, response AdminResponse) {
	encoded, err := json.Marshal(response)
	if err != nil {
		return
	}
	_, _ = writer.Write(append(encoded, '\n'))
}

func (store *Store) Ping(ctx context.Context) error {
	if store == nil || store.App == nil {
		return errors.New("pocketbase store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var probe int
	return store.App.NonconcurrentDB().NewQuery("SELECT 1").Row(&probe)
}
