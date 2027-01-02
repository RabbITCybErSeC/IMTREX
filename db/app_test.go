package db

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func tempDataDir(t *testing.T) string {
	t.Helper()
	// t.TempDir includes the test name and can exceed the 104-byte Unix socket limit.
	dir, err := os.MkdirTemp("", "imtrex-pb-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestOpen(t *testing.T) {
	dir := tempDataDir(t)
	store, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%q) error: %v", dir, err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close() error: %v", err)
		}
	})

	if got := store.DataDir(); got != dir {
		t.Fatalf("DataDir() = %q, want %q", got, dir)
	}
	if _, err := store.FindCollectionByNameOrId("_superusers"); err != nil {
		t.Fatalf("system migrations did not create _superusers: %v", err)
	}

	var journalMode string
	if err := store.NonconcurrentDB().NewQuery("PRAGMA journal_mode").Row(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}
	checks := []struct {
		pragma string
		want   int
	}{
		{"busy_timeout", 10000},
		{"synchronous", 1},
		{"foreign_keys", 1},
	}
	for _, check := range checks {
		var got int
		if err := store.NonconcurrentDB().NewQuery("PRAGMA " + check.pragma).Row(&got); err != nil {
			t.Fatalf("query PRAGMA %s: %v", check.pragma, err)
		}
		if got != check.want {
			t.Fatalf("PRAGMA %s = %d, want %d", check.pragma, got, check.want)
		}
	}

	for _, path := range []string{
		filepath.Join(dir, dataDBFileName),
		filepath.Join(dir, auxiliaryDBFileName),
		filepath.Join(dir, lockFileName),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %04o, want 0600", path, info.Mode().Perm())
		}
	}
}

func TestOpenRejectsUnsafeDataDir(t *testing.T) {
	if _, err := Open(""); !errors.Is(err, ErrUnsafeDataDir) {
		t.Fatalf("Open(empty) error = %v, want ErrUnsafeDataDir", err)
	}

	root := t.TempDir()
	target := filepath.Join(root, "real")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); !errors.Is(err, ErrUnsafeDataDir) || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("Open(symlink) error = %v, want symlink rejection", err)
	}

	writable := filepath.Join(root, "writable")
	if err := os.Mkdir(writable, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o775); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(writable, 0o700) })
	if _, err := Open(writable); !errors.Is(err, ErrUnsafeDataDir) {
		t.Fatalf("Open(group-writable) error = %v, want ErrUnsafeDataDir", err)
	}
}

func TestOpenCreatesMissingDataDir(t *testing.T) {
	dir := filepath.Join(tempDataDir(t), "pb_data")
	store, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(missing dir) error: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close() error: %v", err)
		}
	})
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat created dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("created dir mode = %04o, want 0700", info.Mode().Perm())
	}
}

func TestLock(t *testing.T) {
	dir := tempDataDir(t)
	first, err := Open(dir)
	if err != nil {
		t.Fatalf("first Open error: %v", err)
	}
	t.Cleanup(func() { _ = first.Close() })

	dataPath := filepath.Join(dir, dataDBFileName)
	before, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatalf("read data.db before second Open: %v", err)
	}
	socketPath := AdminSocketPath(dir)
	if _, err := os.Lstat(socketPath); err != nil {
		t.Fatalf("admin socket missing before second Open: %v", err)
	}

	second, err := Open(dir)
	if err == nil {
		_ = second.Close()
		t.Fatal("second Open succeeded while lock was held")
	}
	if !errors.Is(err, ErrAlreadyLocked) || !strings.Contains(err.Error(), lockFileName) {
		t.Fatalf("second Open error = %v, want ErrAlreadyLocked naming %s", err, lockFileName)
	}
	after, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatalf("read data.db after second Open: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("second Open modified data.db while lock was held")
	}
	if _, err := os.Lstat(socketPath); err != nil {
		t.Fatalf("second Open removed active admin socket: %v", err)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("first Close error: %v", err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after Close error: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("reopened Close error: %v", err)
	}
}

func TestBusyRetry(t *testing.T) {
	busyError := errors.New("database is locked (5) (SQLITE_BUSY)")

	var logs []string
	var sleeps []time.Duration
	store := &Store{
		logger: func(format string, args ...any) {
			logs = append(logs, fmt.Sprintf(format, args...))
		},
		sleep: func(delay time.Duration) {
			sleeps = append(sleeps, delay)
		},
	}
	attempts := 0
	err := store.RetryBusy("write-asset", func() error {
		attempts++
		if attempts <= 2 {
			return busyError
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RetryBusy recovered error: %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	if store.BusyRetryCount() != 2 {
		t.Fatalf("BusyRetryCount() = %d, want 2", store.BusyRetryCount())
	}
	wantDelays := []time.Duration{25 * time.Millisecond, 75 * time.Millisecond}
	if len(sleeps) != len(wantDelays) || sleeps[0] != wantDelays[0] || sleeps[1] != wantDelays[1] {
		t.Fatalf("sleeps = %v, want %v", sleeps, wantDelays)
	}
	if len(logs) != 2 {
		t.Fatalf("retry logs = %v, want 2 entries", logs)
	}
	for index, line := range logs {
		for _, fragment := range []string{"[db] busy retry", "op=write-asset", "attempt=" + strconv.Itoa(index+1), "total=" + strconv.Itoa(index+1)} {
			if !strings.Contains(line, fragment) {
				t.Fatalf("log[%d] = %q, missing %q", index, line, fragment)
			}
		}
	}

	var exhaustedDelays []time.Duration
	exhausted := &Store{
		logger: func(string, ...any) {},
		sleep:  func(delay time.Duration) { exhaustedDelays = append(exhaustedDelays, delay) },
	}
	attempts = 0
	err = exhausted.RetryBusy("write-asset", func() error {
		attempts++
		return busyError
	})
	if !errors.Is(err, busyError) {
		t.Fatalf("exhausted RetryBusy error = %v, want busy error", err)
	}
	if attempts != 4 {
		t.Fatalf("exhausted attempts = %d, want 4", attempts)
	}
	wantExhausted := []time.Duration{25 * time.Millisecond, 75 * time.Millisecond, 200 * time.Millisecond}
	if len(exhaustedDelays) != len(wantExhausted) {
		t.Fatalf("exhausted sleeps = %v, want %v", exhaustedDelays, wantExhausted)
	}
	for index, want := range wantExhausted {
		if exhaustedDelays[index] != want {
			t.Fatalf("exhausted sleeps[%d] = %s, want %s", index, exhaustedDelays[index], want)
		}
	}
	if exhausted.BusyRetryCount() != 3 {
		t.Fatalf("exhausted BusyRetryCount() = %d, want 3", exhausted.BusyRetryCount())
	}

	nonBusy := errors.New("constraint failed")
	logged := false
	other := &Store{
		logger: func(string, ...any) { logged = true },
		sleep:  func(time.Duration) { t.Fatal("non-busy error must not sleep") },
	}
	attempts = 0
	err = other.RetryBusy("write-asset", func() error {
		attempts++
		return nonBusy
	})
	if !errors.Is(err, nonBusy) || attempts != 1 || logged || other.BusyRetryCount() != 0 {
		t.Fatalf("non-busy retry: err=%v attempts=%d logged=%v count=%d", err, attempts, logged, other.BusyRetryCount())
	}
}

func TestWALMonitor(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, dataDBFileName+"-wal")
	file, err := os.Create(walPath)
	if err != nil {
		t.Fatalf("create WAL: %v", err)
	}
	size := int64(walWarnThresholdBytes) + 1
	if err := file.Truncate(size); err != nil {
		file.Close()
		t.Fatalf("truncate WAL: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close WAL: %v", err)
	}

	logLines := make(chan string, 64)
	store := &Store{
		dataDir:      dir,
		logger:       func(format string, args ...any) { logLines <- fmt.Sprintf(format, args...) },
		walInterval:  10 * time.Millisecond,
		walThreshold: int64(walWarnThresholdBytes),
	}
	store.startWALMonitor()
	var warning string
	select {
	case warning = <-logLines:
	case <-time.After(2 * time.Second):
		store.stopWALMonitor()
		t.Fatal("timed out waiting for WAL warning")
	}
	store.stopWALMonitor()
	for {
		select {
		case <-logLines:
			continue
		default:
		}
		break
	}
	for _, fragment := range []string{"[db]", walPath, strconv.FormatInt(size, 10)} {
		if !strings.Contains(warning, fragment) {
			t.Fatalf("WAL warning = %q, missing %q", warning, fragment)
		}
	}

	if err := os.Truncate(walPath, 1024); err != nil {
		t.Fatalf("truncate WAL below threshold: %v", err)
	}
	store.checkWALSize()
	select {
	case extra := <-logLines:
		t.Fatalf("unexpected WAL warning below threshold: %s", extra)
	default:
	}

	missing := &Store{
		dataDir:      t.TempDir(),
		logger:       func(format string, args ...any) { logLines <- fmt.Sprintf(format, args...) },
		walThreshold: int64(walWarnThresholdBytes),
	}
	missing.checkWALSize()
	select {
	case extra := <-logLines:
		t.Fatalf("unexpected WAL warning without WAL file: %s", extra)
	default:
	}
}
