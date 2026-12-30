package server

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	pgdb "github.com/RabbITCybErSeC/IMTREX/db"
)

func TestFSRootOpenRegularReadOnlyRejectsSymlinkFifoAndTraversal(t *testing.T) {
	rootDir := t.TempDir()
	outsideDir := t.TempDir()
	secret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secret, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "ok.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(rootDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(rootDir, "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(rootDir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	file, info, err := OpenRegularReadOnly(root, "ok.txt")
	if err != nil {
		t.Fatalf("open regular file: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("info mode = %v, want regular", info.Mode())
	}
	_ = file.Close()

	for _, blocked := range []string{
		"", "../secret.txt", "/etc/passwd", "escape.txt", "escape-dir/secret.txt", "pipe", "a/../ok.txt",
	} {
		if file, _, err := OpenRegularReadOnly(root, blocked); err == nil {
			_ = file.Close()
			t.Errorf("OpenRegularReadOnly(%q) unexpectedly succeeded", blocked)
		}
	}
}

func TestFSRootCreateExclusiveRefusesOverwriteAndSymlink(t *testing.T) {
	rootDir := t.TempDir()
	outsideDir := t.TempDir()
	danglingTarget := filepath.Join(outsideDir, "dangling.txt")
	if err := os.Symlink(danglingTarget, filepath.Join(rootDir, "dangling.txt")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	file, err := CreateExclusive(root, "nested/dir/new.txt", 0o600)
	if err != nil {
		t.Fatalf("create exclusive: %v", err)
	}
	if _, err := file.WriteString("first"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateExclusive(root, "nested/dir/new.txt", 0o600); err == nil {
		t.Fatal("CreateExclusive overwrote an existing file")
	}
	if _, err := CreateExclusive(root, "dangling.txt", 0o600); err == nil {
		t.Fatal("CreateExclusive followed a dangling symlink")
	}
	if _, err := os.Lstat(danglingTarget); !os.IsNotExist(err) {
		t.Fatalf("dangling symlink target was created: %v", err)
	}
	if _, err := CreateExclusive(root, "../escape.txt", 0o600); err == nil {
		t.Fatal("CreateExclusive accepted traversal")
	}
}

func TestFSRootTightenTreePermissions(t *testing.T) {
	rootDir := t.TempDir()
	subDir := filepath.Join(rootDir, "transcripts")
	nestedDir := filepath.Join(subDir, "nested")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	topFile := filepath.Join(subDir, "exp1.jsonl")
	nestedFile := filepath.Join(nestedDir, "exp2.jsonl")
	for _, file := range []string{topFile, nestedFile} {
		if err := os.WriteFile(file, []byte("line"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := TightenTreePermissions(rootDir, "transcripts"); err != nil {
		t.Fatalf("tighten: %v", err)
	}
	for _, dir := range []string{subDir, nestedDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("dir %s mode = %o, want 700", dir, info.Mode().Perm())
		}
	}
	for _, file := range []string{topFile, nestedFile} {
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("file %s mode = %o, want 600", file, info.Mode().Perm())
		}
	}
	if err := TightenTreePermissions(rootDir, "missing"); err != nil {
		t.Fatalf("tighten missing subtree: %v", err)
	}
}

func TestFSRootTightenTreeRejectsSymlinkAndHardlink(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	symlinkRoot := t.TempDir()
	symlinkSub := filepath.Join(symlinkRoot, "transcripts")
	if err := os.MkdirAll(symlinkSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(symlinkSub, "link")); err != nil {
		t.Fatal(err)
	}
	if err := TightenTreePermissions(symlinkRoot, "transcripts"); err == nil {
		t.Fatal("TightenTreePermissions accepted a symlink")
	}
	info, err := os.Stat(outsideFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("outside target mode changed to %o", info.Mode().Perm())
	}

	hardlinkRoot := t.TempDir()
	hardlinkSub := filepath.Join(hardlinkRoot, "transcripts")
	if err := os.MkdirAll(hardlinkSub, 0o700); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(hardlinkRoot, "original.txt")
	if err := os.WriteFile(original, []byte("linked"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(original, filepath.Join(hardlinkSub, "linked.txt")); err != nil {
		t.Skipf("hardlinks unsupported: %v", err)
	}
	if err := TightenTreePermissions(hardlinkRoot, "transcripts"); err == nil {
		t.Fatal("TightenTreePermissions accepted a hardlinked file")
	}
}

func TestIsolationSelfTestTightensAndFailsClosed(t *testing.T) {
	t.Setenv(allowUnisolatedEnv, "")
	dataDir := t.TempDir()
	transcripts := filepath.Join(dataDir, "transcripts")
	if err := os.MkdirAll(transcripts, 0o755); err != nil {
		t.Fatal(err)
	}
	transcriptFile := filepath.Join(transcripts, "exp1.jsonl")
	if err := os.WriteFile(transcriptFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(transcripts, 0o755); err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	keyFile := filepath.Join(keyDir, jwtKeyFilename)
	if err := os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RunIsolationSelfTest(dataDir, keyDir); err != nil {
		t.Fatalf("isolation self-test failed for valid layout: %v", err)
	}
	dirInfo, err := os.Stat(transcripts)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("transcripts mode = %o, want 700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(transcriptFile)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Errorf("transcript mode = %o, want 600", fileInfo.Mode().Perm())
	}

	badKeyDir := t.TempDir()
	badKey := filepath.Join(badKeyDir, jwtKeyFilename)
	if err := os.WriteFile(badKey, []byte("0123456789abcdef0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badKey, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunIsolationSelfTest(t.TempDir(), badKeyDir); err == nil {
		t.Fatal("isolation self-test accepted a group-readable key file")
	}
	t.Setenv(allowUnisolatedEnv, "1")
	if err := RunIsolationSelfTest(t.TempDir(), badKeyDir); err != nil {
		t.Fatalf("IMTREX_ALLOW_UNISOLATED=1 did not bypass: %v", err)
	}

	t.Setenv(allowUnisolatedEnv, "")
	symlinkKeyDir := t.TempDir()
	if err := os.Symlink(badKey, filepath.Join(symlinkKeyDir, jwtKeyFilename)); err != nil {
		t.Fatal(err)
	}
	if err := RunIsolationSelfTest(t.TempDir(), symlinkKeyDir); err == nil {
		t.Fatal("isolation self-test accepted a symlinked key file")
	}
}

func TestKillSwitchDoesNotPanicForUnknownTask(t *testing.T) {
	if err := applyChildSubreaper(); err != nil {
		t.Logf("child subreaper unavailable: %v", err)
	}
	killTaskProcesses("999999999", t.TempDir())
	engine := &Engine{}
	engine.killTaskProcesses("999999999")
}

func TestWorkspaceRejectsProtectedAndSpecialPaths(t *testing.T) {
	workspaceDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspaceDir, "normal.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(workspaceDir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{m: &Manager{dir: workspaceDir}}
	for _, blocked := range []string{
		"traffic/_ca", "traffic/_ca/mitmproxy-ca.pem", "_index/index.sqlite", "_blobs/sha256/aa/blob.bin",
		"_delete_staging/x", "archives/tasks/task-1-1.tar.zst", "keys/jwt.key", "pipe",
	} {
		if _, ok := srv.wsResolve(blocked); ok {
			t.Errorf("wsResolve(%q) unexpectedly succeeded", blocked)
		}
	}
	if _, ok := srv.wsResolve("normal.txt"); !ok {
		t.Fatal("wsResolve(normal.txt) failed, want allowed")
	}
}

func TestArchivePackerSkipsFIFOAndRejectsJournalEscape(t *testing.T) {
	dataDir := t.TempDir()
	payloadDir := filepath.Join(dataDir, "payload")
	if err := os.MkdirAll(filepath.Join(payloadDir, "files"), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payloadDir, "files", "keep.txt"), []byte("keep"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(payloadDir, "files", "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	archivePath := filepath.Join(dataDir, "archive.tar.zst")
	_, _, checksum, err := writeTaskArchivePackage(archivePath, payloadDir, snapshot)
	if err != nil {
		t.Fatalf("archive packing with FIFO failed: %v", err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatalf("archive extraction failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(extracted, "files", "keep.txt")); err != nil || string(got) != "keep" {
		t.Fatalf("extracted keep.txt = %q, err=%v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(extracted, "files", "pipe")); !os.IsNotExist(err) {
		t.Fatalf("FIFO entry should have been skipped: %v", err)
	}

	outside := t.TempDir()
	stageJournal := archiveStageJournal{
		ArchiveID: 1, TaskID: "42",
		Moves: []archiveFileMove{{Source: filepath.Join(outside, "secret.txt"), Relative: "files/tasks/42"}},
	}
	if err := validateArchiveStageJournal(dataDir, stageJournal); err == nil {
		t.Fatal("validateArchiveStageJournal accepted outside source")
	}
	restoreJournal := archiveRestoreJournal{
		ArchiveID: 1, TaskID: 42,
		Moves: []restoredArchivePath{{Source: filepath.Join(extracted, "files", "keep.txt"), Destination: filepath.Join(outside, "keep.txt")}},
	}
	if err := validateArchiveRestoreJournal(dataDir, extracted, restoreJournal); err == nil {
		t.Fatal("validateArchiveRestoreJournal accepted outside destination")
	}
}
