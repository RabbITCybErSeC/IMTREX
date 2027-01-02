package main

import (
	"archive/zip"
	"bytes"
	"context"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
)

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

func TestRotateSecretsFlagConflicts(t *testing.T) {
	original := flag.CommandLine
	defer func() { flag.CommandLine = original }()

	parse := func(args ...string) []string {
		flags := flag.NewFlagSet("test", flag.ContinueOnError)
		flags.Bool("rotate-secrets", false, "")
		flags.String("pb-data", "", "")
		flags.String("addr", "", "")
		flags.String("proxy", "", "")
		if err := flags.Parse(args); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		flag.CommandLine = flags
		return rotateSecretsFlagConflicts()
	}
	if conflicts := parse("-rotate-secrets", "-pb-data", "/tmp/pb_data"); len(conflicts) != 0 {
		t.Fatalf("conflicts with -pb-data = %v, want none", conflicts)
	}
	if conflicts := parse("-rotate-secrets", "-addr", "127.0.0.1:9999"); len(conflicts) != 1 || conflicts[0] != "-addr" {
		t.Fatalf("conflicts with -addr = %v, want [-addr]", conflicts)
	}
}

func TestCLILiveAdminCommandsAndOfflineReset(t *testing.T) {
	pbDir, err := os.MkdirTemp("", "imtrex-cli-pb-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pbDir) })
	keyDir, err := os.MkdirTemp("", "imtrex-cli-key-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(keyDir) })
	t.Setenv("IMTREX_PB_DATA_DIR", pbDir)
	t.Setenv("IMTREX_SECRET_KEY", "")
	t.Setenv("IMTREX_SECRET_KEY_FILE", filepath.Join(keyDir, "secret.key"))
	t.Setenv("IMTREX_NEW_PASSWORD", "")
	t.Setenv("IMTREX_PB_SUPERUSER_PASSWORD", "")

	store, err := db.Open(pbDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	users, err := store.FindCachedCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	operator := core.NewRecord(users)
	operator.Set("username", "operator")
	operator.Set("password", "old-password-123")
	operator.Set("source", "local")
	operator.Set("break_glass", true)
	if err := store.Save(operator); err != nil {
		t.Fatalf("save break-glass user: %v", err)
	}
	oldTokenKey := operator.TokenKey()

	var revokedUsers []string
	store.SetUserRevocationHook(func(userID string) { revokedUsers = append(revokedUsers, userID) })

	run := func(args []string, stdin string) (int, string) {
		var stdout, stderr bytes.Buffer
		handled, code := dispatchSubcommand(args, strings.NewReader(stdin), &stdout, &stderr)
		if !handled {
			t.Fatalf("command %v was not handled", args)
		}
		return code, stdout.String() + stderr.String()
	}

	t.Setenv("IMTREX_NEW_PASSWORD", "new-password-456")
	if code, output := run([]string{"reset-password", "-pb-data", pbDir}, ""); code != 0 {
		t.Fatalf("reset-password exit=%d output=%s", code, output)
	}
	operator, err = store.FindRecordById("users", operator.Id)
	if err != nil {
		t.Fatal(err)
	}
	if !operator.ValidatePassword("new-password-456") || operator.TokenKey() == oldTokenKey {
		t.Fatal("live reset-password did not update the password hash and tokenKey")
	}
	if len(revokedUsers) == 0 || revokedUsers[len(revokedUsers)-1] != operator.Id {
		t.Fatalf("reset-password revocation hook calls = %v, want user %s", revokedUsers, operator.Id)
	}

	var backupOutput bytes.Buffer
	stderr := bytes.Buffer{}
	handled, code := dispatchSubcommand([]string{"backup", "--out", "-", "-pb-data", pbDir}, strings.NewReader(""), &backupOutput, &stderr)
	if !handled || code != 0 {
		t.Fatalf("live backup handled=%v exit=%d stderr=%s", handled, code, stderr.String())
	}
	if _, err := zip.NewReader(bytes.NewReader(backupOutput.Bytes()), int64(backupOutput.Len())); err != nil {
		t.Fatalf("live backup output is not a valid zip: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(pbDir, core.LocalBackupsDirName))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("transient backup archive was not deleted: %v", entries)
	}

	t.Setenv("IMTREX_NEW_PASSWORD", "alice-password-123")
	if code, output := run([]string{"user", "create", "--username", "alice", "-pb-data", pbDir}, ""); code != 0 {
		t.Fatalf("user create exit=%d output=%s", code, output)
	}
	alice, err := store.FindFirstRecordByData("users", "username", "alice")
	if err != nil {
		t.Fatalf("load created user: %v", err)
	}
	if !alice.ValidatePassword("alice-password-123") || alice.GetBool("break_glass") {
		t.Fatal("created user password or break_glass flag is wrong")
	}
	aliceTokenKey := alice.TokenKey()
	t.Setenv("IMTREX_NEW_PASSWORD", "")
	if code, output := run([]string{"user", "disable", "--username", "alice", "-pb-data", pbDir}, ""); code != 0 {
		t.Fatalf("user disable exit=%d output=%s", code, output)
	}
	alice, err = store.FindRecordById("users", alice.Id)
	if err != nil {
		t.Fatal(err)
	}
	if alice.GetString("disabled_at") == "" || alice.TokenKey() == aliceTokenKey {
		t.Fatal("user disable did not set disabled_at and rotate tokenKey")
	}
	if len(revokedUsers) == 0 || revokedUsers[len(revokedUsers)-1] != alice.Id {
		t.Fatalf("disable revocation hook calls = %v, want user %s", revokedUsers, alice.Id)
	}
	if code, output := run([]string{"user", "enable", "--username", "alice", "-pb-data", pbDir}, ""); code != 0 {
		t.Fatalf("user enable exit=%d output=%s", code, output)
	}
	alice, err = store.FindRecordById("users", alice.Id)
	if err != nil {
		t.Fatal(err)
	}
	if alice.GetString("disabled_at") != "" {
		t.Fatal("user enable did not clear disabled_at")
	}

	t.Setenv("IMTREX_PB_SUPERUSER_PASSWORD", "super-password-123")
	if code, output := run([]string{"superuser", "upsert", "--email", "admin@example.test", "-pb-data", pbDir}, ""); code != 0 {
		t.Fatalf("superuser upsert exit=%d output=%s", code, output)
	}
	superuser, err := store.FindFirstRecordByData(core.CollectionNameSuperusers, "email", "admin@example.test")
	if err != nil {
		t.Fatalf("load superuser: %v", err)
	}
	if !superuser.ValidatePassword("super-password-123") {
		t.Fatal("superuser upsert password mismatch")
	}
	t.Setenv("IMTREX_PB_SUPERUSER_PASSWORD", "super-password-456")
	if code, output := run([]string{"superuser", "upsert", "--email", "admin@example.test", "-pb-data", pbDir}, ""); code != 0 {
		t.Fatalf("second superuser upsert exit=%d output=%s", code, output)
	}
	superuser, err = store.FindRecordById(core.CollectionNameSuperusers, superuser.Id)
	if err != nil {
		t.Fatal(err)
	}
	if !superuser.ValidatePassword("super-password-456") {
		t.Fatal("superuser update did not replace the password")
	}

	shortErr := bytes.Buffer{}
	t.Setenv("IMTREX_NEW_PASSWORD", "short")
	handled, code = dispatchSubcommand([]string{"user", "create", "--username", "bob", "-pb-data", pbDir}, strings.NewReader(""), io.Discard, &shortErr)
	if !handled || code == 0 {
		t.Fatalf("short password create handled=%v exit=%d, want failure", handled, code)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("close live store: %v", err)
	}
	t.Setenv("IMTREX_NEW_PASSWORD", "offline-password-789")
	if code, output := run([]string{"reset-password", "--username", "alice", "-pb-data", pbDir}, ""); code != 0 {
		t.Fatalf("offline reset-password exit=%d output=%s", code, output)
	}
	reopened, err := db.Open(pbDir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer reopened.Close()
	alice, err = reopened.FindRecordById("users", alice.Id)
	if err != nil {
		t.Fatal(err)
	}
	if !alice.ValidatePassword("offline-password-789") {
		t.Fatal("offline reset-password did not update the password")
	}
	offlineOutPath := filepath.Join(t.TempDir(), "offline-backup.zip")
	if code, output := run([]string{"backup", "--out", offlineOutPath, "-pb-data", pbDir}, ""); code != 0 {
		t.Fatalf("offline backup exit=%d output=%s", code, output)
	}
	offlineBytes, err := os.ReadFile(offlineOutPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zip.NewReader(bytes.NewReader(offlineBytes), int64(len(offlineBytes))); err != nil {
		t.Fatalf("offline backup is not a valid zip: %v", err)
	}
	entries, err = os.ReadDir(filepath.Join(pbDir, core.LocalBackupsDirName))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("offline transient backup archive was not deleted: %v", entries)
	}
}
