package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTaskCredentialVaultEncryptsAndBackfills(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("credential vault test", "verify the credential vault", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	created, err := d.CreateTaskCredential(task.ID, TaskCredentialInput{
		Label:    "Admin account",
		Username: "admin",
		Password: "s3cr3t-pass!",
		Role:     "administrator",
		Notes:    "created during setup",
		Source:   "operator",
	})
	if err != nil {
		t.Fatalf("CreateTaskCredential: %v", err)
	}
	if created.ID <= 0 || created.Source != "operator" {
		t.Fatalf("created credential = %+v", created)
	}

	var rawPassword string
	if err := d.QueryRow(`SELECT password_enc FROM task_credentials WHERE id=$1`, created.ID).Scan(&rawPassword); err != nil {
		t.Fatalf("read raw password_enc: %v", err)
	}
	if !strings.HasPrefix(rawPassword, encryptedPrefix) {
		t.Fatalf("password_enc is not encrypted: %q", rawPassword)
	}
	if strings.Contains(rawPassword, "s3cr3t-pass!") {
		t.Fatalf("password_enc leaks plaintext: %q", rawPassword)
	}

	credentials, err := d.ListTaskCredentials(task.ID)
	if err != nil {
		t.Fatalf("ListTaskCredentials: %v", err)
	}
	if len(credentials) != 1 {
		t.Fatalf("got %d credentials, want 1", len(credentials))
	}
	if credentials[0].Password != "s3cr3t-pass!" {
		t.Fatalf("decrypted password = %q", credentials[0].Password)
	}
	if credentials[0].Label != "Admin account" || credentials[0].Username != "admin" || credentials[0].Role != "administrator" || credentials[0].Notes != "created during setup" {
		t.Fatalf("credential fields = %+v", credentials[0])
	}

	var legacyID int64
	if err := d.QueryRow(`
INSERT INTO task_credentials(task_id, label, username, password_enc, source)
VALUES ($1, 'Legacy account', 'legacy', 'plain-legacy-password', 'agent')
RETURNING id`, task.ID).Scan(&legacyID); err != nil {
		t.Fatalf("insert legacy credential: %v", err)
	}
	ctx := context.Background()
	if err := d.BackfillSecrets(ctx); err != nil {
		t.Fatalf("BackfillSecrets: %v", err)
	}
	if err := d.BackfillSecrets(ctx); err != nil {
		t.Fatalf("second BackfillSecrets: %v", err)
	}
	var legacyRaw string
	if err := d.QueryRow(`SELECT password_enc FROM task_credentials WHERE id=$1`, legacyID).Scan(&legacyRaw); err != nil {
		t.Fatalf("read legacy password_enc: %v", err)
	}
	if !strings.HasPrefix(legacyRaw, encryptedPrefix) {
		t.Fatalf("legacy password was not sealed: %q", legacyRaw)
	}
	credentials, err = d.ListTaskCredentials(task.ID)
	if err != nil {
		t.Fatalf("ListTaskCredentials after backfill: %v", err)
	}
	if len(credentials) != 2 || credentials[1].Password != "plain-legacy-password" || credentials[1].Source != "agent" {
		t.Fatalf("credentials after backfill = %+v", credentials)
	}

	wrongBox := mustSecretBox(t, 0x22)
	wrongDB := &DB{DB: d.DB}
	wrongDB.setSecretBox(wrongBox)
	if err := wrongDB.BackfillSecrets(ctx); err == nil {
		t.Fatal("BackfillSecrets accepted task credentials sealed with another key")
	}

	deleted, err := d.DeleteTaskCredential(task.ID, created.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteTaskCredential = %v, %v", deleted, err)
	}
	deleted, err = d.DeleteTaskCredential(task.ID, created.ID)
	if err != nil || deleted {
		t.Fatalf("second DeleteTaskCredential = %v, %v", deleted, err)
	}

	if _, err := d.CreateTaskCredential(task.ID, TaskCredentialInput{Label: "", Username: "u", Password: "p"}); err == nil {
		t.Fatal("empty label was accepted")
	}
	if _, err := d.CreateTaskCredential(task.ID, TaskCredentialInput{Label: "l", Username: "u", Password: "p", Source: "other"}); err == nil {
		t.Fatal("invalid source was accepted")
	}
	if _, err := d.CreateTaskCredential(0, TaskCredentialInput{Label: "l", Username: "u", Password: "p"}); err == nil {
		t.Fatal("zero task id was accepted")
	}

	taskID := task.ID
	if err := d.DeleteTask(taskID); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	var remaining int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&remaining); err != nil {
		t.Fatalf("count credentials after cascade: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("task delete left %d credentials", remaining)
	}
}

func TestTaskCredentialExplorationStoreFacade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	task, err := d.CreateTask("facade credential test "+suffix, "verify the exploration store credential facade", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	created, err := store.AddTaskCredential(task.ID, TaskCredentialInput{Label: "Agent account", Username: "tester", Password: "agent-pass", Source: "agent"})
	if err != nil {
		t.Fatalf("AddTaskCredential: %v", err)
	}
	credentials, err := store.ListTaskCredentials(task.ID)
	if err != nil || len(credentials) != 1 || credentials[0].ID != created.ID || credentials[0].Password != "agent-pass" {
		t.Fatalf("ListTaskCredentials via store = %+v, %v", credentials, err)
	}
	deleted, err := store.DeleteTaskCredential(task.ID, created.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteTaskCredential via store = %v, %v", deleted, err)
	}
}
