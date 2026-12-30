package db

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestUsersSchemaAndCaseInsensitiveUsername(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	for _, table := range []string{"users", "user_identities", "user_sessions"} {
		var exists bool
		if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if !exists {
			t.Fatalf("table %s was not created by migration 0006", table)
		}
	}

	admin, err := d.EnsureAdminUser()
	if err != nil {
		t.Fatalf("EnsureAdminUser: %v", err)
	}
	if !strings.EqualFold(admin.Username, AdminUsername) || !admin.BreakGlass || admin.Source != "local" {
		t.Fatalf("seeded admin = %+v", admin)
	}
	byLower, err := d.GetUserByUsername("imtrex")
	if err != nil || byLower == nil || byLower.ID != admin.ID {
		t.Fatalf("case-insensitive admin lookup: user=%+v err=%v", byLower, err)
	}

	username := fmt.Sprintf("UserCase_%d", time.Now().UnixNano())
	created, err := d.CreateUser(username, "case@example.test", "hash-one")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM users WHERE id=$1`, created.ID) })
	if created.ID <= 0 || created.Username != username || created.PasswordVersion != 1 {
		t.Fatalf("created user = %+v", created)
	}
	if _, err := d.CreateUser(strings.ToUpper(username), "", "hash-two"); err == nil {
		t.Fatal("duplicate username differing only in case was accepted")
	}

	var identityID int64
	if err := d.QueryRow(`
INSERT INTO user_identities (user_id, provider, subject)
VALUES ($1, 'oidc', $2) RETURNING id`, created.ID, "subject-"+username).Scan(&identityID); err != nil {
		t.Fatalf("insert user identity: %v", err)
	}
	if _, err := d.Exec(`
INSERT INTO user_identities (user_id, provider, subject)
VALUES ($1, 'oidc', $2)`, created.ID, "subject-"+username); err == nil {
		t.Fatal("duplicate (provider, subject) identity was accepted")
	}
}

func TestUserSessionsRevokeAndPasswordChange(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	username := fmt.Sprintf("SessionUser_%d", time.Now().UnixNano())
	created, err := d.CreateUser(username, "", "hash-before")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM users WHERE id=$1`, created.ID) })

	now := time.Now().UTC()
	first, err := d.CreateSession(UserSession{
		UserID:     created.ID,
		AuthMethod: "password",
		IssuedAt:   now,
		ExpiresAt:  now.Add(time.Hour),
	})
	if err != nil || first.ID == uuid.Nil {
		t.Fatalf("CreateSession first = %+v, %v", first, err)
	}
	second, err := d.CreateSession(UserSession{
		UserID:     created.ID,
		AuthMethod: "password",
		IssuedAt:   now,
		ExpiresAt:  now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateSession second: %v", err)
	}

	session, user, err := d.GetSession(first.ID)
	if err != nil || session == nil || user == nil {
		t.Fatalf("GetSession = %+v, %+v, %v", session, user, err)
	}
	if session.UserID != created.ID || user.ID != created.ID || session.RevokedAt != nil {
		t.Fatalf("session/user = %+v / %+v", session, user)
	}

	if err := d.RevokeSession(first.ID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	session, _, err = d.GetSession(first.ID)
	if err != nil || session == nil || session.RevokedAt == nil {
		t.Fatalf("revoked session = %+v, %v", session, err)
	}

	changed, err := d.ChangeUserPassword(created.ID, "hash-after")
	if err != nil || changed == nil {
		t.Fatalf("ChangeUserPassword = %+v, %v", changed, err)
	}
	if changed.PasswordHash != "hash-after" || changed.PasswordVersion != created.PasswordVersion+1 {
		t.Fatalf("changed user = %+v", changed)
	}
	session, _, err = d.GetSession(second.ID)
	if err != nil || session == nil || session.RevokedAt == nil {
		t.Fatalf("session after password change = %+v, %v", session, err)
	}
}
