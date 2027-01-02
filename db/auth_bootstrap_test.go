package db

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/dbutils"
)

func TestAuthBootstrapMigration(t *testing.T) {
	store := OpenTest(t)

	users, err := store.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	if users.Type != core.CollectionTypeAuth {
		t.Fatalf("users type = %q, want auth", users.Type)
	}
	if users.AuthRule == nil || *users.AuthRule != "disabled_at = ''" {
		t.Fatalf("users AuthRule = %v, want disabled_at = ''", users.AuthRule)
	}
	if users.ListRule == nil || *users.ListRule != "id = @request.auth.id" {
		t.Fatalf("users ListRule = %v, want owner rule", users.ListRule)
	}
	if users.ViewRule == nil || *users.ViewRule != "id = @request.auth.id" {
		t.Fatalf("users ViewRule = %v, want owner rule", users.ViewRule)
	}
	if users.CreateRule != nil || users.UpdateRule != nil || users.DeleteRule != nil || users.ManageRule != nil {
		t.Fatalf("users write rules must be null: create=%v update=%v delete=%v manage=%v",
			users.CreateRule, users.UpdateRule, users.DeleteRule, users.ManageRule)
	}
	if !users.PasswordAuth.Enabled || !slices.Equal(users.PasswordAuth.IdentityFields, []string{"username"}) {
		t.Fatalf("PasswordAuth = %+v, want username identity", users.PasswordAuth)
	}
	if users.OAuth2.Enabled || users.OTP.Enabled || users.MFA.Enabled || users.AuthAlert.Enabled {
		t.Fatalf("unused auth flows must be disabled: oauth2=%v otp=%v mfa=%v alert=%v",
			users.OAuth2.Enabled, users.OTP.Enabled, users.MFA.Enabled, users.AuthAlert.Enabled)
	}

	emailField, ok := users.Fields.GetByName("email").(*core.EmailField)
	if !ok || emailField == nil {
		t.Fatal("users.email field missing or wrong type")
	}
	if emailField.Required {
		t.Fatal("users.email must be optional")
	}
	passwordField, ok := users.Fields.GetByName("password").(*core.PasswordField)
	if !ok || passwordField == nil {
		t.Fatal("users.password field missing or wrong type")
	}
	if passwordField.Min != 12 || passwordField.Max != 72 {
		t.Fatalf("password constraints = [%d,%d], want [12,72]", passwordField.Min, passwordField.Max)
	}
	for _, name := range []string{"username", "source", "break_glass", "disabled_at"} {
		if users.Fields.GetByName(name) == nil {
			t.Fatalf("users.%s field missing", name)
		}
	}

	var hasEmailUnique, hasUsernameNoCase bool
	for _, rawIndex := range users.Indexes {
		index := dbutils.ParseIndex(rawIndex)
		if !index.Unique || len(index.Columns) != 1 {
			continue
		}
		column := index.Columns[0]
		if column.Name == "email" && strings.Contains(index.Where, "email") && strings.Contains(index.Where, "!=") {
			hasEmailUnique = true
		}
		if column.Name == "username" && strings.EqualFold(column.Collate, "nocase") {
			hasUsernameNoCase = true
		}
	}
	if !hasEmailUnique {
		t.Fatalf("users missing partial unique email index: %v", users.Indexes)
	}
	if !hasUsernameNoCase {
		t.Fatalf("users missing case-insensitive unique username index: %v", users.Indexes)
	}

	settings, err := store.FindCollectionByNameOrId("settings")
	if err != nil {
		t.Fatalf("find settings collection: %v", err)
	}
	if settings.ListRule != nil || settings.ViewRule != nil || settings.CreateRule != nil ||
		settings.UpdateRule != nil || settings.DeleteRule != nil {
		t.Fatalf("settings rules must all be null: %+v", settings)
	}
	if settings.Fields.GetByName("key") == nil || settings.Fields.GetByName("value") == nil {
		t.Fatal("settings key/value fields missing")
	}
	var hasSettingsKeyUnique bool
	for _, rawIndex := range settings.Indexes {
		index := dbutils.ParseIndex(rawIndex)
		if index.Unique && len(index.Columns) == 1 && index.Columns[0].Name == "key" {
			hasSettingsKeyUnique = true
		}
	}
	if !hasSettingsKeyUnique {
		t.Fatalf("settings missing unique key index: %v", settings.Indexes)
	}

	var sequenceValue int
	err = store.NonconcurrentDB().NewQuery(`
		INSERT INTO _imtrex_sequences (name, val) VALUES ('test', 1)
		ON CONFLICT(name) DO UPDATE SET val = val + 1
		RETURNING val`).Row(&sequenceValue)
	if err != nil {
		t.Fatalf("increment sequence: %v", err)
	}
	if sequenceValue != 1 {
		t.Fatalf("first sequence value = %d, want 1", sequenceValue)
	}
	if err := store.NonconcurrentDB().NewQuery(`
		INSERT INTO _imtrex_sequences (name, val) VALUES ('test', 1)
		ON CONFLICT(name) DO UPDATE SET val = val + 1
		RETURNING val`).Row(&sequenceValue); err != nil {
		t.Fatalf("second increment sequence: %v", err)
	}
	if sequenceValue != 2 {
		t.Fatalf("second sequence value = %d, want 2", sequenceValue)
	}

	createUser := func(username, email, password string) (*core.Record, error) {
		record := core.NewRecord(users)
		record.Set("username", username)
		record.Set("email", email)
		record.Set("password", password)
		record.Set("source", "local")
		return record, store.Save(record)
	}

	first, err := createUser("Operator", "operator@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatalf("create first user: %v", err)
	}
	if _, err := first.NewAuthToken(); err != nil {
		t.Fatalf("new auth token: %v", err)
	}
	if _, err := createUser("operator", "other@example.test", "correct-horse-battery"); err == nil {
		t.Fatal("duplicate case-insensitive username was accepted")
	}
	if _, err := createUser("second", "operator@example.test", "correct-horse-battery"); err == nil {
		t.Fatal("duplicate non-empty email was accepted")
	}
	if _, err := createUser("second", "", "correct-horse-battery"); err != nil {
		t.Fatalf("second user with empty email failed: %v", err)
	}
	if _, err := createUser("third", "", "correct-horse-battery"); err != nil {
		t.Fatalf("third user with empty email failed: %v", err)
	}
	if _, err := createUser("shortpass", "", "too-short"); err == nil {
		t.Fatal("short password was accepted")
	}
	if _, err := createUser("longpass", "", strings.Repeat("a", 73)); err == nil {
		t.Fatal("password longer than 72 bytes was accepted")
	}
	seventyTwo := strings.Repeat("b", 72)
	if _, err := createUser("maxpass", "", seventyTwo); err != nil {
		t.Fatalf("72-byte password was rejected: %v", err)
	}

	disabled := core.NewRecord(users)
	disabled.Set("username", "disabled")
	disabled.Set("password", "correct-horse-battery")
	disabled.Set("disabled_at", time.Now().UTC().Format(time.RFC3339Nano))
	if err := store.Save(disabled); err != nil {
		t.Fatalf("create disabled user: %v", err)
	}
}
