package server

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSecretKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func init() {
	if strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY")) == "" {
		os.Setenv("IMTREX_SECRET_KEY", testSecretKeyHex)
	}
}

// GetSetting returns an empty value both for a missing key and on read failure;
// only the error distinguishes the two. Password handlers must never treat a
// database read failure as an unset password, or an unauthenticated request
// may replace the administrator password through the initialization endpoint.
//
// These tests close the pool to simulate a failed read and verify fail-closed behavior.
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// Close the pool so GetSetting fails rather than returning sql.ErrNoRows.
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := serveAPI(s, "GET", "/api/auth/status", "")

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (failed read treated as uninitialized could redirect to /setup and overwrite the password); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("Failed read must not report initialized; got %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := serveAPI(s, "POST", "/api/auth/init", `{"password":"correct horse battery"}`)

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (failed read must not allow unauthenticated password replacement); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("Failed read must not issue a token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"empty", "", true},
		{"seven characters", "1234567", true},
		{"eleven characters", "12345678901", true},
		{"twelve characters", "123456789012", false},
		{"twelve Chinese characters are counted as characters, not bytes", "密码密码密码密码密码密码", false},
		{"three Chinese characters represent only three characters", "密码强", true},
		{"72 bytes", strings.Repeat("a", 72), false},
		{"73 bytes exceed the bcrypt limit", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

func TestJWTKeyGeneratedAndPermissionTightened(t *testing.T) {
	t.Setenv("IMTREX_JWT_KEY_DIR", "")
	dataDir := t.TempDir()
	keyDir := filepath.Join(t.TempDir(), "keys")

	first, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("loadOrCreateJWTKey: %v", err)
	}
	if len(first) != 32 {
		t.Fatalf("key length = %d, want 32", len(first))
	}
	keyPath := filepath.Join(keyDir, jwtKeyFilename)
	checkServerPerm(t, keyDir, 0o700)
	checkServerPerm(t, keyPath, 0o600)
	if _, err := os.Stat(filepath.Join(dataDir, jwtKeyFilename)); !os.IsNotExist(err) {
		t.Fatalf("jwt key written inside dataDir: %v", err)
	}

	second, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil || !bytes.Equal(second, first) {
		t.Fatalf("reload key = %x, %v; want %x", second, err, first)
	}

	if err := os.Chmod(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	third, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil || !bytes.Equal(third, first) {
		t.Fatalf("reload with loose perms = %x, %v; want %x", third, err, first)
	}
	checkServerPerm(t, keyDir, 0o700)
	checkServerPerm(t, keyPath, 0o600)
}

func TestJWTKeyUsesEnvDirectory(t *testing.T) {
	envDir := t.TempDir()
	t.Setenv("IMTREX_JWT_KEY_DIR", envDir)
	ignoredDir := filepath.Join(t.TempDir(), "ignored")
	dataDir := t.TempDir()

	if _, err := loadOrCreateJWTKey(ignoredDir, dataDir); err != nil {
		t.Fatalf("loadOrCreateJWTKey: %v", err)
	}
	checkServerPerm(t, filepath.Join(envDir, jwtKeyFilename), 0o600)
	if _, err := os.Stat(filepath.Join(ignoredDir, jwtKeyFilename)); !os.IsNotExist(err) {
		t.Fatalf("caller keyDir used despite IMTREX_JWT_KEY_DIR: %v", err)
	}
}

func TestJWTKeyMigratesLegacyDataDirKey(t *testing.T) {
	t.Setenv("IMTREX_JWT_KEY_DIR", "")
	dataDir := t.TempDir()
	keyDir := t.TempDir()
	legacyKey := []byte("0123456789abcdef0123456789abcdef")
	legacyPath := filepath.Join(dataDir, jwtKeyFilename)
	if err := os.WriteFile(legacyPath, legacyKey, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil || !bytes.Equal(got, legacyKey) {
		t.Fatalf("migrated key = %x, %v; want %x", got, err, legacyKey)
	}
	checkServerPerm(t, filepath.Join(keyDir, jwtKeyFilename), 0o600)
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("legacy key still present in dataDir: %v", err)
	}
}

func TestJWTKeyRejectsSymlink(t *testing.T) {
	t.Setenv("IMTREX_JWT_KEY_DIR", "")
	target := filepath.Join(t.TempDir(), "real.key")
	if err := os.WriteFile(target, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(keyDir, jwtKeyFilename)); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := loadOrCreateJWTKey(keyDir, t.TempDir()); err == nil {
		t.Fatal("loadOrCreateJWTKey accepted a symlinked key file")
	}
}

func checkServerPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", path, got, want)
	}
}
