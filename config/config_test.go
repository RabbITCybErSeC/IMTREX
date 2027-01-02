package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("IMTREX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("IMTREX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("IMTREX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("IMTREX_PG_DSN", "")
	t.Setenv("IMTREX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("IMTREX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestRedact(t *testing.T) {
	tests := []struct {
		name string
		dsn  string
		want string
	}{
		{
			name: "username and password",
			dsn:  "postgres://alice:hunter2@db.example:5432/app?sslmode=require",
			want: "postgres://alice:*@db.example:5432/app?sslmode=require",
		},
		{
			name: "token-only userinfo",
			dsn:  "postgres://tokenvalue@db.example/app",
			want: "postgres://*@db.example/app",
		},
		{
			name: "query and fragment secrets",
			dsn:  "postgres://db.example/app?user=alice&Password=topsecret&sslmode=require&token=tok&pass=pass#access_token=leak&other=1",
			want: "postgres://db.example/app?user=alice&Password=*&sslmode=require&token=*&pass=*#access_token=*&other=1",
		},
		{
			name: "encoded secret parameter key",
			dsn:  "postgres://db.example/app?%70assword=secret&mode=disable",
			want: "postgres://db.example/app?%70assword=*&mode=disable",
		},
		{
			name: "libpq keyword value",
			dsn:  "host=db.example user=alice password=topsecret dbname=app",
			want: "host=db.example user=alice password=* dbname=app",
		},
		{
			name: "libpq quoted escaped value",
			dsn:  `host=db.example password='se cret\'x' user=alice`,
			want: "host=db.example password=* user=alice",
		},
		{
			name: "libpq spacing and pgpassword",
			dsn:  "host=db.example PGPASSWORD = secret",
			want: "host=db.example PGPASSWORD =*",
		},
		{
			name: "malformed URL",
			dsn:  "postgres://user:pass@host:badport/db",
			want: redactedDSNValue,
		},
		{
			name: "empty",
			dsn:  "",
			want: "",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			if got := Redact(testCase.dsn); got != testCase.want {
				t.Fatalf("Redact(%q) = %q, want %q", testCase.dsn, got, testCase.want)
			}
		})
	}
}

func TestPBDataDir(t *testing.T) {
	t.Setenv("IMTREX_PB_DATA_DIR", " /tmp/imtrex-pb-data ")
	if got := PBDataDir(); got != "/tmp/imtrex-pb-data" {
		t.Fatalf("PBDataDir env override = %q", got)
	}
	t.Setenv("IMTREX_PB_DATA_DIR", "")
	want := filepath.Join(BaseDir(), "pb_data")
	if got := PBDataDir(); got != want {
		t.Fatalf("PBDataDir default = %q, want %q", got, want)
	}
}

func TestPBAdminConfig(t *testing.T) {
	t.Setenv("IMTREX_PB_ADMIN_UI", "")
	t.Setenv("IMTREX_PB_ADMIN_ADDR", "")
	t.Setenv("IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK", "")
	if PBAdminUIEnabled() {
		t.Fatal("PBAdminUIEnabled default = true, want false")
	}
	if got := PBAdminAddr(); got != "127.0.0.1:8090" {
		t.Fatalf("PBAdminAddr default = %q, want 127.0.0.1:8090", got)
	}
	if PBAdminAllowNonLoopback() {
		t.Fatal("PBAdminAllowNonLoopback default = true, want false")
	}

	t.Setenv("IMTREX_PB_ADMIN_UI", "true")
	t.Setenv("IMTREX_PB_ADMIN_ADDR", " 0.0.0.0:8091 ")
	t.Setenv("IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK", "1")
	if !PBAdminUIEnabled() {
		t.Fatal("PBAdminUIEnabled = false, want true")
	}
	if got := PBAdminAddr(); got != "0.0.0.0:8091" {
		t.Fatalf("PBAdminAddr override = %q, want 0.0.0.0:8091", got)
	}
	if !PBAdminAllowNonLoopback() {
		t.Fatal("PBAdminAllowNonLoopback = false, want true")
	}

	t.Setenv("IMTREX_PB_ADMIN_UI", "not-a-bool")
	t.Setenv("IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK", "not-a-bool")
	if PBAdminUIEnabled() {
		t.Fatal("PBAdminUIEnabled invalid value = true, want false")
	}
	if PBAdminAllowNonLoopback() {
		t.Fatal("PBAdminAllowNonLoopback invalid value = true, want false")
	}
}

func TestKeyDir(t *testing.T) {
	t.Setenv("IMTREX_JWT_KEY_DIR", " /tmp/imtrex-custom-keys ")
	if got := KeyDir(); got != "/tmp/imtrex-custom-keys" {
		t.Fatalf("KeyDir env override = %q", got)
	}
	t.Setenv("IMTREX_JWT_KEY_DIR", "")
	want := filepath.Join(BaseDir(), "keys")
	if got := KeyDir(); got != want {
		t.Fatalf("KeyDir default = %q, want %q", got, want)
	}
}
