package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMigrationsParseAcceptsOrderedSet(t *testing.T) {
	migrations, err := parseMigrationFiles(map[string]string{
		"0002_second.sql": "SELECT 2;",
		"0001_first.sql":  "SELECT 1;",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) != 2 {
		t.Fatalf("got %d migrations, want 2", len(migrations))
	}
	if migrations[0].version != 1 || migrations[0].name != "0001_first.sql" {
		t.Fatalf("first migration = %+v", migrations[0])
	}
	if migrations[1].version != 2 || migrations[1].name != "0002_second.sql" {
		t.Fatalf("second migration = %+v", migrations[1])
	}
	if checksum(migrations[0].sql) == checksum(migrations[1].sql) {
		t.Fatal("distinct migration contents must have distinct checksums")
	}
}

func TestMigrationsParseRejectsInvalidSets(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		wantErr string
	}{
		{
			name:    "malformed filename",
			files:   map[string]string{"1_first.sql": "SELECT 1;"},
			wantErr: "does not match",
		},
		{
			name:    "uppercase filename",
			files:   map[string]string{"0001_First.sql": "SELECT 1;"},
			wantErr: "does not match",
		},
		{
			name:    "missing underscore",
			files:   map[string]string{"0001-first.sql": "SELECT 1;"},
			wantErr: "does not match",
		},
		{
			name: "duplicate version",
			files: map[string]string{
				"0001_first.sql":  "SELECT 1;",
				"0001_second.sql": "SELECT 2;",
			},
			wantErr: "duplicated",
		},
		{
			name: "version gap",
			files: map[string]string{
				"0001_first.sql": "SELECT 1;",
				"0003_third.sql": "SELECT 3;",
			},
			wantErr: "contiguous",
		},
		{
			name:    "does not start at one",
			files:   map[string]string{"0002_second.sql": "SELECT 2;"},
			wantErr: "contiguous",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := parseMigrationFiles(testCase.files)
			if err == nil || !strings.Contains(err.Error(), testCase.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, testCase.wantErr)
			}
		})
	}
}

func TestMigrationsEmbeddedSetIsValid(t *testing.T) {
	migrations, err := loadEmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) == 0 {
		t.Fatal("no embedded migrations found")
	}
	if migrations[0].version != 1 {
		t.Fatalf("first embedded migration version = %d, want 1", migrations[0].version)
	}
	for _, migration := range migrations {
		if checksum(migration.sql) == "" {
			t.Fatalf("migration %s has an empty checksum", migration.name)
		}
	}
}

func TestMigrationsApplyAndVerify(t *testing.T) {
	sqlDB := openMigrationsDB(t)
	t.Cleanup(func() { sqlDB.Close() })
	ctx := t.Context()
	resetMigrationsLedger(t, sqlDB)
	t.Cleanup(func() { restoreEmbeddedMigrations(t, sqlDB) })

	embedded, err := loadEmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("first RunMigrations: %v", err)
	}
	baseline := embedded[0]
	var name, recordedChecksum string
	if err := sqlDB.QueryRow(`SELECT name, sha256 FROM schema_migrations WHERE version = $1`, baseline.version).Scan(&name, &recordedChecksum); err != nil {
		t.Fatalf("read baseline row: %v", err)
	}
	if name != baseline.name {
		t.Fatalf("recorded name = %q, want %q", name, baseline.name)
	}
	if recordedChecksum != checksum(baseline.sql) {
		t.Fatalf("recorded checksum = %q, want %q", recordedChecksum, checksum(baseline.sql))
	}

	if err := RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("second RunMigrations must be a no-op: %v", err)
	}
	var count int
	if err := sqlDB.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != len(embedded) {
		t.Fatalf("schema_migrations has %d rows after re-run, want %d", count, len(embedded))
	}

	if _, err := sqlDB.Exec(`UPDATE schema_migrations SET sha256 = 'deadbeef' WHERE version = $1`, baseline.version); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(ctx, sqlDB); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("modified migration must fail closed, err = %v", err)
	}
	if _, err := sqlDB.Exec(`DELETE FROM schema_migrations WHERE version = $1`, baseline.version); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("restore after checksum tamper: %v", err)
	}

	if _, err := sqlDB.Exec(`UPDATE schema_migrations SET name = '0001_renamed.sql' WHERE version = $1`, baseline.version); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(ctx, sqlDB); err == nil || !strings.Contains(err.Error(), "embedded file is") {
		t.Fatalf("renamed migration must fail closed, err = %v", err)
	}
	if _, err := sqlDB.Exec(`DELETE FROM schema_migrations WHERE version = $1`, baseline.version); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("restore after rename: %v", err)
	}

	if _, err := sqlDB.Exec(`INSERT INTO schema_migrations(version, name, sha256) VALUES (9999, '9999_ghost.sql', 'x')`); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrations(ctx, sqlDB); err == nil || !strings.Contains(err.Error(), "no embedded file") {
		t.Fatalf("applied migration without an embedded file must fail closed, err = %v", err)
	}
}

func TestMigrationsConcurrentStartupAppliesOnce(t *testing.T) {
	sqlDB := openMigrationsDB(t)
	t.Cleanup(func() { sqlDB.Close() })
	ctx := t.Context()
	resetMigrationsLedger(t, sqlDB)
	t.Cleanup(func() { restoreEmbeddedMigrations(t, sqlDB) })

	probeTable := fmt.Sprintf("migration_concurrency_probe_%d", time.Now().UnixNano())
	migrations := []migrationFile{{
		version: 1,
		name:    "0001_concurrency_probe.sql",
		sql:     fmt.Sprintf("CREATE TABLE %s (id INTEGER PRIMARY KEY);", probeTable),
	}}

	const workers = 8
	var waitGroup sync.WaitGroup
	failures := make(chan error, workers)
	for range workers {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			failures <- runMigrations(ctx, sqlDB, migrations)
		}()
	}
	waitGroup.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatalf("concurrent RunMigrations: %v", err)
		}
	}

	var count int
	if err := sqlDB.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 1`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("migration applied %d times, want 1", count)
	}
	var probeExists bool
	if err := sqlDB.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, probeTable).Scan(&probeExists); err != nil {
		t.Fatal(err)
	}
	if !probeExists {
		t.Fatal("probe table was not created")
	}
	if _, err := sqlDB.Exec(`DROP TABLE IF EXISTS ` + probeTable); err != nil {
		t.Fatal(err)
	}
}

func openMigrationsDB(t *testing.T) *sql.DB {
	t.Helper()
	sqlDB, err := sql.Open("pgx", testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	return sqlDB
}

func resetMigrationsLedger(t *testing.T, sqlDB *sql.DB) {
	t.Helper()
	if _, err := sqlDB.Exec(`DROP TABLE IF EXISTS schema_migrations`); err != nil {
		t.Fatalf("drop schema_migrations: %v", err)
	}
}

// restoreEmbeddedMigrations leaves the shared dev database in the state Open
// would produce, so other packages never observe a test-specific ledger.
func restoreEmbeddedMigrations(t *testing.T, sqlDB *sql.DB) {
	t.Helper()
	if _, err := sqlDB.Exec(`DROP TABLE IF EXISTS schema_migrations`); err != nil {
		t.Logf("restore migrations ledger: drop: %v", err)
		return
	}
	if err := RunMigrations(context.Background(), sqlDB); err != nil {
		t.Logf("restore migrations ledger: run: %v", err)
	}
}
