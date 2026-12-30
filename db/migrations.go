package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// migrationAdvisoryLockID is a fixed cluster-wide key. It is distinct from the
// schema/seed lock so RunMigrations can be called while that lock is held.
const migrationAdvisoryLockID int64 = 7337741003

const migrationTableSQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`

var migrationNamePattern = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)

// migrationFile is one embedded migration in application order.
type migrationFile struct {
	version int
	name    string
	sql     string
}

// appliedMigration is the recorded state of a migration already in the database.
type appliedMigration struct {
	name   string
	sha256 string
}

// RunMigrations applies every embedded migration exactly once, in version order,
// under a PostgreSQL advisory lock. It fails closed if an applied migration's file
// is missing, renamed, or modified, and if the embedded set has malformed,
// duplicated, or non-sequential version numbers.
func RunMigrations(ctx context.Context, sqlDB *sql.DB) error {
	migrations, err := loadEmbeddedMigrations()
	if err != nil {
		return err
	}
	return runMigrations(ctx, sqlDB, migrations)
}

// loadEmbeddedMigrations reads db/migrations/*.sql and validates the set.
func loadEmbeddedMigrations() ([]migrationFile, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}
	files := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			return nil, fmt.Errorf("migrations: %q is a directory, not a migration file", entry.Name())
		}
		content, err := fs.ReadFile(migrationFS, "migrations/"+entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read embedded migration %q: %w", entry.Name(), err)
		}
		files[entry.Name()] = string(content)
	}
	return parseMigrationFiles(files)
}

// parseMigrationFiles validates filenames and returns the migrations sorted by
// ascending version. Versions must start at 1 and be contiguous.
func parseMigrationFiles(files map[string]string) ([]migrationFile, error) {
	byVersion := make(map[int]migrationFile, len(files))
	for name, content := range files {
		matches := migrationNamePattern.FindStringSubmatch(name)
		if matches == nil {
			return nil, fmt.Errorf("migration filename %q does not match NNNN_slug.sql", name)
		}
		version, err := strconv.Atoi(matches[1])
		if err != nil {
			return nil, fmt.Errorf("migration filename %q has an invalid version: %w", name, err)
		}
		if previous, exists := byVersion[version]; exists {
			return nil, fmt.Errorf("migration version %04d is duplicated by %q and %q", version, previous.name, name)
		}
		byVersion[version] = migrationFile{version: version, name: name, sql: content}
	}
	migrations := make([]migrationFile, 0, len(byVersion))
	for _, migration := range byVersion {
		migrations = append(migrations, migration)
	}
	sort.Slice(migrations, func(i, j int) bool { return migrations[i].version < migrations[j].version })
	for index, migration := range migrations {
		if migration.version != index+1 {
			return nil, fmt.Errorf("migration versions must be contiguous from 0001: expected %04d, found %04d (%s)", index+1, migration.version, migration.name)
		}
	}
	return migrations, nil
}

// runMigrations holds the advisory lock on one connection so the lock, the
// ledger table, and every migration transaction share a single session.
func runMigrations(ctx context.Context, sqlDB *sql.DB, migrations []migrationFile) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("migrations: checkout connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationAdvisoryLockID); err != nil {
		return fmt.Errorf("migrations: advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationAdvisoryLockID); unlockErr != nil && err == nil {
			err = fmt.Errorf("migrations: advisory unlock: %w", unlockErr)
		}
	}()
	if _, err := conn.ExecContext(ctx, migrationTableSQL); err != nil {
		return fmt.Errorf("migrations: create schema_migrations: %w", err)
	}
	applied, err := loadAppliedMigrations(ctx, conn)
	if err != nil {
		return err
	}
	if err := verifyAppliedMigrations(migrations, applied); err != nil {
		return err
	}
	for _, migration := range migrations {
		if _, exists := applied[migration.version]; exists {
			continue
		}
		if err := applyMigration(ctx, conn, migration); err != nil {
			return err
		}
	}
	return nil
}

func loadAppliedMigrations(ctx context.Context, conn *sql.Conn) (map[int]appliedMigration, error) {
	rows, err := conn.QueryContext(ctx, `SELECT version, name, sha256 FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("migrations: load schema_migrations: %w", err)
	}
	defer rows.Close()
	applied := make(map[int]appliedMigration)
	for rows.Next() {
		var version int
		var row appliedMigration
		if err := rows.Scan(&version, &row.name, &row.sha256); err != nil {
			return nil, fmt.Errorf("migrations: scan schema_migrations: %w", err)
		}
		applied[version] = row
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("migrations: read schema_migrations: %w", err)
	}
	return applied, nil
}

// verifyAppliedMigrations fails closed when the embedded files no longer match
// what the database recorded, so a deleted, renamed, or edited migration cannot
// silently drift from production state.
func verifyAppliedMigrations(migrations []migrationFile, applied map[int]appliedMigration) error {
	byVersion := make(map[int]migrationFile, len(migrations))
	for _, migration := range migrations {
		byVersion[migration.version] = migration
	}
	for version, row := range applied {
		migration, exists := byVersion[version]
		if !exists {
			return fmt.Errorf("migrations: applied version %04d (%s) has no embedded file", version, row.name)
		}
		if migration.name != row.name {
			return fmt.Errorf("migrations: applied version %04d is named %q but the embedded file is %q", version, row.name, migration.name)
		}
		if expected := checksum(migration.sql); expected != row.sha256 {
			return fmt.Errorf("migrations: %s checksum mismatch: database has %s, embedded file is %s", migration.name, row.sha256, expected)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, conn *sql.Conn, migration migrationFile) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("migrations: begin %s: %w", migration.name, err)
	}
	if _, err := tx.ExecContext(ctx, migration.sql); err != nil {
		return rollbackMigration(tx, migration, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, sha256) VALUES ($1, $2, $3)`,
		migration.version, migration.name, checksum(migration.sql)); err != nil {
		return rollbackMigration(tx, migration, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrations: commit %s: %w", migration.name, err)
	}
	return nil
}

func rollbackMigration(tx *sql.Tx, migration migrationFile, cause error) error {
	if rollbackErr := tx.Rollback(); rollbackErr != nil {
		return fmt.Errorf("migrations: apply %s: %w (rollback failed: %v)", migration.name, cause, rollbackErr)
	}
	return fmt.Errorf("migrations: apply %s: %w", migration.name, cause)
}

func checksum(sql string) string {
	sum := sha256.Sum256([]byte(sql))
	return hex.EncodeToString(sum[:])
}
