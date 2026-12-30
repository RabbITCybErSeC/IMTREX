package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	MaxTrafficTamperHooks        = 100
	MaxEnabledTrafficTamperHooks = 50
)

const (
	trafficTamperHookSourceAAD        = "traffic_tamper_hooks.source"
	trafficTamperHookVersionSourceAAD = "traffic_tamper_hook_versions.source"
)

var (
	ErrTrafficHookNotFound        = errors.New("traffic hook not found")
	ErrTrafficHookVersionNotFound = errors.New("traffic hook version not found")
	ErrTrafficHookLimit           = errors.New("the maximum of 100 traffic hooks has been reached")
	ErrTrafficHookEnabledLimit    = errors.New("the maximum of 50 enabled traffic hooks has been reached")
	ErrTrafficHookSourceRequired  = errors.New("traffic hook source is required")
)

// TrafficHook is one stored tampering hook with its source already decrypted.
type TrafficHook struct {
	ID          int64
	Name        string
	Description string
	Phase       string
	Enabled     bool
	Source      string
	Version     int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// TrafficHookVersion is one immutable hook source revision. Rollback and update
// append a new version instead of modifying older revisions.
type TrafficHookVersion struct {
	ID        int64
	HookID    int64
	Version   int
	Source    string
	Note      string
	CreatedAt time.Time
}

const (
	trafficHookColumns        = `id, name, description, phase, enabled, source_enc, current_version, created_at, updated_at`
	trafficHookVersionColumns = `id, hook_id, version, source_enc, note, created_at`
)

func (d *DB) scanTrafficHook(row interface{ Scan(...any) error }) (*TrafficHook, error) {
	var hook TrafficHook
	var sourceCipher string
	if err := row.Scan(&hook.ID, &hook.Name, &hook.Description, &hook.Phase, &hook.Enabled,
		&sourceCipher, &hook.Version, &hook.CreatedAt, &hook.UpdatedAt); err != nil {
		return nil, err
	}
	source, err := d.openText(sourceCipher, trafficTamperHookSourceAAD)
	if err != nil {
		return nil, fmt.Errorf("open traffic hook %d source: %w", hook.ID, err)
	}
	hook.Source = source
	return &hook, nil
}

func (d *DB) scanTrafficHookVersion(row interface{ Scan(...any) error }) (*TrafficHookVersion, error) {
	var version TrafficHookVersion
	var sourceCipher string
	if err := row.Scan(&version.ID, &version.HookID, &version.Version,
		&sourceCipher, &version.Note, &version.CreatedAt); err != nil {
		return nil, err
	}
	source, err := d.openText(sourceCipher, trafficTamperHookVersionSourceAAD)
	if err != nil {
		return nil, fmt.Errorf("open traffic hook %d version %d source: %w", version.HookID, version.Version, err)
	}
	version.Source = source
	return &version, nil
}

func (d *DB) ListTrafficHooks(ctx context.Context) ([]TrafficHook, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+trafficHookColumns+` FROM traffic_tamper_hooks ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hooks := []TrafficHook{}
	for rows.Next() {
		hook, err := d.scanTrafficHook(rows)
		if err != nil {
			return nil, err
		}
		hooks = append(hooks, *hook)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return hooks, nil
}

func (d *DB) GetTrafficHook(ctx context.Context, id int64) (*TrafficHook, error) {
	hook, err := d.scanTrafficHook(d.QueryRowContext(ctx,
		`SELECT `+trafficHookColumns+` FROM traffic_tamper_hooks WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return hook, err
}

func (d *DB) CreateTrafficHook(ctx context.Context, hook TrafficHook) (*TrafficHook, error) {
	if strings.TrimSpace(hook.Source) == "" {
		return nil, ErrTrafficHookSourceRequired
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_tamper_hooks`).Scan(&total); err != nil {
		return nil, err
	}
	if total >= MaxTrafficTamperHooks {
		return nil, ErrTrafficHookLimit
	}
	sourceCipher, err := d.sealText(hook.Source, trafficTamperHookSourceAAD)
	if err != nil {
		return nil, err
	}
	versionCipher, err := d.sealText(hook.Source, trafficTamperHookVersionSourceAAD)
	if err != nil {
		return nil, err
	}
	// Newly created hooks always start disabled regardless of the caller input.
	var id int64
	var createdAt, updatedAt time.Time
	if err := tx.QueryRowContext(ctx, `
INSERT INTO traffic_tamper_hooks(name, description, phase, enabled, source_enc, current_version)
VALUES ($1, $2, $3, false, $4, 1)
RETURNING id, created_at, updated_at`,
		hook.Name, hook.Description, hook.Phase, sourceCipher).Scan(&id, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO traffic_tamper_hook_versions(hook_id, version, source_enc, note)
VALUES ($1, 1, $2, 'initial')`, id, versionCipher); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	hook.ID = id
	hook.Enabled = false
	hook.Version = 1
	hook.CreatedAt = createdAt
	hook.UpdatedAt = updatedAt
	return &hook, nil
}

func (d *DB) UpdateTrafficHook(ctx context.Context, hook TrafficHook) (*TrafficHook, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var currentlyEnabled bool
	var createdAt time.Time
	var currentVersion int
	var currentSourceCipher string
	if err := tx.QueryRowContext(ctx, `
SELECT enabled, created_at, current_version, source_enc
FROM traffic_tamper_hooks WHERE id=$1 FOR UPDATE`, hook.ID).
		Scan(&currentlyEnabled, &createdAt, &currentVersion, &currentSourceCipher); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTrafficHookNotFound
		}
		return nil, err
	}
	if hook.Enabled && !currentlyEnabled {
		var enabled int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM traffic_tamper_hooks WHERE enabled AND id<>$1`, hook.ID).Scan(&enabled); err != nil {
			return nil, err
		}
		if enabled >= MaxEnabledTrafficTamperHooks {
			return nil, ErrTrafficHookEnabledLimit
		}
	}
	currentSource, err := d.openText(currentSourceCipher, trafficTamperHookSourceAAD)
	if err != nil {
		return nil, fmt.Errorf("open traffic hook %d source: %w", hook.ID, err)
	}
	sourceCipher := currentSourceCipher
	version := currentVersion
	if hook.Source != "" && hook.Source != currentSource {
		sourceCipher, err = d.sealText(hook.Source, trafficTamperHookSourceAAD)
		if err != nil {
			return nil, err
		}
		versionCipher, err := d.sealText(hook.Source, trafficTamperHookVersionSourceAAD)
		if err != nil {
			return nil, err
		}
		version = currentVersion + 1
		if _, err := tx.ExecContext(ctx, `
INSERT INTO traffic_tamper_hook_versions(hook_id, version, source_enc, note)
VALUES ($1, $2, $3, 'update')`, hook.ID, version, versionCipher); err != nil {
			return nil, err
		}
	}
	var updatedAt time.Time
	if err := tx.QueryRowContext(ctx, `
UPDATE traffic_tamper_hooks
SET name=$2, description=$3, phase=$4, enabled=$5, source_enc=$6, current_version=$7
WHERE id=$1
RETURNING updated_at`,
		hook.ID, hook.Name, hook.Description, hook.Phase, hook.Enabled, sourceCipher, version).Scan(&updatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if hook.Source == "" {
		hook.Source = currentSource
	}
	hook.Version = version
	hook.CreatedAt = createdAt
	hook.UpdatedAt = updatedAt
	return &hook, nil
}

func (d *DB) SetTrafficHookEnabled(ctx context.Context, id int64, enabled bool) (*TrafficHook, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	hook, err := d.scanTrafficHook(tx.QueryRowContext(ctx,
		`SELECT `+trafficHookColumns+` FROM traffic_tamper_hooks WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTrafficHookNotFound
	}
	if err != nil {
		return nil, err
	}
	if enabled && !hook.Enabled {
		var active int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM traffic_tamper_hooks WHERE enabled AND id<>$1`, id).Scan(&active); err != nil {
			return nil, err
		}
		if active >= MaxEnabledTrafficTamperHooks {
			return nil, ErrTrafficHookEnabledLimit
		}
	}
	if err := tx.QueryRowContext(ctx,
		`UPDATE traffic_tamper_hooks SET enabled=$2 WHERE id=$1 RETURNING updated_at`, id, enabled).
		Scan(&hook.UpdatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	hook.Enabled = enabled
	return hook, nil
}

func (d *DB) DeleteTrafficHook(ctx context.Context, id int64) error {
	result, err := d.ExecContext(ctx, `DELETE FROM traffic_tamper_hooks WHERE id=$1`, id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrTrafficHookNotFound
	}
	return nil
}

func (d *DB) ListTrafficHookVersions(ctx context.Context, hookID int64) ([]TrafficHookVersion, error) {
	hook, err := d.GetTrafficHook(ctx, hookID)
	if err != nil {
		return nil, err
	}
	if hook == nil {
		return nil, ErrTrafficHookNotFound
	}
	rows, err := d.QueryContext(ctx,
		`SELECT `+trafficHookVersionColumns+` FROM traffic_tamper_hook_versions WHERE hook_id=$1 ORDER BY version DESC`, hookID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	versions := []TrafficHookVersion{}
	for rows.Next() {
		version, err := d.scanTrafficHookVersion(rows)
		if err != nil {
			return nil, err
		}
		versions = append(versions, *version)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return versions, nil
}

func (d *DB) GetTrafficHookVersion(ctx context.Context, hookID int64, version int) (*TrafficHookVersion, error) {
	record, err := d.scanTrafficHookVersion(d.QueryRowContext(ctx,
		`SELECT `+trafficHookVersionColumns+` FROM traffic_tamper_hook_versions WHERE hook_id=$1 AND version=$2`,
		hookID, version))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return record, err
}

func (d *DB) RollbackTrafficHook(ctx context.Context, hookID int64, targetVersion int) (*TrafficHook, error) {
	if targetVersion <= 0 {
		return nil, ErrTrafficHookVersionNotFound
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	hook, err := d.scanTrafficHook(tx.QueryRowContext(ctx,
		`SELECT `+trafficHookColumns+` FROM traffic_tamper_hooks WHERE id=$1 FOR UPDATE`, hookID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTrafficHookNotFound
	}
	if err != nil {
		return nil, err
	}
	var targetCipher string
	if err := tx.QueryRowContext(ctx, `
SELECT source_enc FROM traffic_tamper_hook_versions
WHERE hook_id=$1 AND version=$2 FOR UPDATE`, hookID, targetVersion).Scan(&targetCipher); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTrafficHookVersionNotFound
		}
		return nil, err
	}
	restoredSource, err := d.openText(targetCipher, trafficTamperHookVersionSourceAAD)
	if err != nil {
		return nil, fmt.Errorf("open traffic hook %d version %d source: %w", hookID, targetVersion, err)
	}
	hookSourceCipher, err := d.sealText(restoredSource, trafficTamperHookSourceAAD)
	if err != nil {
		return nil, err
	}
	versionSourceCipher, err := d.sealText(restoredSource, trafficTamperHookVersionSourceAAD)
	if err != nil {
		return nil, err
	}
	newVersion := hook.Version + 1
	if _, err := tx.ExecContext(ctx, `
INSERT INTO traffic_tamper_hook_versions(hook_id, version, source_enc, note)
VALUES ($1, $2, $3, $4)`, hookID, newVersion, versionSourceCipher, fmt.Sprintf("rollback to version %d", targetVersion)); err != nil {
		return nil, err
	}
	var updatedAt time.Time
	if err := tx.QueryRowContext(ctx, `
UPDATE traffic_tamper_hooks
SET source_enc=$2, current_version=$3
WHERE id=$1
RETURNING updated_at`, hookID, hookSourceCipher, newVersion).Scan(&updatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	hook.Source = restoredSource
	hook.Version = newVersion
	hook.UpdatedAt = updatedAt
	return hook, nil
}
