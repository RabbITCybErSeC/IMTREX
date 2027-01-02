package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	MaxTrafficTamperHooks        = 100
	MaxEnabledTrafficTamperHooks = 50
)

var (
	ErrTrafficHookNotFound        = errors.New("traffic hook not found")
	ErrTrafficHookVersionNotFound = errors.New("traffic hook version not found")
	ErrTrafficHookLimit           = errors.New("the maximum of 100 traffic hooks has been reached")
	ErrTrafficHookEnabledLimit    = errors.New("the maximum of 50 enabled traffic hooks has been reached")
	ErrTrafficHookSourceRequired  = errors.New("traffic hook source is required")
)

const (
	trafficHookColumns = `id, COALESCE(name, ''), COALESCE(description, ''), COALESCE(phase, ''),
	enabled, COALESCE(source_enc, ''), COALESCE(current_version, 0), COALESCE(created, ''), COALESCE(updated, '')`
	trafficHookVersionColumns = `id, COALESCE(hook_id, ''), COALESCE(version, 0), COALESCE(source_enc, ''),
	COALESCE(note, ''), COALESCE(created, '')`
)

func (store *Store) scanTrafficHook(row interface{ Scan(...any) error }) (*TrafficHook, error) {
	hook := TrafficHook{}
	var sourceCipher, created, updated string
	var enabled int
	if err := row.Scan(&hook.ID, &hook.Name, &hook.Description, &hook.Phase, &enabled,
		&sourceCipher, &hook.Version, &created, &updated); err != nil {
		return nil, err
	}
	hook.Enabled = enabled != 0
	source, err := store.openText(sourceCipher, trafficTamperHookSourceAAD)
	if err != nil {
		return nil, fmt.Errorf("open traffic hook %s source: %w", hook.ID, err)
	}
	hook.Source = source
	hook.CreatedAt = parsePBTime(created)
	hook.UpdatedAt = parsePBTime(updated)
	return &hook, nil
}

func (store *Store) scanTrafficHookVersion(row interface{ Scan(...any) error }) (*TrafficHookVersion, error) {
	version := TrafficHookVersion{}
	var sourceCipher, created string
	if err := row.Scan(&version.ID, &version.HookID, &version.Version, &sourceCipher, &version.Note, &created); err != nil {
		return nil, err
	}
	source, err := store.openText(sourceCipher, trafficTamperHookVersionSourceAAD)
	if err != nil {
		return nil, fmt.Errorf("open traffic hook %s version %d source: %w", version.HookID, version.Version, err)
	}
	version.Source = source
	version.CreatedAt = parsePBTime(created)
	return &version, nil
}

func (store *Store) ListTrafficHooks(ctx context.Context) ([]TrafficHook, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + trafficHookColumns + ` FROM traffic_tamper_hooks ORDER BY rowid ASC`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hooks := []TrafficHook{}
	for rows.Next() {
		hook, err := store.scanTrafficHook(rows)
		if err != nil {
			return nil, err
		}
		hooks = append(hooks, *hook)
	}
	return hooks, rows.Err()
}

func (store *Store) GetTrafficHook(ctx context.Context, id string) (*TrafficHook, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + trafficHookColumns + ` FROM traffic_tamper_hooks WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, nil
	}
	return store.scanTrafficHook(rows)
}

func (store *Store) CreateTrafficHook(ctx context.Context, hook TrafficHook) (*TrafficHook, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(hook.Source) == "" {
		return nil, ErrTrafficHookSourceRequired
	}
	var id string
	err := store.withTransaction("create traffic hook", func(txApp core.App) error {
		var total int
		if err := txApp.NonconcurrentDB().NewQuery(
			`SELECT COUNT(*) FROM traffic_tamper_hooks`,
		).Row(&total); err != nil {
			return err
		}
		if total >= MaxTrafficTamperHooks {
			return ErrTrafficHookLimit
		}
		record, err := createRecord(txApp, "traffic_tamper_hooks", map[string]any{
			"name": hook.Name, "description": hook.Description, "phase": hook.Phase,
			"enabled": false, "source_enc": hook.Source, "current_version": 1,
		})
		if err != nil {
			return err
		}
		if _, err := createRecord(txApp, "traffic_tamper_hook_versions", map[string]any{
			"hook_id": record.Id, "version": 1, "source_enc": hook.Source, "note": "initial",
		}); err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return store.GetTrafficHook(ctx, id)
}

func (store *Store) UpdateTrafficHook(ctx context.Context, hook TrafficHook) (*TrafficHook, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := store.withTransaction("update traffic hook", func(txApp core.App) error {
		record, err := txApp.FindRecordById("traffic_tamper_hooks", hook.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTrafficHookNotFound
		}
		if err != nil {
			return err
		}
		if hook.Enabled && !record.GetBool("enabled") {
			var enabled int
			if err := txApp.NonconcurrentDB().NewQuery(
				`SELECT COUNT(*) FROM traffic_tamper_hooks WHERE enabled = true AND id != {:id}`,
			).Bind(dbx.Params{"id": hook.ID}).Row(&enabled); err != nil {
				return err
			}
			if enabled >= MaxEnabledTrafficTamperHooks {
				return ErrTrafficHookEnabledLimit
			}
		}
		currentSource, err := store.openText(record.GetString("source_enc"), trafficTamperHookSourceAAD)
		if err != nil {
			return fmt.Errorf("open traffic hook %s source: %w", hook.ID, err)
		}
		version := record.GetInt("current_version")
		if hook.Source != "" && hook.Source != currentSource {
			record.Set("source_enc", hook.Source)
			version++
			if _, err := createRecord(txApp, "traffic_tamper_hook_versions", map[string]any{
				"hook_id": hook.ID, "version": version, "source_enc": hook.Source, "note": "update",
			}); err != nil {
				return err
			}
		}
		record.Set("name", hook.Name)
		record.Set("description", hook.Description)
		record.Set("phase", hook.Phase)
		record.Set("enabled", hook.Enabled)
		record.Set("current_version", version)
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTrafficHook(ctx, hook.ID)
}

func (store *Store) SetTrafficHookEnabled(ctx context.Context, id string, enabled bool) (*TrafficHook, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := store.withTransaction("toggle traffic hook", func(txApp core.App) error {
		record, err := txApp.FindRecordById("traffic_tamper_hooks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTrafficHookNotFound
		}
		if err != nil {
			return err
		}
		if enabled && !record.GetBool("enabled") {
			var active int
			if err := txApp.NonconcurrentDB().NewQuery(
				`SELECT COUNT(*) FROM traffic_tamper_hooks WHERE enabled = true AND id != {:id}`,
			).Bind(dbx.Params{"id": id}).Row(&active); err != nil {
				return err
			}
			if active >= MaxEnabledTrafficTamperHooks {
				return ErrTrafficHookEnabledLimit
			}
		}
		record.Set("enabled", enabled)
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTrafficHook(ctx, id)
}

func (store *Store) DeleteTrafficHook(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("delete traffic hook", func(txApp core.App) error {
		record, err := txApp.FindRecordById("traffic_tamper_hooks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTrafficHookNotFound
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}

func (store *Store) ListTrafficHookVersions(ctx context.Context, hookID string) ([]TrafficHookVersion, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hook, err := store.GetTrafficHook(ctx, hookID)
	if err != nil {
		return nil, err
	}
	if hook == nil {
		return nil, ErrTrafficHookNotFound
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + trafficHookVersionColumns + ` FROM traffic_tamper_hook_versions WHERE hook_id = {:hook} ORDER BY version DESC`,
	).Bind(dbx.Params{"hook": hookID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	versions := []TrafficHookVersion{}
	for rows.Next() {
		version, err := store.scanTrafficHookVersion(rows)
		if err != nil {
			return nil, err
		}
		versions = append(versions, *version)
	}
	return versions, rows.Err()
}

func (store *Store) GetTrafficHookVersion(ctx context.Context, hookID string, version int) (*TrafficHookVersion, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + trafficHookVersionColumns + ` FROM traffic_tamper_hook_versions WHERE hook_id = {:hook} AND version = {:version}`,
	).Bind(dbx.Params{"hook": hookID, "version": version}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	return store.scanTrafficHookVersion(rows)
}

func (store *Store) RollbackTrafficHook(ctx context.Context, hookID string, targetVersion int) (*TrafficHook, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if targetVersion <= 0 {
		return nil, ErrTrafficHookVersionNotFound
	}
	err := store.withTransaction("rollback traffic hook", func(txApp core.App) error {
		record, err := txApp.FindRecordById("traffic_tamper_hooks", hookID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTrafficHookNotFound
		}
		if err != nil {
			return err
		}
		versionRecord, err := findByFilter(txApp, "traffic_tamper_hook_versions",
			"hook_id = {:hook} && version = {:version}",
			dbx.Params{"hook": hookID, "version": targetVersion})
		if err != nil {
			return err
		}
		if versionRecord == nil {
			return ErrTrafficHookVersionNotFound
		}
		restoredSource, err := store.openText(versionRecord.GetString("source_enc"), trafficTamperHookVersionSourceAAD)
		if err != nil {
			return fmt.Errorf("open traffic hook %s version %d source: %w", hookID, targetVersion, err)
		}
		newVersion := record.GetInt("current_version") + 1
		if _, err := createRecord(txApp, "traffic_tamper_hook_versions", map[string]any{
			"hook_id": hookID, "version": newVersion, "source_enc": restoredSource,
			"note": fmt.Sprintf("rollback to version %d", targetVersion),
		}); err != nil {
			return err
		}
		record.Set("source_enc", restoredSource)
		record.Set("current_version", newVersion)
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTrafficHook(ctx, hookID)
}
