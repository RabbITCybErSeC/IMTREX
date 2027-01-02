package db

import (
	"database/sql"
	"errors"
	"sync"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var (
	closeHookMutex sync.Mutex
	closeHooks     = map[*Store][]func(){}
)

func (store *Store) RegisterCloseHook(hook func()) {
	if store == nil || hook == nil {
		return
	}
	closeHookMutex.Lock()
	closeHooks[store] = append(closeHooks[store], hook)
	closeHookMutex.Unlock()
}

func runCloseHooks(store *Store) {
	closeHookMutex.Lock()
	hooks := closeHooks[store]
	delete(closeHooks, store)
	closeHookMutex.Unlock()
	for _, hook := range hooks {
		hook()
	}
}

func (store *Store) LoadLLMHealth() ([]LLMHealth, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(profile_id, ''), COALESCE(fails, 0), COALESCE(trips, 0), COALESCE(open_until, ''),
       COALESCE(last_error, ''), COALESCE(last_at, '')
FROM llm_profile_health
WHERE (COALESCE(open_until, '') != '' AND open_until > {:now}) OR COALESCE(fails, 0) > 0
ORDER BY last_at ASC, profile_id ASC`).Bind(dbx.Params{"now": pbNow()}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var healthRows []LLMHealth
	for rows.Next() {
		var health LLMHealth
		var openUntil, lastAt string
		if err := rows.Scan(&health.ProfileID, &health.Fails, &health.Trips, &openUntil, &health.LastError, &lastAt); err != nil {
			return nil, err
		}
		health.OpenUntil = parseOptionalTime(sql.NullString{String: openUntil, Valid: openUntil != ""})
		health.LastAt = parsePBTime(lastAt)
		healthRows = append(healthRows, health)
	}
	return healthRows, rows.Err()
}

func (store *Store) SaveLLMHealth(health LLMHealth) error {
	return store.withTransaction("save llm health", func(txApp core.App) error {
		record, err := findByField(txApp, "llm_profile_health", "profile_id", health.ProfileID)
		if err != nil {
			return err
		}
		if record == nil {
			collection, err := txApp.FindCollectionByNameOrId("llm_profile_health")
			if err != nil {
				return err
			}
			record = core.NewRecord(collection)
			record.Set("profile_id", health.ProfileID)
		}
		record.Set("fails", health.Fails)
		record.Set("trips", health.Trips)
		record.Set("last_error", health.LastError)
		record.Set("last_at", pbNow())
		if health.OpenUntil != nil {
			record.Set("open_until", formatPBTime(*health.OpenUntil))
		} else {
			record.Set("open_until", "")
		}
		if err := txApp.Save(record); err != nil {
			return err
		}
		if health.OpenUntil == nil {
			return nil
		}
		return nil
	})
}

func (store *Store) ClearLLMHealth(profileID string) error {
	return store.withTransaction("clear llm health", func(txApp core.App) error {
		record, err := findByField(txApp, "llm_profile_health", "profile_id", profileID)
		if err != nil || record == nil {
			return err
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return txApp.Delete(record)
	})
}
