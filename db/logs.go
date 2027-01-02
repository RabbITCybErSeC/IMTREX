package db

import (
	"database/sql"
	"errors"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type pendingLog struct {
	ID        string
	CreatedAt time.Time
	Level     string
	Tag       string
	Text      string
}

func (store *Store) startLogFlusher() {
	store.logMutex.Lock()
	if store.logStarted {
		store.logMutex.Unlock()
		return
	}
	store.logStarted = true
	interval := store.logFlushInterval
	if interval <= 0 {
		interval = defaultLogFlushInterval
	}
	stop := make(chan struct{})
	wake := make(chan struct{}, 1)
	store.logStop = stop
	store.logWake = wake
	store.logWait.Add(1)
	store.logMutex.Unlock()
	go func() {
		defer store.logWait.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				store.flushPendingLogs()
				return
			case <-wake:
				store.flushPendingLogs()
			case <-ticker.C:
				store.flushPendingLogs()
			}
		}
	}()
}

func (store *Store) stopLogFlusher() {
	store.logMutex.Lock()
	if !store.logStarted {
		store.logMutex.Unlock()
		return
	}
	stop := store.logStop
	store.logStarted = false
	store.logStop = nil
	store.logWake = nil
	store.logMutex.Unlock()
	close(stop)
	store.logWait.Wait()
	store.flushPendingLogs()
}

func (store *Store) InsertLog(level, tag, text string) (string, error) {
	store.startLogFlusher()
	pending := pendingLog{
		ID:        core.GenerateDefaultRandomId(),
		CreatedAt: time.Now().UTC(),
		Level:     level,
		Tag:       tag,
		Text:      text,
	}
	store.logMutex.Lock()
	store.logQueue = append(store.logQueue, pending)
	queueLength := len(store.logQueue)
	batchSize := store.logBatchSize
	if batchSize <= 0 {
		batchSize = defaultLogBatchSize
	}
	wake := store.logWake
	store.logMutex.Unlock()
	if queueLength >= batchSize && wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	return pending.ID, nil
}

func (store *Store) takePendingLogBatch() []pendingLog {
	store.logMutex.Lock()
	defer store.logMutex.Unlock()
	if len(store.logQueue) == 0 {
		return nil
	}
	batchSize := store.logBatchSize
	if batchSize <= 0 {
		batchSize = defaultLogBatchSize
	}
	count := batchSize
	if count > len(store.logQueue) {
		count = len(store.logQueue)
	}
	batch := make([]pendingLog, count)
	copy(batch, store.logQueue[:count])
	store.logQueue = store.logQueue[count:]
	if len(store.logQueue) == 0 {
		store.logQueue = nil
	}
	return batch
}

func (store *Store) requeuePendingLogs(batch []pendingLog) {
	store.logMutex.Lock()
	defer store.logMutex.Unlock()
	store.logQueue = append(batch, store.logQueue...)
}

func (store *Store) flushPendingLogs() {
	for {
		batch := store.takePendingLogBatch()
		if len(batch) == 0 {
			return
		}
		if err := store.persistLogBatch(batch); err != nil {
			store.requeuePendingLogs(batch)
			store.logMessage("[logs] flush server logs: %v", err)
			return
		}
	}
}

func (store *Store) persistLogBatch(batch []pendingLog) error {
	return store.withTransaction("flush server logs", func(txApp core.App) error {
		for _, item := range batch {
			collection, err := txApp.FindCollectionByNameOrId("server_logs")
			if err != nil {
				return err
			}
			record := core.NewRecord(collection)
			record.Id = item.ID
			record.Set("level", item.Level)
			record.Set("tag", item.Tag)
			record.Set("text", item.Text)
			record.SetRaw("created", formatPBTime(item.CreatedAt))
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return store.pruneServerLogs(txApp)
	})
}

func (store *Store) pruneServerLogs(txApp core.App) error {
	retention := store.logRetentionLimit
	if retention <= 0 {
		return nil
	}
	rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM server_logs
WHERE seq <= COALESCE(
    (SELECT seq FROM server_logs ORDER BY seq DESC LIMIT 1 OFFSET {:offset}), -1)
ORDER BY seq`).Bind(dbx.Params{"offset": retention}).Rows()
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, id := range ids {
		record, err := txApp.FindRecordById("server_logs", id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if err := txApp.Delete(record); err != nil {
			return err
		}
	}
	return nil
}

func (store *Store) RecentLogs(limit int) ([]*DBLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, seq, COALESCE(created, ''), COALESCE(level, ''), COALESCE(tag, ''), COALESCE(text, '')
FROM server_logs ORDER BY seq DESC LIMIT {:limit}`).Bind(dbx.Params{"limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DBLog{}
	for rows.Next() {
		var entry DBLog
		var createdAt string
		if err := rows.Scan(&entry.ID, &entry.Seq, &createdAt, &entry.Level, &entry.Tag, &entry.Text); err != nil {
			return nil, err
		}
		entry.CreatedAt = parsePBTime(createdAt)
		out = append(out, &entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for left, right := 0, len(out)-1; left < right; left, right = left+1, right-1 {
		out[left], out[right] = out[right], out[left]
	}
	return out, nil
}

func (store *Store) ListLogsBefore(beforeID int64, limit int) ([]*DBLog, error) {
	if beforeID <= 0 {
		return store.RecentLogs(limit)
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, seq, COALESCE(created, ''), COALESCE(level, ''), COALESCE(tag, ''), COALESCE(text, '')
FROM server_logs WHERE seq < {:before} ORDER BY seq DESC LIMIT {:limit}`).Bind(dbx.Params{
		"before": beforeID, "limit": limit,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DBLog{}
	for rows.Next() {
		var entry DBLog
		var createdAt string
		if err := rows.Scan(&entry.ID, &entry.Seq, &createdAt, &entry.Level, &entry.Tag, &entry.Text); err != nil {
			return nil, err
		}
		entry.CreatedAt = parsePBTime(createdAt)
		out = append(out, &entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for left, right := 0, len(out)-1; left < right; left, right = left+1, right-1 {
		out[left], out[right] = out[right], out[left]
	}
	return out, nil
}
