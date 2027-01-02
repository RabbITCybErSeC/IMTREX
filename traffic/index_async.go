package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
	"unicode/utf8"
)

// asyncFTSSchema stores exchanges waiting for trigram tokenization. The
// transaction that records an exchange only inserts this lightweight queue row;
// the background worker moves it into ex_fts, so a large body never stalls the
// recorded request while FTS5 tokenizes it.
const asyncFTSSchema = `
CREATE TABLE IF NOT EXISTS ex_fts_pending (
  exchange_id TEXT PRIMARY KEY,
  body_text   TEXT NOT NULL,
  queued_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fts_pending_queued ON ex_fts_pending(queued_at);
`

const (
	// ftsSearchBarrierTimeout bounds how long a body search waits for work that
	// was already queued when the search started.
	ftsSearchBarrierTimeout = 30 * time.Second
	// ftsDrainBatchSize bounds one background indexing transaction.
	ftsDrainBatchSize = 4
	// ftsRetryInitialBackoff and ftsRetryMaxBackoff bound how long the worker
	// waits before retrying after a transient SQLite lock conflict.
	ftsRetryInitialBackoff = 25 * time.Millisecond
	ftsRetryMaxBackoff     = 500 * time.Millisecond
)

// startAsyncIndexer starts the background FTS worker and replays any pending
// rows left by a previous process. The worker is tied to Store.Close via t.closed.
func (t *Traffic) startAsyncIndexer() {
	if t == nil || t.db == nil || !t.fts {
		return
	}
	t.ftsMu.Lock()
	if t.ftsStarted {
		t.ftsMu.Unlock()
		return
	}
	t.ftsStarted = true
	t.ftsWake = make(chan struct{}, 1)
	t.ftsProgress = make(chan struct{})
	var pending int64
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM ex_fts_pending`).Scan(&pending); err != nil {
		log.Printf("[traffic] failed to read pending full-text entries for replay: %v", err)
		pending = 0
	}
	t.ftsQueued = pending
	t.ftsDrained = 0
	t.ftsWG.Add(1)
	t.ftsMu.Unlock()
	go t.runAsyncIndexer()
	if pending > 0 {
		t.wakeAsyncIndexer()
	}
}

// runAsyncIndexer drains pending rows until the store closes. Transient SQLite
// lock conflicts are retried with short bounded backoff so a busy database never
// stops background indexing; other failures leave pending rows for the next
// startup.
func (t *Traffic) runAsyncIndexer() {
	defer t.ftsWG.Done()
	backoff := ftsRetryInitialBackoff
	busyLogged := false
	for {
		if t.stopping() {
			return
		}
		processed, err := t.drainPendingFTSBatch()
		if processed > 0 {
			t.notePendingFTSDrained(processed)
		}
		if err != nil {
			if t.stopping() {
				return
			}
			if !isSQLiteBusy(err) {
				log.Printf("[traffic] background full-text indexing failed: %v", err)
				return
			}
			if !busyLogged {
				log.Printf("[traffic] background full-text indexing waiting on a locked index, retrying: %v", err)
				busyLogged = true
			}
			timer := time.NewTimer(backoff)
			select {
			case <-t.closed:
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff = min(backoff*2, ftsRetryMaxBackoff)
			continue
		}
		backoff = ftsRetryInitialBackoff
		busyLogged = false
		if processed > 0 {
			continue
		}
		select {
		case <-t.closed:
			return
		case <-t.ftsWake:
		}
	}
}

// stopAsyncIndexer waits for the background indexer to observe Close and exit
// before the SQLite handle is closed underneath it.
func (t *Traffic) stopAsyncIndexer() {
	if t == nil {
		return
	}
	t.ftsWG.Wait()
}

type pendingFTSRow struct {
	exchangeID string
	bodyText   string
}

// drainPendingFTSBatch indexes at most one bounded batch. The write
// transaction is opened with BEGIN IMMEDIATE so a read-then-write upgrade can
// never fail with SQLITE_BUSY_SNAPSHOT while a concurrent record commits.
func (t *Traffic) drainPendingFTSBatch() (int64, error) {
	t.ftsMu.Lock()
	hook := t.ftsHook
	t.ftsMu.Unlock()
	if hook != nil {
		hook()
	}
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return 0, err
	}
	finished := false
	defer func() {
		if !finished {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	rows, err := conn.QueryContext(ctx, `SELECT exchange_id, body_text FROM ex_fts_pending ORDER BY queued_at, rowid LIMIT ?`, ftsDrainBatchSize)
	if err != nil {
		return 0, err
	}
	var batch []pendingFTSRow
	for rows.Next() {
		var row pendingFTSRow
		if err := rows.Scan(&row.exchangeID, &row.bodyText); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(batch) == 0 {
		if _, err := conn.ExecContext(ctx, `ROLLBACK`); err != nil {
			return 0, err
		}
		finished = true
		return 0, nil
	}

	var processed int64
	for _, row := range batch {
		var rowID string
		err := conn.QueryRowContext(ctx, `SELECT rowid FROM exchanges WHERE id=?`, row.exchangeID).Scan(&rowID)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := conn.ExecContext(ctx, `DELETE FROM ex_fts_pending WHERE exchange_id=?`, row.exchangeID); err != nil {
				return 0, err
			}
			processed++
			continue
		}
		if err != nil {
			return 0, err
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, row.bodyText); err != nil {
			return 0, fmt.Errorf("index exchange %s: %w", row.exchangeID, err)
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM ex_fts_pending WHERE exchange_id=?`, row.exchangeID); err != nil {
			return 0, err
		}
		processed++
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return 0, err
	}
	finished = true
	return processed, nil
}

// notePendingFTSQueued records newly queued work after the exchange transaction
// commits and wakes the worker.
func (t *Traffic) notePendingFTSQueued(count int64) {
	if t == nil || count <= 0 {
		return
	}
	t.ftsMu.Lock()
	t.ftsQueued += count
	t.ftsMu.Unlock()
	t.wakeAsyncIndexer()
}

// notePendingFTSDrained advances the barrier and wakes body searches.
func (t *Traffic) notePendingFTSDrained(count int64) {
	if t == nil || count <= 0 {
		return
	}
	t.ftsMu.Lock()
	t.ftsDrained += count
	if t.ftsProgress != nil {
		close(t.ftsProgress)
		t.ftsProgress = make(chan struct{})
	}
	t.ftsMu.Unlock()
}

func (t *Traffic) wakeAsyncIndexer() {
	t.ftsMu.Lock()
	wake := t.ftsWake
	t.ftsMu.Unlock()
	if wake == nil {
		return
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

// waitForPendingFTS blocks a body search until every entry already queued at
// the start of the search has been drained (or the 30s ceiling expires).
func (t *Traffic) waitForPendingFTS() {
	if t == nil || t.db == nil || !t.fts {
		return
	}
	t.ftsMu.Lock()
	target := t.ftsQueued
	drained := t.ftsDrained
	progress := t.ftsProgress
	barrierHook := t.ftsBarrier
	t.ftsMu.Unlock()
	if drained >= target || progress == nil {
		return
	}
	if barrierHook != nil {
		barrierHook()
	}
	timer := time.NewTimer(ftsSearchBarrierTimeout)
	defer timer.Stop()
	for {
		t.ftsMu.Lock()
		if t.ftsDrained >= target {
			t.ftsMu.Unlock()
			return
		}
		progress = t.ftsProgress
		t.ftsMu.Unlock()
		if progress == nil {
			return
		}
		select {
		case <-progress:
		case <-t.closed:
			return
		case <-timer.C:
			log.Printf("[traffic] a body search waited %s for %d queued full-text entries; using the indexed subset", ftsSearchBarrierTimeout, target)
			return
		}
	}
}

// ftsTermReady reports whether term will be served by the trigram index.
func (t *Traffic) ftsTermReady(term string) bool {
	return t != nil && t.fts && utf8.RuneCountInString(strings.TrimSpace(term)) >= minTrigram
}

// setFTSHookForTest installs a deterministic synchronization hook used by tests
// to pause the worker before a drain batch. It is safe to call after Open.
func (t *Traffic) setFTSHookForTest(hook func()) {
	t.ftsMu.Lock()
	t.ftsHook = hook
	t.ftsMu.Unlock()
}

func (t *Traffic) setFTSBarrierHookForTest(hook func()) {
	t.ftsMu.Lock()
	t.ftsBarrier = hook
	t.ftsMu.Unlock()
}
