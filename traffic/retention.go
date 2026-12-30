package traffic

import (
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"
)

// DefaultTrafficRetentionDays is the setting's default: zero keeps traffic
// forever until an operator configures an age limit.
const DefaultTrafficRetentionDays = 0

// DeleteOlderThan removes exchanges recorded before cutoff together with their
// bodies, blob references, full-text index rows and legacy host trees, then
// runs blob GC and incremental index reclamation. Finding evidence snapshots
// live in their own evidence store and are never touched here.
func (t *Traffic) DeleteOlderThan(cutoff any) (int64, error) {
	if t == nil || t.db == nil {
		return 0, errors.New("traffic recording storage is unavailable")
	}
	cutoffUnix, err := retentionCutoffUnix(cutoff)
	if err != nil {
		return 0, err
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()

	trees, err := t.retentionTrees(cutoffUnix)
	if err != nil {
		return 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	deleted, err := t.deleteWhere(tx, `ts < ?`, cutoffUnix)
	if err != nil {
		return 0, err
	}
	stageDir, moves, err := t.stageTrees(trees)
	if err != nil {
		return 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	t.reapStage(stageDir)
	if deleted > 0 {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

// retentionCutoffUnix accepts a time.Time or a Unix-seconds integer cutoff.
func retentionCutoffUnix(cutoff any) (int64, error) {
	switch value := cutoff.(type) {
	case time.Time:
		return value.Unix(), nil
	case *time.Time:
		if value == nil {
			return 0, errors.New("retention cutoff is nil")
		}
		return value.Unix(), nil
	case int64:
		return value, nil
	case int:
		return int64(value), nil
	case uint64:
		return int64(value), nil
	default:
		return 0, fmt.Errorf("unsupported retention cutoff type %T", cutoff)
	}
}

// retentionTrees resolves every legacy directory owned exclusively by rows
// older than cutoff. Hosts that still have newer rows keep their host tree but
// old exchange subdirectories with a recorded legacy path can still be staged.
func (t *Traffic) retentionTrees(cutoffUnix int64) ([]string, error) {
	rows, err := t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE ts < ?`, cutoffUnix)
	if err != nil {
		return nil, err
	}
	var hosts []string
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			rows.Close()
			return nil, err
		}
		hosts = append(hosts, host)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	var dirs []string
	wholeHostDirs := map[string]struct{}{}
	for _, host := range hosts {
		var newer int
		if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=? AND ts >= ?`, host, cutoffUnix).Scan(&newer); err != nil {
			return nil, err
		}
		if newer > 0 {
			continue
		}
		dir := filepath.Join(t.dir, sanitize(host))
		dirs = append(dirs, dir)
		wholeHostDirs[filepath.Clean(dir)] = struct{}{}
	}

	pathRows, err := t.db.Query(`SELECT DISTINCT path FROM exchanges WHERE ts < ? AND path<>''`, cutoffUnix)
	if err != nil {
		return nil, err
	}
	for pathRows.Next() {
		var rel string
		if err := pathRows.Scan(&rel); err != nil {
			pathRows.Close()
			return nil, err
		}
		rel = strings.TrimSpace(rel)
		if rel == "" || !filepath.IsLocal(rel) {
			continue
		}
		dir := filepath.Clean(filepath.Join(t.dir, rel))
		covered := false
		for hostDir := range wholeHostDirs {
			if pathWithin(hostDir, dir) {
				covered = true
				break
			}
		}
		if !covered {
			dirs = append(dirs, dir)
		}
	}
	if err := pathRows.Err(); err != nil {
		pathRows.Close()
		return nil, err
	}
	pathRows.Close()
	return dirs, nil
}

// StartRetentionSweep launches the single background hourly retention sweep.
// The callback is read on every tick so runtime setting changes take effect
// without restarting the loop. The goroutine stops when Close closes t.closed.
func (t *Traffic) StartRetentionSweep(interval time.Duration, retentionDays func() int) {
	if t == nil || interval <= 0 || retentionDays == nil {
		return
	}
	t.retentionOnce.Do(func() {
		t.reaping.Go(func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-t.closed:
					return
				case <-ticker.C:
					t.runRetentionSweepOnce(retentionDays)
				}
			}
		})
	})
}

func (t *Traffic) runRetentionSweepOnce(retentionDays func() int) {
	if t == nil || t.stopping() {
		return
	}
	days := retentionDays()
	if days <= 0 {
		return
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	if _, err := t.DeleteOlderThan(cutoff); err != nil && !t.stopping() {
		log.Printf("[traffic] scheduled retention sweep failed: %v", err)
	}
}

// RunRetention applies the configured retention window immediately.
func (t *Traffic) RunRetention(days int) (int64, error) {
	if days <= 0 {
		return 0, nil
	}
	return t.DeleteOlderThan(time.Now().Add(-time.Duration(days) * 24 * time.Hour))
}
