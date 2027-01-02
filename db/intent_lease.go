package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func newIntentLeaseOwner() (string, error) {
	var randomBytes [16]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		return "", err
	}
	randomBytes[6] = (randomBytes[6] & 0x0f) | 0x40
	randomBytes[8] = (randomBytes[8] & 0x3f) | 0x80
	return hex.EncodeToString(randomBytes[0:4]) + "-" + hex.EncodeToString(randomBytes[4:6]) + "-" +
		hex.EncodeToString(randomBytes[6:8]) + "-" + hex.EncodeToString(randomBytes[8:10]) + "-" +
		hex.EncodeToString(randomBytes[10:16]), nil
}

func (exploration *ExplorationStore) ClaimIntentLease(id, worker string) (*IntentLease, bool, error) {
	fencingToken, err := newIntentLeaseOwner()
	if err != nil {
		return nil, false, err
	}
	var lease *IntentLease
	var claimed bool
	err = exploration.store.withTransaction("claim intent lease", func(txApp core.App) error {
		lease = nil
		claimed = false
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp} && kind = 'intent' && state = 'open'",
			dbx.Params{"id": id, "exp": exploration.explorationID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		expiresAt := time.Now().UTC().Add(IntentLeaseTTL)
		record.Set("state", "running")
		record.Set("owner", worker)
		record.Set("claim_owner", fencingToken)
		record.Set("claim_expires_at", formatPBTime(expiresAt))
		if err := txApp.Save(record); err != nil {
			return err
		}
		lease = &IntentLease{IntentID: id, Owner: fencingToken, ExpiresAt: expiresAt}
		claimed = true
		return nil
	})
	return lease, claimed, err
}

func (exploration *ExplorationStore) HeartbeatIntentLease(id, owner string) (bool, error) {
	return exploration.HeartbeatIntentLeaseWithTTL(id, owner, IntentLeaseTTL)
}

func (exploration *ExplorationStore) HeartbeatIntentLeaseWithTTL(id, owner string, ttl time.Duration) (bool, error) {
	if owner == "" || ttl <= 0 {
		return false, nil
	}
	updated := false
	err := exploration.store.withTransaction("heartbeat intent lease", func(txApp core.App) error {
		updated = false
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp} && kind = 'intent' && state = 'running' && claim_owner = {:owner}",
			dbx.Params{"id": id, "exp": exploration.explorationID, "owner": owner},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("claim_expires_at", formatPBTime(time.Now().UTC().Add(ttl)))
		if err := txApp.Save(record); err != nil {
			return err
		}
		updated = true
		return nil
	})
	return updated, err
}

func (exploration *ExplorationStore) CompareAndSetIntentStateFenced(id, expected, state, owner string) (bool, error) {
	return exploration.CompareAndSetIntentStateFencedWithReason(id, expected, state, owner, "")
}

func (exploration *ExplorationStore) CompareAndSetIntentStateFencedWithReason(id, expected, state, owner, blockedReason string) (bool, error) {
	if owner == "" {
		return false, nil
	}
	changed := false
	err := exploration.store.withTransaction("compare and set fenced intent state", func(txApp core.App) error {
		changed = false
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp} && kind = 'intent' && state = {:expected} && claim_owner = {:owner}",
			dbx.Params{"id": id, "exp": exploration.explorationID, "expected": expected, "owner": owner},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("state", state)
		if state == "blocked" {
			record.Set("blocked_reason", blockedReason)
		} else {
			record.Set("blocked_reason", "")
		}
		record.Set("claim_owner", "")
		record.Set("claim_expires_at", "")
		record.Set("content_version", record.GetInt("content_version")+1)
		if state == "done" || state == "blocked" || state == "exhausted" || state == "stopped" || state == "deleted" {
			record.Set("completed_at", pbNow())
		} else {
			record.Set("completed_at", "")
		}
		if err := txApp.Save(record); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed, err
}

func (exploration *ExplorationStore) ReopenExpiredIntentLeases() (int64, error) {
	var reopened int64
	err := exploration.store.withTransaction("reopen expired intent leases", func(txApp core.App) error {
		reopened = 0
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = 'intent' AND state = 'running'
  AND (COALESCE(claim_expires_at, '') = '' OR claim_expires_at <= {:now})
ORDER BY seq`).Bind(dbx.Params{"exp": exploration.explorationID, "now": pbNow()}).Rows()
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
			record, err := txApp.FindRecordById("exploration_nodes", id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			record.Set("state", "open")
			record.Set("completed_at", "")
			record.Set("blocked_reason", "")
			record.Set("owner", "")
			record.Set("claim_owner", "")
			record.Set("claim_expires_at", "")
			record.Set("content_version", record.GetInt("content_version")+1)
			if err := txApp.Save(record); err != nil {
				return err
			}
			reopened++
		}
		return nil
	})
	if err == nil {
		exploration.store.logMessage("[db] reopened expired intent leases exploration=%s count=%d", exploration.explorationID, reopened)
	}
	return reopened, err
}

func (exploration *ExplorationStore) DiscardOpenIntent(id string) error {
	return exploration.store.withTransaction("discard open intent", func(txApp core.App) error {
		activities, err := txApp.FindRecordsByFilter(
			"activity",
			"exploration_id = {:exp} && node_id = {:node}",
			"", 0, 0,
			dbx.Params{"exp": exploration.explorationID, "node": id},
		)
		if err != nil {
			return err
		}
		for _, activity := range activities {
			if err := txApp.Delete(activity); err != nil {
				return err
			}
		}
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp} && kind = 'intent' && state = 'open'",
			dbx.Params{"id": id, "exp": exploration.explorationID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("open intent %s was not available for admission rollback", id)
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}
