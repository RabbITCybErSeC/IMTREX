package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// Intent claim lease defaults: workers heartbeat every 15s and the claim
// expires after 90s without a heartbeat.
const (
	IntentLeaseHeartbeat = 15 * time.Second
	IntentLeaseTTL       = 90 * time.Second
)

// IntentLease is one active fenced claim on an intent node.
type IntentLease struct {
	IntentID  int64
	Owner     string
	ExpiresAt time.Time
}

func newIntentLeaseOwner() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" +
		hex.EncodeToString(b[10:16]), nil
}

// ClaimIntentLease atomically moves an open intent to running with a fresh
// fencing token and a 90s lease. The worker display label is stored in owner.
func (s *ExplorationStore) ClaimIntentLease(id int64, worker string) (*IntentLease, bool, error) {
	fencingToken, err := newIntentLeaseOwner()
	if err != nil {
		return nil, false, err
	}
	lease := &IntentLease{IntentID: id, Owner: fencingToken}
	err = s.db.QueryRow(`
UPDATE exploration_nodes
   SET state='running', owner=$2, claim_owner=$3,
       claim_expires_at = now() + make_interval(secs => $4)
 WHERE id=$1 AND exploration_id=$5 AND kind='intent' AND state='open'
RETURNING claim_expires_at`, id, worker, fencingToken, IntentLeaseTTL.Seconds(), s.expID).
		Scan(&lease.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return lease, true, nil
}

// HeartbeatIntentLease extends the lease only while the caller still owns it.
func (s *ExplorationStore) HeartbeatIntentLease(id int64, owner string) (bool, error) {
	return s.HeartbeatIntentLeaseWithTTL(id, owner, IntentLeaseTTL)
}

// HeartbeatIntentLeaseWithTTL is HeartbeatIntentLease with an explicit TTL
// (used by tests or callers that need a shorter/longer window).
func (s *ExplorationStore) HeartbeatIntentLeaseWithTTL(id int64, owner string, ttl time.Duration) (bool, error) {
	if owner == "" || ttl <= 0 {
		return false, nil
	}
	res, err := s.db.Exec(`
UPDATE exploration_nodes
   SET claim_expires_at = now() + make_interval(secs => $3)
 WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running' AND claim_owner=$4`,
		id, s.expID, ttl.Seconds(), owner)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// CompareAndSetIntentStateFenced transitions one running/owned intent only when
// the expected state and fencing token both still match. Any transition clears
// the claim lease so an expired lease can no longer be reopened or overwritten.
func (s *ExplorationStore) CompareAndSetIntentStateFenced(id int64, expected, state, owner string) (bool, error) {
	return s.CompareAndSetIntentStateFencedWithReason(id, expected, state, owner, "")
}

// CompareAndSetIntentStateFencedWithReason is the fenced transition with an
// explicit blocked_reason for the blocked state.
func (s *ExplorationStore) CompareAndSetIntentStateFencedWithReason(id int64, expected, state, owner, blockedReason string) (bool, error) {
	if owner == "" {
		return false, nil
	}
	terminal := state == "done" || state == "blocked" || state == "exhausted" || state == "stopped" || state == "deleted"
	res, err := s.db.Exec(`
UPDATE exploration_nodes
   SET state=$1, blocked_reason=CASE WHEN $1='blocked' THEN NULLIF($7,'') ELSE NULL END,
       claim_owner=NULL, claim_expires_at=NULL,
       content_version=content_version+1,
       completed_at = CASE WHEN $6 THEN now() ELSE NULL END
 WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4 AND claim_owner=$5`,
		state, id, s.expID, expected, owner, terminal, blockedReason)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReopenExpiredIntentLeases returns running intents whose lease expired (or that
// predate leases) to the open frontier. Unexpired active claims are left alone.
func (s *ExplorationStore) ReopenExpiredIntentLeases() (int64, error) {
	res, err := s.db.Exec(`
UPDATE exploration_nodes
   SET state='open', completed_at=NULL, blocked_reason=NULL,
       owner=NULL, claim_owner=NULL, claim_expires_at=NULL,
       content_version=content_version+1
 WHERE exploration_id=$1 AND kind='intent' AND state='running'
   AND (claim_expires_at IS NULL OR claim_expires_at <= now())`, s.expID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
