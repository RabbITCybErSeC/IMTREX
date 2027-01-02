package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type StampOp struct {
	ID    string
	Set   bool
	Round int64
}

func (exploration *ExplorationStore) BumpRound() (int64, error) {
	var round int64
	err := exploration.store.withTransaction("bump exploration round", func(txApp core.App) error {
		record, err := txApp.FindRecordById("explorations", exploration.explorationID)
		if err != nil {
			return err
		}
		round = record.GetInt64("round_no") + 1
		record.Set("round_no", round)
		return txApp.Save(record)
	})
	return round, err
}

func (exploration *ExplorationStore) RoundNo() (int64, error) {
	var round int64
	err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(round_no, 0) FROM explorations WHERE id = {:id}`,
	).Bind(dbx.Params{"id": exploration.explorationID}).Row(&round)
	return round, err
}

func (exploration *ExplorationStore) ColdStamps() (map[string]*int64, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT id, cold_since_round FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind IN ('intent','fact')`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*int64{}
	for rows.Next() {
		var id string
		var stamp int64
		if err := rows.Scan(&id, &stamp); err != nil {
			return nil, err
		}
		if stamp > 0 {
			value := stamp
			out[id] = &value
		} else {
			out[id] = nil
		}
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) ApplyStampOps(ops []StampOp) error {
	if len(ops) == 0 {
		return nil
	}
	return exploration.store.withTransaction("apply cold stamps", func(txApp core.App) error {
		for _, op := range ops {
			if op.ID == "" {
				continue
			}
			record, err := findExplorationNode(txApp, exploration.explorationID, op.ID)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if op.Set {
				record.Set("cold_since_round", op.Round)
			} else {
				record.Set("cold_since_round", -1)
			}
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func (exploration *ExplorationStore) ContentVersions() (map[string]int, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT id, content_version FROM exploration_nodes WHERE exploration_id = {:exp}`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var version int
		if err := rows.Scan(&id, &version); err != nil {
			return nil, err
		}
		out[id] = version
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) ActiveDigests() ([]*Node, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + `
FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = {:kind} AND state = {:state}
ORDER BY seq`).Bind(dbx.Params{
		"exp": exploration.explorationID, "kind": KindDigest, "state": StateDigestActive,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExplorationNodes(rows)
}

func (exploration *ExplorationStore) AddDigest(payload map[string]any, memberIDs []string) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode digest payload: %w", err)
	}
	var id string
	err = exploration.store.withTransaction("add digest", func(txApp core.App) error {
		record, err := createRecord(txApp, "exploration_nodes", map[string]any{
			"exploration_id": exploration.explorationID,
			"kind":           KindDigest,
			"payload":        string(raw),
			"priority":       0,
			"state":          StateDigestActive,
			"origin":         "compactor",
		})
		if err != nil {
			return err
		}
		id = record.Id
		for _, memberID := range memberIDs {
			if memberID == id || memberID == "" {
				continue
			}
			if err := saveExplorationEdge(txApp, exploration.explorationID, id, RelCovers, memberID); err != nil {
				return err
			}
		}
		return nil
	})
	return id, err
}

func (exploration *ExplorationStore) CoveredMembers() (map[string]string, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT edge.dst_id, edge.src_id
FROM exploration_edges edge
JOIN exploration_nodes digest ON digest.id = edge.src_id AND digest.exploration_id = edge.exploration_id
WHERE edge.exploration_id = {:exp} AND edge.rel = {:rel}
  AND digest.kind = {:kind} AND digest.state = {:state}
ORDER BY digest.seq, digest.id`).Bind(dbx.Params{
		"exp": exploration.explorationID, "rel": RelCovers, "kind": KindDigest, "state": StateDigestActive,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var memberID, digestID string
		if err := rows.Scan(&memberID, &digestID); err != nil {
			return nil, err
		}
		if _, seen := out[memberID]; !seen {
			out[memberID] = digestID
		}
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) DigestMembers(digestID string) ([]string, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT dst_id FROM exploration_edges
WHERE exploration_id = {:exp} AND src_id = {:src} AND rel = {:rel}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "src": digestID, "rel": RelCovers,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, rows.Err()
}

func (exploration *ExplorationStore) SupersedeDigests(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return exploration.store.withTransaction("supersede digests", func(txApp core.App) error {
		for _, id := range ids {
			edges, err := txApp.FindRecordsByFilter(
				"exploration_edges",
				"exploration_id = {:exp} && src_id = {:src} && rel = {:rel}",
				"", 0, 0,
				dbx.Params{"exp": exploration.explorationID, "src": id, "rel": RelCovers},
			)
			if err != nil {
				return err
			}
			for _, edge := range edges {
				if err := txApp.Delete(edge); err != nil {
					return err
				}
			}
			record, err := txApp.FindFirstRecordByFilter(
				"exploration_nodes",
				"id = {:id} && exploration_id = {:exp} && kind = {:kind}",
				dbx.Params{"id": id, "exp": exploration.explorationID, "kind": KindDigest},
			)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			record.Set("state", StateDigestSuperseded)
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func (exploration *ExplorationStore) NodeAssets(ids []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(ids) == 0 {
		return out, nil
	}
	params := dbx.Params{"exp": exploration.explorationID}
	placeholders := make([]string, 0, len(ids))
	for index, id := range ids {
		name := fmt.Sprintf("node%d", index)
		params[name] = id
		placeholders = append(placeholders, "{:"+name+"}")
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT anchor.node_id, anchor.asset_id
FROM exploration_anchors anchor
JOIN exploration_nodes node ON node.id = anchor.node_id
WHERE node.exploration_id = {:exp} AND anchor.node_id IN (` + strings.Join(placeholders, ",") + `)
ORDER BY anchor.rowid`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID, assetID string
		if err := rows.Scan(&nodeID, &assetID); err != nil {
			return nil, err
		}
		out[nodeID] = append(out[nodeID], assetID)
	}
	return out, rows.Err()
}
