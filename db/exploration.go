package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const explorationNodeColumns = `id, seq, kind, COALESCE(payload, '{}'), priority, state,
	COALESCE(origin, ''), COALESCE(owner, ''), COALESCE(blocked_reason, ''),
	COALESCE(delete_reason, ''), COALESCE(created, ''), COALESCE(source, ''),
	COALESCE(provenance_tool_result_id, ''), verified, COALESCE(verification_note, '')`

const activityColumns = `id, seq, COALESCE(node_id, ''), COALESCE(worker, ''), COALESCE(kind, ''),
	COALESCE(tool, ''), COALESCE(tool_use_id, ''), is_error, COALESCE(summary, ''),
	COALESCE(metadata, '{}'), COALESCE(created, ''), input_tokens, output_tokens,
	cache_read_tokens, cache_write_tokens, main_seg`

const activityJoinedColumns = `activity.id, activity.seq, COALESCE(activity.node_id, ''), COALESCE(activity.worker, ''),
	COALESCE(activity.kind, ''), COALESCE(activity.tool, ''), COALESCE(activity.tool_use_id, ''), activity.is_error,
	COALESCE(activity.summary, ''), COALESCE(activity.metadata, '{}'), COALESCE(activity.created, ''),
	activity.input_tokens, activity.output_tokens, activity.cache_read_tokens, activity.cache_write_tokens, activity.main_seg`

const traceColumns = `id, seq, COALESCE(node_id, ''), COALESCE(worker, ''), COALESCE(kind, ''),
	COALESCE(tool, ''), is_error, COALESCE(summary, '')`

const traceJoinedColumns = `activity.id, activity.seq, COALESCE(activity.node_id, ''), COALESCE(activity.worker, ''),
	COALESCE(activity.kind, ''), COALESCE(activity.tool, ''), activity.is_error, COALESCE(activity.summary, '')`

type tokenUsageBucket struct {
	Day   time.Time
	Usage TokenUsage
}

func (store *Store) CreateExploration(description, goal string) (string, error) {
	var id string
	err := store.withTransaction("create exploration", func(txApp core.App) error {
		record, err := createRecord(txApp, "explorations", map[string]any{
			"description": description,
			"goal":        goal,
			"status":      "open",
			"round_no":    0,
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

func (store *Store) Exploration(explorationID string) *ExplorationStore {
	return &ExplorationStore{store: store, explorationID: explorationID}
}

func (exploration *ExplorationStore) ID() string {
	return exploration.explorationID
}

func (exploration *ExplorationStore) Root() (description, goal string, err error) {
	err = exploration.store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(description, ''), COALESCE(goal, '') FROM explorations WHERE id = {:id}`,
	).Bind(dbx.Params{"id": exploration.explorationID}).Row(&description, &goal)
	return description, goal, err
}

func (exploration *ExplorationStore) AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []string) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode node payload: %w", err)
	}
	var id string
	err = exploration.store.withTransaction("add exploration node", func(txApp core.App) error {
		record, err := createRecord(txApp, "exploration_nodes", map[string]any{
			"exploration_id": exploration.explorationID,
			"kind":           kind,
			"payload":        string(raw),
			"priority":       priority,
			"state":          state,
			"origin":         origin,
		})
		if err != nil {
			return err
		}
		id = record.Id
		for _, assetID := range anchors {
			if err := saveExplorationAnchor(txApp, id, assetID); err != nil {
				return err
			}
		}
		return nil
	})
	return id, err
}

func (exploration *ExplorationStore) AddFactNode(payload map[string]any, priority int, state string, anchors []string, provenance FactProvenance) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode fact payload: %w", err)
	}
	origin := strings.TrimSpace(provenance.Origin)
	if origin == "" {
		origin = "worker"
	}
	source := strings.TrimSpace(provenance.Source)
	if source == "" {
		source = "inference"
	}
	var id string
	err = exploration.store.withTransaction("add fact node", func(txApp core.App) error {
		record, err := createRecord(txApp, "exploration_nodes", map[string]any{
			"exploration_id":            exploration.explorationID,
			"kind":                      KindFact,
			"payload":                   string(raw),
			"priority":                  priority,
			"state":                     state,
			"origin":                    origin,
			"source":                    source,
			"provenance_tool_result_id": provenance.ToolResultID,
			"verified":                  provenance.Verified,
			"verification_note":         provenance.VerificationNote,
		})
		if err != nil {
			return err
		}
		id = record.Id
		for _, assetID := range anchors {
			if err := saveExplorationAnchor(txApp, id, assetID); err != nil {
				return err
			}
		}
		return nil
	})
	return id, err
}

func (exploration *ExplorationStore) FindingStatusForNode(nodeID string) (string, error) {
	var status string
	err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(status, '') FROM findings WHERE node_id = {:node} ORDER BY seq DESC LIMIT 1`,
	).Bind(dbx.Params{"node": nodeID}).Row(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return status, err
}

func (exploration *ExplorationStore) AddIntent(payload map[string]any, priority int, anchors []string, origin string) (string, error) {
	if origin == "" {
		origin = "planner"
	}
	return exploration.AddNode(KindIntent, payload, priority, "open", origin, anchors)
}

func (exploration *ExplorationStore) AddGoal(payload map[string]any, origin string) (string, error) {
	return exploration.AddNode(KindGoal, payload, 0, "open", origin, nil)
}

func (exploration *ExplorationStore) OriginFactID() (string, error) {
	var id string
	err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT id FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = 'fact' AND state = 'origin'
ORDER BY seq LIMIT 1`).Bind(dbx.Params{"exp": exploration.explorationID}).Row(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (exploration *ExplorationStore) Anchor(nodeID, assetID string) error {
	if nodeID == "" || assetID == "" {
		return nil
	}
	return exploration.store.withTransaction("anchor exploration node", func(txApp core.App) error {
		return saveExplorationAnchor(txApp, nodeID, assetID)
	})
}

func (exploration *ExplorationStore) Link(from, rel, to string) error {
	return exploration.store.withTransaction("link exploration edge", func(txApp core.App) error {
		return saveExplorationEdge(txApp, exploration.explorationID, from, rel, to)
	})
}

func (exploration *ExplorationStore) SetNodeState(id, state string) error {
	return exploration.store.withTransaction("set exploration node state", func(txApp core.App) error {
		record, err := findExplorationNode(txApp, exploration.explorationID, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("state", state)
		record.Set("blocked_reason", "")
		record.Set("content_version", record.GetInt("content_version")+1)
		return txApp.Save(record)
	})
}

func (exploration *ExplorationStore) UpdateGoalPayload(id, text, vulnclass string) error {
	payload := map[string]any{"text": text}
	if vulnclass != "" {
		payload["vulnclass"] = vulnclass
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode goal payload: %w", err)
	}
	return exploration.store.withTransaction("update goal payload", func(txApp core.App) error {
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp} && kind = 'goal'",
			dbx.Params{"id": id, "exp": exploration.explorationID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("the goal does not exist")
		}
		if err != nil {
			return err
		}
		record.Set("payload", string(raw))
		return txApp.Save(record)
	})
}

func (exploration *ExplorationStore) DeleteGoal(id string) error {
	return exploration.store.withTransaction("delete goal node", func(txApp core.App) error {
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp} && kind = 'goal'",
			dbx.Params{"id": id, "exp": exploration.explorationID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("the goal does not exist")
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}

func (exploration *ExplorationStore) ResetRunningIntents() (int64, error) {
	return exploration.ReopenExpiredIntentLeases()
}

func (exploration *ExplorationStore) TaskAllowsAutomaticRevival(taskID string) (bool, error) {
	if taskID == "" {
		return true, nil
	}
	var status string
	var settings TaskBudgetSettings
	var quietMode int
	err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(status, ''), COALESCE(token_budget, 0), COALESCE(turn_budget, 0),
       COALESCE(intent_token_budget, 0), COALESCE(intent_turn_budget, 0),
       COALESCE(wrapup_reserve_tokens, 0), COALESCE(wrapup_reserve_turns, 0),
       COALESCE(quiet_mode, 0)
FROM tasks WHERE id = {:id} AND deleted_at = ''`).Bind(dbx.Params{"id": taskID}).Row(
		&status, &settings.TokenBudget, &settings.TurnBudget,
		&settings.IntentTokenBudget, &settings.IntentTurnBudget,
		&settings.WrapupReserveTokens, &settings.WrapupReserveTurns, &quietMode,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	settings.QuietMode = quietMode != 0
	if status == "timeout" {
		return false, nil
	}
	if settings.TokenBudget <= 0 && settings.TurnBudget <= 0 {
		return true, nil
	}
	var tokens int64
	var turns int
	if err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(SUM(COALESCE(input_tokens,0)+COALESCE(output_tokens,0)+COALESCE(cache_read,0)+COALESCE(cache_write,0)), 0),
       COUNT(*)
FROM llm_usage
WHERE task_id = {:task} AND worker IN ('planner','worker','judge','compactor')`,
	).Bind(dbx.Params{"task": taskID}).Row(&tokens, &turns); err != nil {
		return true, err
	}
	if settings.TokenBudget > 0 {
		reserve := settings.WrapupReserveTokens
		if reserve <= 0 {
			reserve = settings.TokenBudget * 10 / 100
			if reserve < 1 {
				reserve = 1
			}
		}
		if tokens >= settings.TokenBudget+reserve {
			return false, nil
		}
	}
	if settings.TurnBudget > 0 {
		reserve := settings.WrapupReserveTurns
		if reserve <= 0 {
			reserve = 1
		}
		if turns >= settings.TurnBudget+reserve {
			return false, nil
		}
	}
	return true, nil
}

func (exploration *ExplorationStore) ReopenIntent(id string) (bool, error) {
	changed := false
	err := exploration.store.withTransaction("reopen intent", func(txApp core.App) error {
		changed = false
		var foundID string
		err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM exploration_nodes
WHERE id = {:id} AND exploration_id = {:exp} AND kind = 'intent'
  AND state IN ('blocked','exhausted','stopped')`).Bind(dbx.Params{"id": id, "exp": exploration.explorationID}).Row(&foundID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record, err := txApp.FindRecordById("exploration_nodes", foundID)
		if err != nil {
			return err
		}
		record.Set("state", "open")
		record.Set("completed_at", "")
		record.Set("blocked_reason", "")
		if err := txApp.Save(record); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed, err
}

func (exploration *ExplorationStore) ReopenBlockedIntents() (int64, error) {
	var reopened int64
	err := exploration.store.withTransaction("reopen blocked intents", func(txApp core.App) error {
		reopened = 0
		records, err := txApp.FindRecordsByFilter(
			"exploration_nodes",
			"exploration_id = {:exp} && kind = 'intent' && state = 'blocked'",
			"", 0, 0,
			dbx.Params{"exp": exploration.explorationID},
		)
		if err != nil {
			return err
		}
		for _, record := range records {
			record.Set("state", "open")
			record.Set("completed_at", "")
			record.Set("blocked_reason", "")
			if err := txApp.Save(record); err != nil {
				return err
			}
			reopened++
		}
		return nil
	})
	return reopened, err
}

func (exploration *ExplorationStore) SetIntentState(id, state string) error {
	return exploration.store.withTransaction("set intent state", func(txApp core.App) error {
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp} && kind = 'intent'",
			dbx.Params{"id": id, "exp": exploration.explorationID},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		terminal := intentStateTerminal(state)
		record.Set("state", state)
		record.Set("blocked_reason", "")
		record.Set("content_version", record.GetInt("content_version")+1)
		if terminal {
			record.Set("completed_at", pbNow())
		} else {
			record.Set("completed_at", "")
		}
		return txApp.Save(record)
	})
}

func (exploration *ExplorationStore) CompareAndSetIntentState(id, expected, state string) (bool, error) {
	changed := false
	err := exploration.store.withTransaction("compare and set intent state", func(txApp core.App) error {
		changed = false
		record, err := txApp.FindFirstRecordByFilter(
			"exploration_nodes",
			"id = {:id} && exploration_id = {:exp} && kind = 'intent' && state = {:expected}",
			dbx.Params{"id": id, "exp": exploration.explorationID, "expected": expected},
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		terminal := intentStateTerminal(state)
		record.Set("state", state)
		record.Set("blocked_reason", "")
		record.Set("content_version", record.GetInt("content_version")+1)
		if terminal {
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

func intentStateTerminal(state string) bool {
	return state == "done" || state == "blocked" || state == "exhausted" || state == "stopped" || state == "deleted"
}

func (exploration *ExplorationStore) SoftDeleteIntent(id, reason string) (string, error) {
	var summary string
	err := exploration.store.withTransaction("soft delete intent", func(txApp core.App) error {
		summary = ""
		record, err := findExplorationNode(txApp, exploration.explorationID, id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("intent not found")
		}
		if err != nil {
			return err
		}
		if record.GetString("kind") != KindIntent {
			return fmt.Errorf("intent not found")
		}
		state := record.GetString("state")
		if state != "running" && state != "paused" && state != "open" {
			return fmt.Errorf("%w: intent state %s cannot be deleted", ErrIntentStateConflict, state)
		}
		record.Set("state", StateIntentDeleted)
		record.Set("delete_reason", reason)
		record.Set("blocked_reason", "")
		record.Set("content_version", record.GetInt("content_version")+1)
		record.Set("completed_at", pbNow())
		if err := txApp.Save(record); err != nil {
			return err
		}
		sessions, err := txApp.FindRecordsByFilter("side_question_sessions", "intent_id = {:id}", "", 0, 0, dbx.Params{"id": id})
		if err != nil {
			return err
		}
		for _, session := range sessions {
			if err := txApp.Delete(session); err != nil {
				return err
			}
		}
		var payload map[string]any
		if json.Unmarshal([]byte(rawJSONString(record.GetRaw("payload"))), &payload) == nil {
			if value, ok := payload["summary"].(string); ok {
				summary = value
			}
		}
		return nil
	})
	return summary, err
}

func (exploration *ExplorationStore) CancelIntent(id string) (IntentCleanup, error) {
	var cleanup IntentCleanup
	err := exploration.store.withTransaction("cancel intent", func(txApp core.App) error {
		cleanup = IntentCleanup{}
		var exists int
		if err := txApp.NonconcurrentDB().NewQuery(
			`SELECT 1 FROM exploration_nodes WHERE id = {:id} AND exploration_id = {:exp} AND kind = 'intent'`,
		).Bind(dbx.Params{"id": id, "exp": exploration.explorationID}).Row(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("intent not found")
			}
			return err
		}
		kinds := map[string]string{}
		protected := map[string]bool{}
		nodeRows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id, kind, state FROM exploration_nodes WHERE exploration_id = {:exp}`,
		).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
		if err != nil {
			return err
		}
		for nodeRows.Next() {
			var nodeID, kind, state string
			if err := nodeRows.Scan(&nodeID, &kind, &state); err != nil {
				nodeRows.Close()
				return err
			}
			kinds[nodeID] = kind
			if kind == KindGoal || (kind == KindFact && state == StateOrigin) {
				protected[nodeID] = true
			}
		}
		if err := nodeRows.Err(); err != nil {
			nodeRows.Close()
			return err
		}
		nodeRows.Close()

		parentsOf := map[string][]string{}
		downOf := map[string][]string{}
		edgeRows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id = {:exp}`,
		).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
		if err != nil {
			return err
		}
		for edgeRows.Next() {
			var sourceID, rel, targetID string
			if err := edgeRows.Scan(&sourceID, &rel, &targetID); err != nil {
				edgeRows.Close()
				return err
			}
			parentsOf[targetID] = append(parentsOf[targetID], sourceID)
			if rel == RelYields || rel == RelDerivedFrom {
				downOf[sourceID] = append(downOf[sourceID], targetID)
			}
		}
		if err := edgeRows.Err(); err != nil {
			edgeRows.Close()
			return err
		}
		edgeRows.Close()

		deleted := map[string]bool{id: true}
		for changed := true; changed; {
			changed = false
			for sourceID := range deleted {
				for _, targetID := range downOf[sourceID] {
					if deleted[targetID] || protected[targetID] {
						continue
					}
					exclusive := true
					for _, parentID := range parentsOf[targetID] {
						if !deleted[parentID] {
							exclusive = false
							break
						}
					}
					if exclusive {
						deleted[targetID] = true
						changed = true
					}
				}
			}
		}

		var ids, intentIDs, findingIDs []string
		for nodeID := range deleted {
			ids = append(ids, nodeID)
			switch kinds[nodeID] {
			case KindIntent:
				intentIDs = append(intentIDs, nodeID)
				cleanup.Intents++
			case KindFact:
				cleanup.Facts++
			case KindFinding:
				findingIDs = append(findingIDs, nodeID)
				cleanup.Findings++
			}
		}
		sort.Strings(ids)
		sort.Strings(intentIDs)
		sort.Strings(findingIDs)

		for _, intentID := range intentIDs {
			tokenBuckets, err := intentTokenRollup(txApp, exploration.explorationID, intentID)
			if err != nil {
				return err
			}
			activities, err := txApp.FindRecordsByFilter(
				"activity",
				"exploration_id = {:exp} && node_id = {:node}",
				"", 0, 0,
				dbx.Params{"exp": exploration.explorationID, "node": intentID},
			)
			if err != nil {
				return err
			}
			for _, activity := range activities {
				if err := txApp.Delete(activity); err != nil {
					return err
				}
				cleanup.Activities++
			}
			for _, bucket := range tokenBuckets {
				metadata, err := json.Marshal(map[string]any{
					"cancelled_intent_id": intentID,
					"token_day":           bucket.Day.Format(time.DateOnly),
					"token_rollup":        true,
				})
				if err != nil {
					return err
				}
				collection, err := txApp.FindCollectionByNameOrId("activity")
				if err != nil {
					return err
				}
				record := core.NewRecord(collection)
				record.Set("exploration_id", exploration.explorationID)
				record.Set("worker", "token-ledger")
				record.Set("kind", "result")
				record.Set("summary", fmt.Sprintf("token metering for cancelled intent %s", intentID))
				record.Set("metadata", string(metadata))
				record.Set("input_tokens", bucket.Usage.InputTokens)
				record.Set("output_tokens", bucket.Usage.OutputTokens)
				record.Set("cache_read_tokens", bucket.Usage.CacheReadTokens)
				record.Set("cache_write_tokens", bucket.Usage.CacheWriteTokens)
				record.SetRaw("created", formatPBTime(bucket.Day))
				if err := txApp.Save(record); err != nil {
					return err
				}
			}
			sessions, err := txApp.FindRecordsByFilter("side_question_sessions", "intent_id = {:id}", "", 0, 0, dbx.Params{"id": intentID})
			if err != nil {
				return err
			}
			for _, session := range sessions {
				if err := txApp.Delete(session); err != nil {
					return err
				}
			}
		}

		for _, findingID := range findingIDs {
			findings, err := txApp.FindRecordsByFilter("findings", "node_id = {:node}", "", 0, 0, dbx.Params{"node": findingID})
			if err != nil {
				return err
			}
			for _, finding := range findings {
				if err := txApp.Delete(finding); err != nil {
					return err
				}
			}
		}

		var removed int64
		for _, nodeID := range ids {
			record, err := findExplorationNode(txApp, exploration.explorationID, nodeID)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if err := txApp.Delete(record); err != nil {
				return err
			}
			removed++
		}
		if removed != int64(len(ids)) {
			return fmt.Errorf("intent cleanup changed concurrently")
		}
		return nil
	})
	return cleanup, err
}

func intentTokenRollup(txApp core.App, explorationID, intentID string) ([]tokenUsageBucket, error) {
	rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, COALESCE(created, '')
FROM activity
WHERE exploration_id = {:exp} AND node_id = {:node} AND kind IN ('usage','result')
ORDER BY seq`).Bind(dbx.Params{"exp": explorationID, "node": intentID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byDay := map[time.Time]TokenUsage{}
	add := func(at time.Time, usage TokenUsage) {
		if usage.InputTokens == 0 && usage.OutputTokens == 0 && usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
			return
		}
		utc := at.UTC()
		day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
		total := byDay[day]
		total.add(usage)
		byDay[day] = total
	}

	var pending TokenUsage
	var pendingAt time.Time
	hasPending := false
	for rows.Next() {
		var kind, createdAt string
		var input, output, read, write int
		if err := rows.Scan(&kind, &input, &output, &read, &write, &createdAt); err != nil {
			return nil, err
		}
		current := TokenUsage{InputTokens: input, OutputTokens: output, CacheReadTokens: read, CacheWriteTokens: write}
		hasCurrent := input != 0 || output != 0 || read != 0 || write != 0
		at := parsePBTime(createdAt)
		if kind == "usage" {
			if hasCurrent {
				pending, pendingAt, hasPending = current, at, true
			}
			continue
		}
		if hasCurrent {
			if hasPending {
				if input == 0 {
					current.InputTokens = pending.InputTokens
				}
				if output == 0 {
					current.OutputTokens = pending.OutputTokens
				}
				if read == 0 {
					current.CacheReadTokens = pending.CacheReadTokens
				}
				if write == 0 {
					current.CacheWriteTokens = pending.CacheWriteTokens
				}
			}
			add(at, current)
		} else if hasPending {
			add(at, pending)
		}
		pending, pendingAt, hasPending = TokenUsage{}, time.Time{}, false
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if hasPending {
		add(pendingAt, pending)
	}
	buckets := make([]tokenUsageBucket, 0, len(byDay))
	for day, usage := range byDay {
		buckets = append(buckets, tokenUsageBucket{Day: day, Usage: usage})
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Day.Before(buckets[j].Day) })
	return buckets, nil
}

func (tokenUsage *TokenUsage) add(other TokenUsage) {
	tokenUsage.InputTokens += other.InputTokens
	tokenUsage.OutputTokens += other.OutputTokens
	tokenUsage.CacheReadTokens += other.CacheReadTokens
	tokenUsage.CacheWriteTokens += other.CacheWriteTokens
}

func scanExplorationNode(row interface{ Scan(...any) error }) (*Node, error) {
	var node Node
	var payload, createdAt string
	var verified int
	if err := row.Scan(
		&node.ID, &node.Seq, &node.Kind, &payload, &node.Priority, &node.State,
		&node.Origin, &node.Owner, &node.BlockedReason, &node.DeleteReason, &createdAt,
		&node.Source, &node.ProvenanceToolResultID, &verified, &node.VerificationNote,
	); err != nil {
		return nil, err
	}
	node.Payload = json.RawMessage(payload)
	node.CreatedAt = parsePBTime(createdAt)
	node.Verified = verified != 0
	return &node, nil
}

func scanExplorationNodes(rows *dbx.Rows) ([]*Node, error) {
	out := []*Node{}
	for rows.Next() {
		node, err := scanExplorationNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, node)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) ListByKind(kind string, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + `
FROM exploration_nodes WHERE exploration_id = {:exp} AND kind = {:kind}
ORDER BY seq DESC LIMIT {:limit}`).Bind(dbx.Params{"exp": exploration.explorationID, "kind": kind, "limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExplorationNodes(rows)
}

func (exploration *ExplorationStore) ListByKindPage(kind string, beforeSeq int64, limit int) ([]*Node, bool, error) {
	if limit <= 0 {
		limit = 300
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + `
FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = {:kind} AND ({:before} <= 0 OR seq < {:before})
ORDER BY seq DESC LIMIT {:limit}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "kind": kind, "before": beforeSeq, "limit": limit + 1,
	}).Rows()
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	nodes, err := scanExplorationNodes(rows)
	if err != nil {
		return nil, false, err
	}
	hasMore := len(nodes) > limit
	if hasMore {
		nodes = nodes[:limit]
	}
	return nodes, hasMore, nil
}

func (exploration *ExplorationStore) listByKindPageFiltered(kind string, beforeSeq int64, limit int, query string) ([]*Node, error) {
	params := dbx.Params{"exp": exploration.explorationID, "kind": kind, "before": beforeSeq, "limit": limit + 1}
	where := `exploration_id = {:exp} AND kind = {:kind} AND ({:before} <= 0 OR seq < {:before})`
	if query != "" {
		params["q"] = "%" + strings.ToLower(query) + "%"
		where += ` AND LOWER(COALESCE(json_extract(payload, '$.summary'), '')) LIKE {:q}`
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + `
FROM exploration_nodes WHERE ` + where + ` ORDER BY seq DESC LIMIT {:limit}`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExplorationNodes(rows)
}

func (exploration *ExplorationStore) countByKindFiltered(kind, query string) (int, error) {
	params := dbx.Params{"exp": exploration.explorationID, "kind": kind}
	where := `exploration_id = {:exp} AND kind = {:kind}`
	if query != "" {
		params["q"] = "%" + strings.ToLower(query) + "%"
		where += ` AND LOWER(COALESCE(json_extract(payload, '$.summary'), '')) LIKE {:q}`
	}
	var total int
	err := exploration.store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM exploration_nodes WHERE ` + where).Bind(params).Row(&total)
	return total, err
}

func (exploration *ExplorationStore) CountFinishedIntents() (int, error) {
	var total int
	err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = 'intent' AND state IN ('done','blocked','exhausted')`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Row(&total)
	return total, err
}

func (exploration *ExplorationStore) CountOpenIntents() (int, error) {
	var total int
	err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = 'intent' AND state = 'open'`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Row(&total)
	return total, err
}

func (exploration *ExplorationStore) GetNode(id string) (*Node, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + `
FROM exploration_nodes WHERE id = {:id} AND exploration_id = {:exp}`).Bind(dbx.Params{"id": id, "exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	node, err := scanExplorationNode(rows)
	if err != nil {
		return nil, err
	}
	return node, rows.Err()
}

func (exploration *ExplorationStore) Nodes(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 2000
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + `
FROM exploration_nodes WHERE exploration_id = {:exp} ORDER BY seq LIMIT {:limit}`,
	).Bind(dbx.Params{"exp": exploration.explorationID, "limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExplorationNodes(rows)
}

func (exploration *ExplorationStore) NodesPage(filter NodeFilter, page, size int) ([]*Node, int, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	if size > 200 {
		size = 200
	}
	offset := (page - 1) * size
	params := dbx.Params{"exp": exploration.explorationID}
	conditions := []string{"exploration_id = {:exp}"}
	addIn := func(column string, values []string, prefix string) {
		if len(values) == 0 {
			return
		}
		placeholders := make([]string, 0, len(values))
		for index, value := range values {
			name := fmt.Sprintf("%s%d", prefix, index)
			params[name] = value
			placeholders = append(placeholders, "{:"+name+"}")
		}
		conditions = append(conditions, column+" IN ("+strings.Join(placeholders, ",")+")")
	}
	addIn("kind", filter.Kinds, "kind")
	addIn("state", filter.States, "state")
	if query := strings.TrimSpace(filter.Query); query != "" {
		params["query"] = "%" + strings.ToLower(query) + "%"
		params["lookup"] = strings.TrimPrefix(query, "#")
		conditions = append(conditions, `(LOWER(COALESCE(CAST(payload AS TEXT), '')) LIKE {:query} OR LOWER(COALESCE(origin, '')) LIKE {:query} OR id = {:lookup})`)
	}
	where := " WHERE " + strings.Join(conditions, " AND ")
	var total int
	if err := exploration.store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM exploration_nodes` + where).Bind(params).Row(&total); err != nil {
		return nil, 0, err
	}
	order := "DESC"
	if filter.Asc {
		order = "ASC"
	}
	params["limit"] = size
	params["offset"] = offset
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + ` FROM exploration_nodes` +
		where + ` ORDER BY seq ` + order + ` LIMIT {:limit} OFFSET {:offset}`).Bind(params).Rows()
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	nodes, err := scanExplorationNodes(rows)
	if err != nil {
		return nil, 0, err
	}
	return nodes, total, nil
}

func (exploration *ExplorationStore) NodesByIDs(ids []string) ([]*Node, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	params := dbx.Params{"exp": exploration.explorationID}
	placeholders := make([]string, 0, len(ids))
	for index, id := range ids {
		name := fmt.Sprintf("id%d", index)
		params[name] = id
		placeholders = append(placeholders, "{:"+name+"}")
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + `
FROM exploration_nodes WHERE exploration_id = {:exp} AND id IN (` + strings.Join(placeholders, ",") + `) ORDER BY seq`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExplorationNodes(rows)
}

func (exploration *ExplorationStore) EdgesTouching(ids []string) ([]Edge, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	params := dbx.Params{"exp": exploration.explorationID}
	placeholders := make([]string, 0, len(ids))
	for index, id := range ids {
		name := fmt.Sprintf("id%d", index)
		params[name] = id
		placeholders = append(placeholders, "{:"+name+"}")
	}
	list := strings.Join(placeholders, ",")
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT src_id, rel, dst_id FROM exploration_edges
WHERE exploration_id = {:exp} AND (src_id IN (` + list + `) OR dst_id IN (` + list + `))`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Edge{}
	for rows.Next() {
		var edge Edge
		if err := rows.Scan(&edge.From, &edge.Rel, &edge.To); err != nil {
			return nil, err
		}
		out = append(out, edge)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) Edges(limit int) ([]Edge, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id = {:exp} ORDER BY rowid LIMIT {:limit}`,
	).Bind(dbx.Params{"exp": exploration.explorationID, "limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Edge{}
	for rows.Next() {
		var edge Edge
		if err := rows.Scan(&edge.From, &edge.Rel, &edge.To); err != nil {
			return nil, err
		}
		out = append(out, edge)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) FactsYielded(intentID string) ([]string, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT n.id
FROM exploration_edges e
JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
WHERE e.exploration_id = {:exp} AND e.src_id = {:src} AND e.rel = {:rel} AND n.kind = {:kind}
ORDER BY n.seq`).Bind(dbx.Params{
		"exp": exploration.explorationID, "src": intentID, "rel": RelYields, "kind": KindFact,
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
	return ids, rows.Err()
}

func (exploration *ExplorationStore) FindingLineage(nodeID string) ([]*Node, []Edge, error) {
	nodeRows, err := exploration.store.NonconcurrentDB().NewQuery(`
WITH RECURSIVE anc(id) AS (
    SELECT {:node}
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = {:exp}
)
SELECT ` + explorationNodeColumns + `
FROM exploration_nodes
WHERE exploration_id = {:exp} AND id IN (SELECT id FROM anc)
ORDER BY seq`).Bind(dbx.Params{"node": nodeID, "exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, nil, err
	}
	nodes, err := scanExplorationNodes(nodeRows)
	nodeRows.Close()
	if err != nil {
		return nil, nil, err
	}
	if len(nodes) == 0 {
		return nil, nil, nil
	}
	edgeRows, err := exploration.store.NonconcurrentDB().NewQuery(`
WITH RECURSIVE anc(id) AS (
    SELECT {:node}
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = {:exp}
)
SELECT src_id, rel, dst_id
FROM exploration_edges
WHERE exploration_id = {:exp}
  AND src_id IN (SELECT id FROM anc)
  AND dst_id IN (SELECT id FROM anc)`).Bind(dbx.Params{"node": nodeID, "exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, nil, err
	}
	defer edgeRows.Close()
	edges := []Edge{}
	for edgeRows.Next() {
		var edge Edge
		if err := edgeRows.Scan(&edge.From, &edge.Rel, &edge.To); err != nil {
			return nil, nil, err
		}
		edges = append(edges, edge)
	}
	return nodes, edges, edgeRows.Err()
}

func (exploration *ExplorationStore) FindingIntents() (map[string]string, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
WHERE e.exploration_id = {:exp} AND e.rel = {:rel} AND n.kind = 'finding'`).Bind(dbx.Params{
		"exp": exploration.explorationID, "rel": RelYields,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var findingID, intentID string
		if err := rows.Scan(&findingID, &intentID); err != nil {
			return nil, err
		}
		out[findingID] = intentID
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) FindingIntentsTerminal() (map[string]string, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes finding ON finding.id = e.dst_id AND finding.exploration_id = e.exploration_id
JOIN exploration_nodes intent ON intent.id = e.src_id AND intent.exploration_id = e.exploration_id
WHERE e.exploration_id = {:exp} AND e.rel = {:rel} AND finding.kind = 'finding'
  AND intent.kind = 'intent' AND intent.state IN ('done','blocked','exhausted','stopped')`).Bind(dbx.Params{
		"exp": exploration.explorationID, "rel": RelYields,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var findingID, intentID string
		if err := rows.Scan(&findingID, &intentID); err != nil {
			return nil, err
		}
		out[findingID] = intentID
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) Frontier(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + explorationNodeColumns + `
FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = 'intent' AND state = 'open'
ORDER BY priority DESC, seq ASC LIMIT {:limit}`).Bind(dbx.Params{"exp": exploration.explorationID, "limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanExplorationNodes(rows)
}

func (exploration *ExplorationStore) HasActiveIntent() (bool, error) {
	var exists int
	err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = 'intent' AND state IN ('open','running'))`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Row(&exists)
	return exists != 0, err
}

func (exploration *ExplorationStore) HasOpenGoal() (bool, error) {
	var exists int
	err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id = {:exp} AND kind = 'goal' AND state = 'open')`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Row(&exists)
	return exists != 0, err
}

func (exploration *ExplorationStore) ClaimIntent(id, owner string) (bool, error) {
	_, ok, err := exploration.ClaimIntentLease(id, owner)
	return ok, err
}

func (exploration *ExplorationStore) Stats() (map[string]int, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT kind, COUNT(*) FROM exploration_nodes WHERE exploration_id = {:exp} GROUP BY kind`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var count int
		if err := rows.Scan(&kind, &count); err != nil {
			return nil, err
		}
		out[kind] = count
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) AppendActivity(activity Activity) (string, error) {
	metadata := activity.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	fields := map[string]any{
		"exploration_id":     exploration.explorationID,
		"node_id":            "",
		"worker":             activity.Worker,
		"kind":               activity.Kind,
		"tool":               activity.Tool,
		"tool_use_id":        activity.ToolUseID,
		"is_error":           activity.IsError,
		"summary":            activity.Summary,
		"detail":             activity.Detail,
		"metadata":           string(metadata),
		"input_tokens":       0,
		"output_tokens":      0,
		"cache_read_tokens":  0,
		"cache_write_tokens": 0,
		"main_seg":           0,
	}
	if activity.NodeID != nil {
		fields["node_id"] = *activity.NodeID
	}
	if activity.InputTokens != nil {
		fields["input_tokens"] = *activity.InputTokens
	}
	if activity.OutputTokens != nil {
		fields["output_tokens"] = *activity.OutputTokens
	}
	if activity.CacheReadTokens != nil {
		fields["cache_read_tokens"] = *activity.CacheReadTokens
	}
	if activity.CacheWriteTokens != nil {
		fields["cache_write_tokens"] = *activity.CacheWriteTokens
	}
	if activity.MainSeg != nil {
		fields["main_seg"] = *activity.MainSeg
	}
	var id string
	err := exploration.store.withTransaction("append activity", func(txApp core.App) error {
		record, err := createRecord(txApp, "activity", fields)
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

func scanActivity(row interface{ Scan(...any) error }) (Activity, error) {
	var activity Activity
	var nodeID, metadata, createdAt string
	var isError int
	var input, output, read, write, mainSeg int
	if err := row.Scan(
		&activity.ID, &activity.Seq, &nodeID, &activity.Worker, &activity.Kind,
		&activity.Tool, &activity.ToolUseID, &isError, &activity.Summary,
		&metadata, &createdAt, &input, &output, &read, &write, &mainSeg,
	); err != nil {
		return activity, err
	}
	if nodeID != "" {
		activity.NodeID = &nodeID
	}
	activity.IsError = isError != 0
	activity.Metadata = json.RawMessage(metadata)
	activity.CreatedAt = parsePBTime(createdAt)
	activity.InputTokens = intPointerIfNonZero(input)
	activity.OutputTokens = intPointerIfNonZero(output)
	activity.CacheReadTokens = intPointerIfNonZero(read)
	activity.CacheWriteTokens = intPointerIfNonZero(write)
	activity.MainSeg = intPointerIfNonZero(mainSeg)
	return activity, nil
}

func intPointerIfNonZero(value int) *int {
	if value == 0 {
		return nil
	}
	return &value
}

func (exploration *ExplorationStore) ActivityList(nodeID *string, sinceSeq int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 300
	}
	params := dbx.Params{"exp": exploration.explorationID, "since": sinceSeq, "limit": limit}
	where := `exploration_id = {:exp} AND seq > {:since}`
	if nodeID != nil {
		where += ` AND node_id = {:node}`
		params["node"] = *nodeID
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + activityColumns + `
FROM activity WHERE ` + where + ` ORDER BY seq LIMIT {:limit}`).Bind(params).Rows()
	if err != nil {
		return nil, sinceSeq, err
	}
	defer rows.Close()
	out := []Activity{}
	cursor := sinceSeq
	for rows.Next() {
		activity, err := scanActivity(rows)
		if err != nil {
			return nil, sinceSeq, err
		}
		if activity.Seq > cursor {
			cursor = activity.Seq
		}
		out = append(out, activity)
	}
	return out, cursor, rows.Err()
}

func (exploration *ExplorationStore) ActivityListForTerminalIntent(nodeID string, sinceSeq int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 300
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + activityJoinedColumns + `
FROM activity activity
JOIN exploration_nodes node ON node.id = activity.node_id AND node.exploration_id = activity.exploration_id
WHERE activity.exploration_id = {:exp} AND activity.node_id = {:node} AND activity.seq > {:since}
  AND node.kind = 'intent' AND node.state IN ('done','blocked','exhausted','stopped')
  AND activity.kind NOT IN ('thinking','usage')
ORDER BY activity.seq LIMIT {:limit}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "node": nodeID, "since": sinceSeq, "limit": limit,
	}).Rows()
	if err != nil {
		return nil, sinceSeq, err
	}
	defer rows.Close()
	out := []Activity{}
	cursor := sinceSeq
	for rows.Next() {
		activity, err := scanActivity(rows)
		if err != nil {
			return nil, sinceSeq, err
		}
		if activity.Seq > cursor {
			cursor = activity.Seq
		}
		out = append(out, activity)
	}
	return out, cursor, rows.Err()
}

func (activitySessionFilter ActivitySessionFilter) condition(params dbx.Params) string {
	if activitySessionFilter.NodeID != nil {
		params["node"] = *activitySessionFilter.NodeID
		return " AND node_id = {:node}"
	}
	if activitySessionFilter.Main {
		segment := 0
		if activitySessionFilter.MainSeg != nil {
			segment = *activitySessionFilter.MainSeg
		}
		if segment == 0 {
			return " AND worker = 'mainagent' AND COALESCE(main_seg, 0) = 0"
		}
		params["seg"] = segment
		return " AND worker = 'mainagent' AND main_seg = {:seg}"
	}
	if activitySessionFilter.Worker != "" {
		params["worker"] = activitySessionFilter.Worker
		return " AND worker = {:worker}"
	}
	return ""
}

func (exploration *ExplorationStore) ActivityPage(filter ActivitySessionFilter, beforeSeq int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	params := dbx.Params{"exp": exploration.explorationID, "before": beforeSeq, "limit": limit + 1}
	condition := filter.condition(params)
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + activityColumns + `
FROM activity WHERE exploration_id = {:exp}` + condition + ` AND ({:before} <= 0 OR seq < {:before})
ORDER BY seq DESC LIMIT {:limit}`).Bind(params).Rows()
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	descending := []Activity{}
	for rows.Next() {
		activity, err := scanActivity(rows)
		if err != nil {
			return nil, false, err
		}
		descending = append(descending, activity)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(descending) > limit
	if hasMore {
		descending = descending[:limit]
	}
	out := make([]Activity, len(descending))
	for index, activity := range descending {
		out[len(descending)-1-index] = activity
	}
	return out, hasMore, nil
}

func (exploration *ExplorationStore) ActivityPageForTerminalIntent(nodeID string, beforeSeq int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + activityJoinedColumns + `
FROM activity activity
JOIN exploration_nodes node ON node.id = activity.node_id AND node.exploration_id = activity.exploration_id
WHERE activity.exploration_id = {:exp} AND activity.node_id = {:node}
  AND node.kind = 'intent' AND node.state IN ('done','blocked','exhausted','stopped')
  AND activity.kind NOT IN ('thinking','usage')
  AND ({:before} <= 0 OR activity.seq < {:before})
ORDER BY activity.seq DESC LIMIT {:limit}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "node": nodeID, "before": beforeSeq, "limit": limit + 1,
	}).Rows()
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	descending := []Activity{}
	for rows.Next() {
		activity, err := scanActivity(rows)
		if err != nil {
			return nil, false, err
		}
		descending = append(descending, activity)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(descending) > limit
	if hasMore {
		descending = descending[:limit]
	}
	out := make([]Activity, len(descending))
	for index, activity := range descending {
		out[len(descending)-1-index] = activity
	}
	return out, hasMore, nil
}

func (exploration *ExplorationStore) ActivityMaxID() (int64, error) {
	var maxSeq int64
	if err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(MAX(seq), 0) FROM activity WHERE exploration_id = {:exp}`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Row(&maxSeq); err != nil {
		return 0, err
	}
	return maxSeq, nil
}

func (exploration *ExplorationStore) CurrentMainSeg() (int, error) {
	var segment int
	err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(MAX(seq), 0) FROM main_sessions WHERE exploration_id = {:exp}`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Row(&segment)
	return segment, err
}

func (exploration *ExplorationStore) ListMainSessions() ([]MainSession, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT seq, COALESCE(created, '') FROM main_sessions WHERE exploration_id = {:exp} ORDER BY seq DESC`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MainSession{}
	for rows.Next() {
		var session MainSession
		var createdAt string
		if err := rows.Scan(&session.Seq, &createdAt); err != nil {
			return nil, err
		}
		session.CreatedAt = parsePBTime(createdAt)
		out = append(out, session)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out = append(out, MainSession{Seq: 0})
	return out, nil
}

func (exploration *ExplorationStore) NewMainSession() (MainSession, error) {
	var session MainSession
	err := exploration.store.withTransaction("new main session", func(txApp core.App) error {
		nextSeq, err := NextSequence(txApp, "main_sessions."+exploration.explorationID)
		if err != nil {
			return err
		}
		record, err := createRecord(txApp, "main_sessions", map[string]any{
			"exploration_id": exploration.explorationID,
			"seq":            nextSeq,
		})
		if err != nil {
			return err
		}
		session = MainSession{Seq: int(nextSeq), CreatedAt: record.GetDateTime("created").Time()}
		return nil
	})
	return session, err
}

func (exploration *ExplorationStore) ActivityDetailBySeq(seq int64) (string, error) {
	var detail string
	err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(detail, '') FROM activity WHERE seq = {:seq} AND exploration_id = {:exp} ORDER BY id DESC LIMIT 1`,
	).Bind(dbx.Params{"seq": seq, "exp": exploration.explorationID}).Row(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return detail, err
}

func (exploration *ExplorationStore) ActivityDetail(id string) (string, error) {
	var detail string
	err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(detail, '') FROM activity WHERE id = {:id} AND exploration_id = {:exp}`,
	).Bind(dbx.Params{"id": id, "exp": exploration.explorationID}).Row(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return detail, err
}

func scanTrace(rows *dbx.Rows) ([]Activity, error) {
	out := []Activity{}
	for rows.Next() {
		var activity Activity
		var nodeID string
		var isError int
		if err := rows.Scan(&activity.ID, &activity.Seq, &nodeID, &activity.Worker, &activity.Kind, &activity.Tool, &isError, &activity.Summary); err != nil {
			return nil, err
		}
		if nodeID != "" {
			activity.NodeID = &nodeID
		}
		activity.IsError = isError != 0
		out = append(out, activity)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) ActivityTrace(nodeID string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + traceColumns + `
FROM activity WHERE exploration_id = {:exp} AND node_id = {:node} AND kind NOT IN ('thinking','usage')
ORDER BY seq LIMIT {:limit}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "node": nodeID, "limit": limit,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

func (exploration *ExplorationStore) ActivityTraceForTerminalIntent(nodeID string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + traceJoinedColumns + `
FROM activity activity
JOIN exploration_nodes node ON node.id = activity.node_id AND node.exploration_id = activity.exploration_id
WHERE activity.exploration_id = {:exp} AND activity.node_id = {:node} AND node.kind = 'intent'
  AND node.state IN ('done','blocked','exhausted','stopped')
  AND activity.kind NOT IN ('thinking','usage')
ORDER BY activity.seq LIMIT {:limit}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "node": nodeID, "limit": limit,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

func (exploration *ExplorationStore) ActivityTraceSearch(nodeID *string, query string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	pattern := "%" + strings.ToLower(query) + "%"
	params := dbx.Params{"exp": exploration.explorationID, "pattern": pattern, "limit": limit}
	where := `activity.exploration_id = {:exp} AND activity.kind NOT IN ('thinking','usage')
AND (LOWER(COALESCE(activity.summary, '')) LIKE {:pattern} OR LOWER(COALESCE(activity.detail, '')) LIKE {:pattern})`
	if nodeID != nil {
		where += ` AND activity.node_id = {:node}`
		params["node"] = *nodeID
	} else {
		where += ` AND COALESCE(activity.node_id, '') <> ''`
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + traceColumns + `
FROM activity activity WHERE ` + where + ` ORDER BY activity.seq LIMIT {:limit}`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

func (exploration *ExplorationStore) ActivityTraceSearchForTerminalIntent(nodeID, query string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + traceJoinedColumns + `
FROM activity activity
JOIN exploration_nodes node ON node.id = activity.node_id AND node.exploration_id = activity.exploration_id
WHERE activity.exploration_id = {:exp} AND activity.node_id = {:node} AND node.kind = 'intent'
  AND node.state IN ('done','blocked','exhausted','stopped')
  AND activity.kind NOT IN ('thinking','usage')
  AND (LOWER(COALESCE(activity.summary, '')) LIKE {:pattern} OR LOWER(COALESCE(activity.detail, '')) LIKE {:pattern})
ORDER BY activity.seq LIMIT {:limit}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "node": nodeID,
		"pattern": "%" + strings.ToLower(query) + "%", "limit": limit,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

func (exploration *ExplorationStore) ActivityTraceSearchTerminalIntents(query string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + traceJoinedColumns + `
FROM activity activity
JOIN exploration_nodes node ON node.id = activity.node_id AND node.exploration_id = activity.exploration_id
WHERE activity.exploration_id = {:exp} AND node.kind = 'intent'
  AND node.state IN ('done','blocked','exhausted','stopped')
  AND activity.kind NOT IN ('thinking','usage')
  AND (LOWER(COALESCE(activity.summary, '')) LIKE {:pattern} OR LOWER(COALESCE(activity.detail, '')) LIKE {:pattern})
ORDER BY activity.seq LIMIT {:limit}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "pattern": "%" + strings.ToLower(query) + "%", "limit": limit,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

func (exploration *ExplorationStore) AssetRefs(assetID string) ([]AssetRef, error) {
	if assetID == "" {
		return []AssetRef{}, nil
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT node.id, node.kind, node.state, COALESCE(node.payload, '{}')
FROM exploration_anchors anchor
JOIN exploration_nodes node ON node.id = anchor.node_id
WHERE anchor.asset_id = {:asset} AND node.exploration_id = {:exp} AND node.kind IN ('intent','fact','finding')
ORDER BY node.seq DESC`).Bind(dbx.Params{"asset": assetID, "exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetRef{}
	for rows.Next() {
		var ref AssetRef
		var payload string
		if err := rows.Scan(&ref.ID, &ref.Kind, &ref.State, &payload); err != nil {
			return nil, err
		}
		var data map[string]any
		_ = json.Unmarshal([]byte(payload), &data)
		for _, key := range []string{"summary", "text"} {
			if value, ok := data[key].(string); ok && strings.TrimSpace(value) != "" {
				ref.Summary = value
				break
			}
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) ActivityTraceSearchExcluding(excludeNodeID, query string, limit int) ([]Activity, error) {
	if excludeNodeID == "" {
		return exploration.ActivityTraceSearch(nil, query, limit)
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`SELECT ` + traceColumns + `
FROM activity
WHERE exploration_id = {:exp} AND COALESCE(node_id, '') <> '' AND node_id <> {:excluded}
  AND kind NOT IN ('thinking','usage')
  AND (LOWER(COALESCE(summary, '')) LIKE {:pattern} OR LOWER(COALESCE(detail, '')) LIKE {:pattern})
ORDER BY seq LIMIT {:limit}`).Bind(dbx.Params{
		"exp": exploration.explorationID, "excluded": excludeNodeID,
		"pattern": "%" + strings.ToLower(query) + "%", "limit": limit,
	}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

func (exploration *ExplorationStore) ActivityByIDs(ids []string) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	params := dbx.Params{"exp": exploration.explorationID}
	placeholders := make([]string, 0, len(ids))
	for index, id := range ids {
		name := fmt.Sprintf("id%d", index)
		params[name] = id
		placeholders = append(placeholders, "{:"+name+"}")
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(node_id, ''), COALESCE(kind, ''), COALESCE(tool, ''), is_error, COALESCE(detail, '')
FROM activity WHERE exploration_id = {:exp} AND kind <> 'thinking'
AND id IN (` + strings.Join(placeholders, ",") + `) ORDER BY seq`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var activity Activity
		var nodeID string
		var isError int
		if err := rows.Scan(&activity.ID, &nodeID, &activity.Kind, &activity.Tool, &isError, &activity.Detail); err != nil {
			return nil, err
		}
		if nodeID != "" {
			activity.NodeID = &nodeID
		}
		activity.IsError = isError != 0
		out = append(out, activity)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) ActivityByIDsForTerminalIntents(ids []string) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	params := dbx.Params{"exp": exploration.explorationID}
	placeholders := make([]string, 0, len(ids))
	for index, id := range ids {
		name := fmt.Sprintf("id%d", index)
		params[name] = id
		placeholders = append(placeholders, "{:"+name+"}")
	}
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT activity.id, COALESCE(activity.node_id, ''), COALESCE(activity.kind, ''),
       COALESCE(activity.tool, ''), activity.is_error, COALESCE(activity.detail, '')
FROM activity activity
JOIN exploration_nodes node ON node.id = activity.node_id AND node.exploration_id = activity.exploration_id
WHERE activity.exploration_id = {:exp} AND activity.kind NOT IN ('thinking','usage') AND node.kind = 'intent'
  AND node.state IN ('done','blocked','exhausted','stopped')
  AND activity.id IN (` + strings.Join(placeholders, ",") + `) ORDER BY activity.seq`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var activity Activity
		var nodeID string
		var isError int
		if err := rows.Scan(&activity.ID, &nodeID, &activity.Kind, &activity.Tool, &isError, &activity.Detail); err != nil {
			return nil, err
		}
		if nodeID != "" {
			activity.NodeID = &nodeID
		}
		activity.IsError = isError != 0
		out = append(out, activity)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) TokenTotal() (TokenUsage, error) {
	var usage TokenUsage
	err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read_tokens), 0), COALESCE(SUM(cache_write_tokens), 0)
FROM activity WHERE exploration_id = {:exp} AND kind = 'result'`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Row(
		&usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens, &usage.CacheWriteTokens,
	)
	return usage, err
}

func (exploration *ExplorationStore) TokenStatsByWorker() ([]TokenUsage, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(worker, ''), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read_tokens), 0), COALESCE(SUM(cache_write_tokens), 0)
FROM activity WHERE exploration_id = {:exp} AND kind = 'result'
GROUP BY worker ORDER BY worker`).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TokenUsage{}
	for rows.Next() {
		var usage TokenUsage
		if err := rows.Scan(&usage.Worker, &usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens, &usage.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, usage)
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) TokenStatsBySession() ([]SessionTokenUsage, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(activity.node_id, ''), COALESCE(activity.worker, ''), activity.main_seg,
       activity.input_tokens, activity.output_tokens, activity.cache_read_tokens, activity.cache_write_tokens,
       CASE WHEN node.id IS NOT NULL THEN 1 ELSE 0 END
FROM activity activity
LEFT JOIN exploration_nodes node
  ON node.id = activity.node_id AND node.exploration_id = activity.exploration_id AND node.kind = 'intent'
WHERE activity.exploration_id = {:exp} AND activity.kind = 'result'`).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	totals := map[string]SessionTokenUsage{}
	for rows.Next() {
		var nodeID, worker string
		var mainSeg, input, output, read, write, isIntent int
		if err := rows.Scan(&nodeID, &worker, &mainSeg, &input, &output, &read, &write, &isIntent); err != nil {
			return nil, err
		}
		var session string
		switch {
		case worker == "mainagent":
			session = fmt.Sprintf("main:%d", mainSeg)
		case worker == "planner":
			session = "plan"
		case isIntent != 0 && nodeID != "":
			session = "intent:" + nodeID
		default:
			continue
		}
		entry := totals[session]
		entry.Session = session
		entry.InputTokens += input
		entry.OutputTokens += output
		entry.CacheReadTokens += read
		entry.CacheWriteTokens += write
		totals[session] = entry
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(totals))
	for key := range totals {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]SessionTokenUsage, 0, len(keys))
	for _, key := range keys {
		out = append(out, totals[key])
	}
	return out, nil
}

func (store *Store) TokenDailyAll(days int) ([]DailyTokenBucket, error) {
	if days <= 0 {
		days = 30
	}
	cutoff := formatPBTime(time.Now().UTC().AddDate(0, 0, -days))
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT substr(created, 1, 10) AS day,
       COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cache_read_tokens), 0)
FROM activity
WHERE kind = 'result' AND created >= {:cutoff}
GROUP BY day
ORDER BY day`).Bind(dbx.Params{"cutoff": cutoff}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DailyTokenBucket{}
	for rows.Next() {
		var bucket DailyTokenBucket
		if err := rows.Scan(&bucket.Day, &bucket.InputTokens, &bucket.OutputTokens, &bucket.CacheReadTokens); err != nil {
			return nil, err
		}
		out = append(out, bucket)
	}
	return out, rows.Err()
}

func (store *Store) TokenTotalsAll() (map[string]TokenUsage, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT exploration_id, COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read_tokens), 0), COALESCE(SUM(cache_write_tokens), 0)
FROM activity WHERE kind = 'result' GROUP BY exploration_id`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]TokenUsage{}
	for rows.Next() {
		var explorationID string
		var usage TokenUsage
		if err := rows.Scan(&explorationID, &usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens, &usage.CacheWriteTokens); err != nil {
			return nil, err
		}
		out[explorationID] = usage
	}
	return out, rows.Err()
}

func (store *Store) LastActivityAll() (map[string]int64, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT exploration_id, COALESCE(MAX(created), '') FROM activity GROUP BY exploration_id`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var explorationID, createdAt string
		if err := rows.Scan(&explorationID, &createdAt); err != nil {
			return nil, err
		}
		if parsed := parsePBTime(createdAt); !parsed.IsZero() {
			out[explorationID] = parsed.Unix()
		} else {
			out[explorationID] = 0
		}
	}
	return out, rows.Err()
}

func (store *Store) TaskListMetricsAll() (map[string]TaskListMetrics, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT task.exploration_id,
       COALESCE((SELECT SUM(input_tokens) FROM activity WHERE exploration_id = task.exploration_id AND kind = 'result'), 0),
       COALESCE((SELECT SUM(output_tokens) FROM activity WHERE exploration_id = task.exploration_id AND kind = 'result'), 0),
       COALESCE((SELECT SUM(cache_read_tokens) FROM activity WHERE exploration_id = task.exploration_id AND kind = 'result'), 0),
       COALESCE((SELECT SUM(cache_write_tokens) FROM activity WHERE exploration_id = task.exploration_id AND kind = 'result'), 0),
       COALESCE((SELECT MAX(created) FROM activity WHERE exploration_id = task.exploration_id), ''),
       COALESCE((SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = task.exploration_id AND kind = 'goal'), 0),
       COALESCE((SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = task.exploration_id AND kind = 'goal' AND state = 'met'), 0),
       COALESCE((SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = task.exploration_id AND kind = 'intent' AND state = 'running'), 0),
       COALESCE((SELECT COUNT(*) FROM findings WHERE task_id = task.id AND severity = 'critical'), 0),
       COALESCE((SELECT COUNT(*) FROM findings WHERE task_id = task.id AND severity = 'high'), 0),
       COALESCE((SELECT COUNT(*) FROM findings WHERE task_id = task.id AND severity = 'medium'), 0),
       COALESCE((SELECT COUNT(*) FROM findings WHERE task_id = task.id AND severity = 'low'), 0)
FROM tasks task WHERE task.deleted_at = ''`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]TaskListMetrics{}
	for rows.Next() {
		var explorationID, lastActivity string
		var metrics TaskListMetrics
		if err := rows.Scan(
			&explorationID,
			&metrics.Tokens.InputTokens, &metrics.Tokens.OutputTokens,
			&metrics.Tokens.CacheReadTokens, &metrics.Tokens.CacheWriteTokens,
			&lastActivity, &metrics.Goals.Total, &metrics.Goals.Met, &metrics.RunningIntents,
			&metrics.Findings.Critical, &metrics.Findings.High, &metrics.Findings.Medium, &metrics.Findings.Low,
		); err != nil {
			return nil, err
		}
		if parsed := parsePBTime(lastActivity); !parsed.IsZero() {
			metrics.LastActivity = parsed.Unix()
		}
		out[explorationID] = metrics
	}
	return out, rows.Err()
}

func (store *Store) GoalCountsAll() (map[string]GoalCounts, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT exploration_id, COUNT(*),
       COALESCE(SUM(CASE WHEN state = 'met' THEN 1 ELSE 0 END), 0)
FROM exploration_nodes WHERE kind = 'goal' GROUP BY exploration_id`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]GoalCounts{}
	for rows.Next() {
		var explorationID string
		var counts GoalCounts
		if err := rows.Scan(&explorationID, &counts.Total, &counts.Met); err != nil {
			return nil, err
		}
		out[explorationID] = counts
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) AddStandaloneFinding(taskID, nodeID, vulnclass, name, severity, summary, evidence, worker string, assetIDs []string) (string, error) {
	if assetIDs == nil {
		assetIDs = []string{}
	}
	var id string
	err := exploration.store.withTransaction("add standalone finding", func(txApp core.App) error {
		record, err := createRecord(txApp, "findings", map[string]any{
			"task_id":             taskID,
			"node_id":             nodeID,
			"vulnclass":           vulnclass,
			"name":                name,
			"severity":            severity,
			"summary":             summary,
			"evidence":            evidence,
			"worker":              worker,
			"asset_ids":           assetIDs,
			"status":              "pending",
			"verification_status": "unverified",
			"report_state":        "none",
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

func saveExplorationAnchor(txApp core.App, nodeID, assetID string) error {
	if nodeID == "" || assetID == "" {
		return nil
	}
	_, err := txApp.FindFirstRecordByFilter(
		"exploration_anchors",
		"node_id = {:node} && asset_id = {:asset}",
		dbx.Params{"node": nodeID, "asset": assetID},
	)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = createRecord(txApp, "exploration_anchors", map[string]any{
		"node_id":  nodeID,
		"asset_id": assetID,
	})
	return err
}

func saveExplorationEdge(txApp core.App, explorationID, sourceID, rel, targetID string) error {
	_, err := txApp.FindFirstRecordByFilter(
		"exploration_edges",
		"exploration_id = {:exp} && src_id = {:src} && rel = {:rel} && dst_id = {:dst}",
		dbx.Params{"exp": explorationID, "src": sourceID, "rel": rel, "dst": targetID},
	)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = createRecord(txApp, "exploration_edges", map[string]any{
		"exploration_id": explorationID,
		"src_id":         sourceID,
		"rel":            rel,
		"dst_id":         targetID,
	})
	return err
}

func findExplorationNode(txApp core.App, explorationID, nodeID string) (*core.Record, error) {
	return txApp.FindFirstRecordByFilter(
		"exploration_nodes",
		"id = {:id} && exploration_id = {:exp}",
		dbx.Params{"id": nodeID, "exp": explorationID},
	)
}

func validateExplorationNodeRecord(record *core.Record) error {
	if record == nil {
		return nil
	}
	kind := record.GetString("kind")
	state := record.GetString("state")
	validStates := map[string]map[string]bool{
		KindBegin:   {"open": true},
		KindIntent:  {"open": true, "running": true, "paused": true, "done": true, "blocked": true, "exhausted": true, "stopped": true, "deleted": true},
		KindGoal:    {"open": true, "met": true, "abandoned": true},
		KindFact:    {"confirmed": true, "dismissed": true, "origin": true},
		KindFinding: {"confirmed": true, "dismissed": true},
		KindHint:    {"active": true, "consumed": true},
		KindDigest:  {StateDigestActive: true, StateDigestSuperseded: true},
	}
	states, ok := validStates[kind]
	if !ok {
		return fmt.Errorf("invalid exploration node kind %q", kind)
	}
	if !states[state] {
		return fmt.Errorf("invalid exploration node state %q for kind %q", state, kind)
	}
	return nil
}

func validateExplorationEdgeRecord(record *core.Record) error {
	if record == nil {
		return nil
	}
	sourceID := record.GetString("src_id")
	targetID := record.GetString("dst_id")
	if sourceID != "" && sourceID == targetID {
		return fmt.Errorf("exploration edge cannot point to itself")
	}
	switch record.GetString("rel") {
	case RelSpawns, RelDerivedFrom, RelYields, RelProves, RelCovers:
		return nil
	default:
		return fmt.Errorf("invalid exploration edge relation %q", record.GetString("rel"))
	}
}
