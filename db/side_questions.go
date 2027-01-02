package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/RabbITCybErSeC/IMTREX/sidequestion"
)

var ErrSideBusy = errors.New("this session already has a side question being answered")
var ErrSideParentGone = errors.New("the side question's parent session was deleted or archived")

func lockSideParent(txApp core.App, parent sidequestion.Parent) error {
	if parent.ConversationID != "" {
		_, err := txApp.FindRecordById("conversations", parent.ConversationID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSideParentGone
		}
		return err
	}
	record, err := findByFilter(txApp, "tasks",
		"id = {:task} && exploration_id = {:exploration} && deleted_at = '' && archived_at = ''",
		dbx.Params{"task": parent.TaskID, "exploration": parent.ExplorationID})
	if err != nil {
		return err
	}
	if record == nil {
		return ErrSideParentGone
	}
	if parent.IntentID != "" {
		node, err := findByFilter(txApp, "exploration_nodes",
			"id = {:intent} && exploration_id = {:exploration} && kind = 'intent' && state != 'stopped'",
			dbx.Params{"intent": parent.IntentID, "exploration": parent.ExplorationID})
		if err != nil {
			return err
		}
		if node == nil {
			return ErrSideParentGone
		}
	}
	return nil
}

func (store *Store) SaveSideSnapshot(ctx context.Context, snapshot sidequestion.Snapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	return store.withTransaction("save side snapshot", func(txApp core.App) error {
		if err := lockSideParent(txApp, snapshot.Parent); err != nil {
			return err
		}
		record, err := findByField(txApp, "side_question_sessions", "session_key", snapshot.Parent.Key())
		if err != nil {
			return err
		}
		if record != nil {
			oldRun := int64(record.GetInt("run_id"))
			oldVersion := int64(record.GetInt("version"))
			if oldRun > snapshot.RunID || (oldRun == snapshot.RunID && oldVersion >= snapshot.Version) {
				return nil
			}
			record.Set("run_id", snapshot.RunID)
			record.Set("version", snapshot.Version)
			record.Set("snapshot", string(encoded))
			return txApp.Save(record)
		}
		collection, err := txApp.FindCollectionByNameOrId("side_question_sessions")
		if err != nil {
			return err
		}
		record = core.NewRecord(collection)
		record.Set("session_key", snapshot.Parent.Key())
		record.Set("conversation_id", snapshot.Parent.ConversationID)
		record.Set("task_id", snapshot.Parent.TaskID)
		record.Set("exploration_id", snapshot.Parent.ExplorationID)
		record.Set("intent_id", snapshot.Parent.IntentID)
		record.Set("run_id", snapshot.RunID)
		record.Set("version", snapshot.Version)
		record.Set("snapshot", string(encoded))
		record.Set("generation", 0)
		record.Set("memory", "{}")
		return txApp.Save(record)
	})
}

func (store *Store) SideSnapshot(ctx context.Context, key string) (*sidequestion.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var raw string
	err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(snapshot, '{}') FROM side_question_sessions WHERE session_key = {:key}`,
	).Bind(dbx.Params{"key": key}).Row(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var snapshot sidequestion.Snapshot
	if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
		return nil, err
	}
	return &snapshot, nil
}

const sideColumns = `id, ordinal, COALESCE(session_key, ''), generation, COALESCE(client_id, ''),
	COALESCE(question, ''), COALESCE(answer, ''), COALESCE(status, ''), COALESCE(error, ''),
	COALESCE(model, '{}'), COALESCE(snapshot_at, ''), COALESCE(created, ''), sequence,
	COALESCE(usage, '{}'), COALESCE(context_info, '{}')`

func scanSide(row interface{ Scan(...any) error }) (sidequestion.Exchange, error) {
	exchange := sidequestion.Exchange{}
	var modelRaw, snapshotAt, createdAt, usageRaw, contextRaw string
	if err := row.Scan(&exchange.ID, &exchange.Ordinal, &exchange.SessionKey, &exchange.Generation,
		&exchange.ClientID, &exchange.Question, &exchange.Answer, &exchange.Status, &exchange.Error,
		&modelRaw, &snapshotAt, &createdAt, &exchange.Sequence, &usageRaw, &contextRaw); err != nil {
		return exchange, err
	}
	if err := json.Unmarshal([]byte(modelRaw), &exchange.Model); err != nil {
		return exchange, err
	}
	if err := json.Unmarshal([]byte(contextRaw), &exchange.Context); err != nil {
		return exchange, err
	}
	if err := json.Unmarshal([]byte(usageRaw), &exchange.Usage); err != nil {
		return exchange, err
	}
	if snapshotAt != "" {
		exchange.SnapshotAt = parsePBTime(snapshotAt)
	}
	if createdAt != "" {
		exchange.CreatedAt = parsePBTime(createdAt)
	}
	return exchange, nil
}

func (store *Store) ExistingSideRequest(ctx context.Context, key, client string) (*sidequestion.Exchange, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + sideColumns + ` FROM side_question_requests
WHERE session_key = {:key} AND client_id = {:client}
  AND generation = (SELECT generation FROM side_question_sessions WHERE session_key = {:key})`).
		Bind(dbx.Params{"key": key, "client": client}).Rows()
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
	exchange, err := scanSide(rows)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &exchange, nil
}

func (store *Store) SideRequest(ctx context.Context, id string) (*sidequestion.Exchange, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + sideColumns + ` FROM side_question_requests WHERE id = {:id}`,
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
	exchange, err := scanSide(rows)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &exchange, nil
}

func (store *Store) CurrentSideRequest(ctx context.Context, key string) (*sidequestion.Exchange, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + sideColumns + ` FROM side_question_requests WHERE session_key = {:key} AND status = 'running'`,
	).Bind(dbx.Params{"key": key}).Rows()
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
	exchange, err := scanSide(rows)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &exchange, nil
}

func (store *Store) SideHistory(ctx context.Context, key string, before int64, limit int) ([]sidequestion.Exchange, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + sideColumns + ` FROM side_question_requests
WHERE session_key = {:key} AND ({:before} <= 0 OR ordinal < {:before})
ORDER BY ordinal DESC LIMIT {:limit}`).
		Bind(dbx.Params{"key": key, "before": before, "limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []sidequestion.Exchange{}
	for rows.Next() {
		exchange, err := scanSide(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, exchange)
	}
	return out, rows.Err()
}

func (store *Store) SideReplay(ctx context.Context, key string) ([]sidequestion.Exchange, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + sideColumns + ` FROM side_question_requests
WHERE session_key = {:key} AND status = 'completed'
ORDER BY ordinal DESC LIMIT 20`).Bind(dbx.Params{"key": key}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []sidequestion.Exchange{}
	for rows.Next() {
		exchange, err := scanSide(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, exchange)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

func (store *Store) StartSideRequest(ctx context.Context, snapshot sidequestion.Snapshot, clientID, question string) (*sidequestion.Exchange, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	key := snapshot.Parent.Key()
	var exchange *sidequestion.Exchange
	created := false
	err := store.withTransaction("start side request", func(txApp core.App) error {
		exchange = nil
		created = false
		if err := lockSideParent(txApp, snapshot.Parent); err != nil {
			return err
		}
		session, err := findByField(txApp, "side_question_sessions", "session_key", key)
		if err != nil {
			return err
		}
		if session == nil {
			return sql.ErrNoRows
		}
		generation := int64(session.GetInt("generation"))
		existing, err := findByFilter(txApp, "side_question_requests",
			"session_key = {:key} && generation = {:generation} && client_id = {:client}",
			dbx.Params{"key": key, "generation": generation, "client": clientID})
		if err != nil {
			return err
		}
		if existing != nil {
			if existing.GetString("question") != question {
				return fmt.Errorf("the same request ID cannot be used for different questions")
			}
			saved, err := scanSideRecord(existing)
			if err != nil {
				return err
			}
			exchange = &saved
			return nil
		}
		var busy int
		if err := txApp.NonconcurrentDB().NewQuery(
			`SELECT EXISTS(SELECT 1 FROM side_question_requests WHERE session_key = {:key} AND status = 'running')`,
		).Bind(dbx.Params{"key": key}).Row(&busy); err != nil {
			return err
		}
		if busy != 0 {
			return ErrSideBusy
		}
		modelRaw, err := json.Marshal(snapshot.Model)
		if err != nil {
			return err
		}
		record, err := createRecord(txApp, "side_question_requests", map[string]any{
			"session_key": key, "generation": generation, "client_id": clientID,
			"question": question, "status": "running", "model": string(modelRaw),
			"snapshot_at": formatPBTime(snapshot.CapturedAt), "sequence": 0,
		})
		if err != nil {
			return err
		}
		saved, err := scanSideRecord(record)
		if err != nil {
			return err
		}
		exchange = &saved
		created = true
		return nil
	})
	return exchange, created, err
}

func scanSideRecord(record *core.Record) (sidequestion.Exchange, error) {
	exchange := sidequestion.Exchange{
		ID: record.Id, SessionKey: record.GetString("session_key"),
		Generation: int64(record.GetInt("generation")), ClientID: record.GetString("client_id"),
		Question: record.GetString("question"), Answer: record.GetString("answer"),
		Status: record.GetString("status"), Error: record.GetString("error"),
		Sequence: int64(record.GetInt("sequence")), Ordinal: int64(record.GetInt("ordinal")),
	}
	if err := json.Unmarshal([]byte(rawJSONString(record.GetRaw("model"))), &exchange.Model); err != nil {
		return exchange, err
	}
	if err := json.Unmarshal([]byte(rawJSONString(record.GetRaw("usage"))), &exchange.Usage); err != nil {
		return exchange, err
	}
	if err := json.Unmarshal([]byte(rawJSONString(record.GetRaw("context_info"))), &exchange.Context); err != nil {
		return exchange, err
	}
	if snapshotAt := record.GetString("snapshot_at"); snapshotAt != "" {
		exchange.SnapshotAt = parsePBTime(snapshotAt)
	}
	if createdAt := record.GetString("created"); createdAt != "" {
		exchange.CreatedAt = parsePBTime(createdAt)
	}
	return exchange, nil
}

func (store *Store) UpdateSideRequest(ctx context.Context, exchange sidequestion.Exchange) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	usageRaw, err := json.Marshal(exchange.Usage)
	if err != nil {
		return false, err
	}
	infoRaw, err := json.Marshal(exchange.Context)
	if err != nil {
		return false, err
	}
	updated := false
	err = store.withTransaction("update side request", func(txApp core.App) error {
		updated = false
		record, err := txApp.FindRecordById("side_question_requests", exchange.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("status") != "running" || int64(record.GetInt("sequence")) >= exchange.Sequence {
			return nil
		}
		session, err := findByFilter(txApp, "side_question_sessions",
			"session_key = {:key} && generation = {:generation}",
			dbx.Params{"key": record.GetString("session_key"), "generation": record.GetInt("generation")})
		if err != nil {
			return err
		}
		if session == nil {
			return nil
		}
		record.Set("answer", exchange.Answer)
		record.Set("status", exchange.Status)
		record.Set("error", exchange.Error)
		record.Set("sequence", exchange.Sequence)
		record.Set("usage", string(usageRaw))
		record.Set("context_info", string(infoRaw))
		if err := txApp.Save(record); err != nil {
			return err
		}
		updated = true
		return nil
	})
	return updated, err
}

func (store *Store) ClearSideHistory(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("clear side history", func(txApp core.App) error {
		session, err := findByField(txApp, "side_question_sessions", "session_key", key)
		if err != nil {
			return err
		}
		if session != nil {
			session.Set("generation", session.GetInt("generation")+1)
			session.Set("memory", "{}")
			if err := txApp.Save(session); err != nil {
				return err
			}
		}
		return deleteRecordsWhere(txApp, "side_question_requests", "session_key = {:key}", dbx.Params{"key": key})
	})
}

func (store *Store) SideMemory(ctx context.Context, exchange sidequestion.Exchange) (sidequestion.Memory, error) {
	if err := ctx.Err(); err != nil {
		return sidequestion.Memory{}, err
	}
	var raw string
	err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(s.memory, '{}')
FROM side_question_sessions s
JOIN side_question_requests r ON r.session_key = s.session_key
WHERE r.id = {:id} AND r.generation = s.generation AND s.generation = {:generation}
  AND r.status = 'running'`).Bind(dbx.Params{"id": exchange.ID, "generation": exchange.Generation}).Row(&raw)
	if err != nil {
		return sidequestion.Memory{}, err
	}
	var memory sidequestion.Memory
	err = json.Unmarshal([]byte(raw), &memory)
	return memory, err
}

func (store *Store) SideReplayPage(ctx context.Context, exchange sidequestion.Exchange, after int64) ([]sidequestion.Exchange, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + sideColumns + ` FROM side_question_requests
WHERE session_key = {:key} AND generation = {:generation}
  AND status = 'completed' AND ordinal > {:after} AND ordinal < {:before}
ORDER BY ordinal LIMIT 20`).
		Bind(dbx.Params{"key": exchange.SessionKey, "generation": exchange.Generation,
			"after": after, "before": exchange.Ordinal}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sidequestion.Exchange
	for rows.Next() {
		item, err := scanSide(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *Store) SaveSideMemory(ctx context.Context, exchange sidequestion.Exchange, memory sidequestion.Memory) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(memory)
	if err != nil {
		return err
	}
	return store.withTransaction("save side memory", func(txApp core.App) error {
		request, err := txApp.FindRecordById("side_question_requests", exchange.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSideParentGone
		}
		if err != nil {
			return err
		}
		if request.GetString("status") != "running" || request.GetString("session_key") != exchange.SessionKey ||
			int64(request.GetInt("generation")) != exchange.Generation {
			return ErrSideParentGone
		}
		session, err := findByFilter(txApp, "side_question_sessions",
			"session_key = {:key} && generation = {:generation}",
			dbx.Params{"key": exchange.SessionKey, "generation": exchange.Generation})
		if err != nil {
			return err
		}
		if session == nil {
			return ErrSideParentGone
		}
		session.Set("memory", string(raw))
		return txApp.Save(session)
	})
}

func (store *Store) InterruptSideRequests(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("interrupt side requests", func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM side_question_requests WHERE status = 'running'`,
		).Rows()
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
			record, err := txApp.FindRecordById("side_question_requests", id)
			if err != nil {
				return err
			}
			record.Set("status", "interrupted")
			record.Set("error", "the service restarted and the answer was interrupted")
			record.Set("sequence", record.GetInt("sequence")+1)
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}
