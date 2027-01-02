package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const triggerColumns = `id, agent_key, enabled, interval_sec, on_finding, on_goal_met,
	on_task_timeout, on_tool_call, on_task_create, COALESCE(interval_message, ''),
	COALESCE(finding_message, ''), COALESCE(goal_message, ''), COALESCE(task_timeout_message, ''),
	COALESCE(tool_call_message, ''), COALESCE(task_create_message, ''), COALESCE(tool_names, ''),
	COALESCE(last_fire, '')`

func marshalToolNames(names []string) string {
	if len(names) == 0 {
		return ""
	}
	encoded, err := json.Marshal(names)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func scanTrigger(row interface{ Scan(...any) error }) (*AgentTrigger, error) {
	trigger := AgentTrigger{}
	var enabled, onFinding, onGoalMet, onTaskTimeout, onToolCall, onTaskCreate int
	var toolNames, lastFire string
	if err := row.Scan(&trigger.ID, &trigger.AgentKey, &enabled, &trigger.IntervalSec,
		&onFinding, &onGoalMet, &onTaskTimeout, &onToolCall, &onTaskCreate,
		&trigger.IntervalMessage, &trigger.FindingMessage, &trigger.GoalMessage,
		&trigger.TaskTimeoutMessage, &trigger.ToolCallMessage, &trigger.TaskCreateMessage,
		&toolNames, &lastFire); err != nil {
		return nil, err
	}
	trigger.Enabled = enabled != 0
	trigger.OnFinding = onFinding != 0
	trigger.OnGoalMet = onGoalMet != 0
	trigger.OnTaskTimeout = onTaskTimeout != 0
	trigger.OnToolCall = onToolCall != 0
	trigger.OnTaskCreate = onTaskCreate != 0
	trigger.ToolNames = []string{}
	if toolNames != "" {
		_ = json.Unmarshal([]byte(toolNames), &trigger.ToolNames)
	}
	if lastFire != "" {
		parsed := parsePBTime(lastFire)
		trigger.LastFire = &parsed
	}
	return &trigger, nil
}

func (store *Store) CreateTrigger(trigger *AgentTrigger) (*AgentTrigger, error) {
	if trigger == nil {
		return nil, errors.New("trigger is required")
	}
	var saved *AgentTrigger
	err := store.withTransaction("create trigger", func(txApp core.App) error {
		record, err := createRecord(txApp, "agent_triggers", map[string]any{
			"agent_key": trigger.AgentKey, "enabled": trigger.Enabled, "interval_sec": trigger.IntervalSec,
			"on_finding": trigger.OnFinding, "on_goal_met": trigger.OnGoalMet,
			"on_task_timeout": trigger.OnTaskTimeout, "on_tool_call": trigger.OnToolCall,
			"on_task_create": trigger.OnTaskCreate, "interval_message": trigger.IntervalMessage,
			"finding_message": trigger.FindingMessage, "goal_message": trigger.GoalMessage,
			"task_timeout_message": trigger.TaskTimeoutMessage, "tool_call_message": trigger.ToolCallMessage,
			"task_create_message": trigger.TaskCreateMessage, "tool_names": marshalToolNames(trigger.ToolNames),
		})
		if err != nil {
			return err
		}
		saved, err = scanTriggerRecord(record)
		return err
	})
	return saved, err
}

func scanTriggerRecord(record *core.Record) (*AgentTrigger, error) {
	trigger := &AgentTrigger{
		ID: record.Id, AgentKey: record.GetString("agent_key"), Enabled: record.GetBool("enabled"),
		IntervalSec: record.GetInt("interval_sec"), OnFinding: record.GetBool("on_finding"),
		OnGoalMet: record.GetBool("on_goal_met"), OnTaskTimeout: record.GetBool("on_task_timeout"),
		OnToolCall: record.GetBool("on_tool_call"), OnTaskCreate: record.GetBool("on_task_create"),
		IntervalMessage: record.GetString("interval_message"), FindingMessage: record.GetString("finding_message"),
		GoalMessage: record.GetString("goal_message"), TaskTimeoutMessage: record.GetString("task_timeout_message"),
		ToolCallMessage: record.GetString("tool_call_message"), TaskCreateMessage: record.GetString("task_create_message"),
		ToolNames: []string{},
	}
	if raw := record.GetString("tool_names"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &trigger.ToolNames)
	}
	if lastFire := record.GetString("last_fire"); lastFire != "" {
		parsed := parsePBTime(lastFire)
		trigger.LastFire = &parsed
	}
	return trigger, nil
}

func (store *Store) UpdateTrigger(trigger *AgentTrigger) error {
	if trigger == nil {
		return errors.New("trigger is required")
	}
	return store.withTransaction("update trigger", func(txApp core.App) error {
		record, err := txApp.FindRecordById("agent_triggers", trigger.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("enabled", trigger.Enabled)
		record.Set("interval_sec", trigger.IntervalSec)
		record.Set("on_finding", trigger.OnFinding)
		record.Set("on_goal_met", trigger.OnGoalMet)
		record.Set("on_task_timeout", trigger.OnTaskTimeout)
		record.Set("on_tool_call", trigger.OnToolCall)
		record.Set("on_task_create", trigger.OnTaskCreate)
		record.Set("interval_message", trigger.IntervalMessage)
		record.Set("finding_message", trigger.FindingMessage)
		record.Set("goal_message", trigger.GoalMessage)
		record.Set("task_timeout_message", trigger.TaskTimeoutMessage)
		record.Set("tool_call_message", trigger.ToolCallMessage)
		record.Set("task_create_message", trigger.TaskCreateMessage)
		record.Set("tool_names", marshalToolNames(trigger.ToolNames))
		return txApp.Save(record)
	})
}

func (store *Store) DeleteTrigger(id string) error {
	return store.withTransaction("delete trigger", func(txApp core.App) error {
		record, err := txApp.FindRecordById("agent_triggers", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}

func (store *Store) ListTriggersFor(agentKey string) ([]*AgentTrigger, error) {
	return store.queryTriggers(`SELECT `+triggerColumns+` FROM agent_triggers WHERE agent_key = {:key} ORDER BY rowid`,
		dbx.Params{"key": agentKey})
}

func (store *Store) ListEnabledTriggers() ([]*AgentTrigger, error) {
	return store.queryTriggers(`SELECT `+triggerColumns+` FROM agent_triggers WHERE enabled = true ORDER BY rowid`, nil)
}

func (store *Store) queryTriggers(query string, params dbx.Params) ([]*AgentTrigger, error) {
	rows, err := store.NonconcurrentDB().NewQuery(query).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	triggers := []*AgentTrigger{}
	for rows.Next() {
		trigger, err := scanTrigger(rows)
		if err != nil {
			return nil, err
		}
		triggers = append(triggers, trigger)
	}
	return triggers, rows.Err()
}

func (store *Store) TouchTriggerFire(id string) error {
	return store.withTransaction("touch trigger fire", func(txApp core.App) error {
		record, err := txApp.FindRecordById("agent_triggers", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("last_fire", pbNow())
		return txApp.Save(record)
	})
}

func (store *Store) DeleteTriggersForAgent(agentKey string) error {
	return store.withTransaction("delete triggers for agent", func(txApp core.App) error {
		return deleteRecordsWhere(txApp, "agent_triggers", "agent_key = {:key}", dbx.Params{"key": agentKey})
	})
}

func (store *Store) GetSchedState(key string) (string, error) {
	var value string
	err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(value, '') FROM scheduler_state WHERE key = {:key}`,
	).Bind(dbx.Params{"key": key}).Row(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

func (store *Store) SetSchedState(key, value string) error {
	return store.withTransaction("set scheduler state", func(txApp core.App) error {
		record, err := findByField(txApp, "scheduler_state", "key", key)
		if err != nil {
			return err
		}
		if record == nil {
			collection, err := txApp.FindCollectionByNameOrId("scheduler_state")
			if err != nil {
				return err
			}
			record = core.NewRecord(collection)
			record.Set("key", key)
		}
		record.Set("value", value)
		return txApp.Save(record)
	})
}

func (store *Store) NewFindingsSince(lastSeq int64) ([]TaskEvent, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT n.seq, n.id, t.id, t.description, t.goal, COALESCE(n.payload, '{}')
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind = 'finding' AND n.seq > {:last} AND COALESCE(t.deleted_at, '') = ''
ORDER BY n.seq`).Bind(dbx.Params{"last": lastSeq}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEvent{}
	for rows.Next() {
		event := TaskEvent{}
		var payload string
		if err := rows.Scan(&event.Seq, &event.NodeID, &event.TaskID, &event.TaskDesc, &event.TaskGoal, &payload); err != nil {
			return nil, err
		}
		var parsed struct{ Summary, Vulnclass, Severity string }
		_ = json.Unmarshal([]byte(payload), &parsed)
		event.Summary, event.VulnClass, event.Severity = parsed.Summary, parsed.Vulnclass, parsed.Severity
		out = append(out, event)
	}
	return out, rows.Err()
}

func (store *Store) TimedOutTasksSince(lastSeq int64) ([]TaskEvent, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT seq, id, description, goal FROM tasks
WHERE status = 'timeout' AND COALESCE(deleted_at, '') = '' AND seq > {:last}
ORDER BY seq`).Bind(dbx.Params{"last": lastSeq}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEvent{}
	for rows.Next() {
		event := TaskEvent{}
		if err := rows.Scan(&event.Seq, &event.TaskID, &event.TaskDesc, &event.TaskGoal); err != nil {
			return nil, err
		}
		event.NodeID = event.TaskID
		event.Summary = event.TaskGoal
		out = append(out, event)
	}
	return out, rows.Err()
}

func (store *Store) NewTasksSince(lastSeq int64) ([]TaskEvent, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT seq, id, description, goal FROM tasks
WHERE COALESCE(deleted_at, '') = '' AND seq > {:last}
ORDER BY seq`).Bind(dbx.Params{"last": lastSeq}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEvent{}
	for rows.Next() {
		event := TaskEvent{}
		if err := rows.Scan(&event.Seq, &event.TaskID, &event.TaskDesc, &event.TaskGoal); err != nil {
			return nil, err
		}
		event.NodeID = event.TaskID
		event.Summary = event.TaskGoal
		out = append(out, event)
	}
	return out, rows.Err()
}

func (store *Store) NewToolCallsSince(lastSeq int64) ([]TaskEvent, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT r.seq, r.id, t.id, t.description, t.goal, COALESCE(r.tool, ''),
       COALESCE(u.detail, ''), COALESCE(r.detail, ''), r.is_error
FROM activity r
JOIN tasks t ON t.exploration_id = r.exploration_id
LEFT JOIN activity u ON u.exploration_id = r.exploration_id AND u.tool_use_id = r.tool_use_id AND u.kind = 'tool_use'
WHERE r.kind = 'tool_result' AND r.seq > {:last} AND COALESCE(r.tool, '') <> ''
  AND COALESCE(t.deleted_at, '') = ''
ORDER BY r.seq`).Bind(dbx.Params{"last": lastSeq}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEvent{}
	for rows.Next() {
		event := TaskEvent{}
		var toolIsErr int
		if err := rows.Scan(&event.Seq, &event.NodeID, &event.TaskID, &event.TaskDesc, &event.TaskGoal,
			&event.Tool, &event.ToolInput, &event.ToolOutput, &toolIsErr); err != nil {
			return nil, err
		}
		event.ToolIsErr = toolIsErr != 0
		out = append(out, event)
	}
	return out, rows.Err()
}

func (store *Store) MetGoals() ([]TaskEvent, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT n.seq, n.id, t.id, t.description, t.goal, COALESCE(n.payload, '{}')
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind = 'goal' AND n.state = 'met' AND COALESCE(t.deleted_at, '') = ''
ORDER BY n.seq`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEvent{}
	for rows.Next() {
		event := TaskEvent{}
		var payload string
		if err := rows.Scan(&event.Seq, &event.NodeID, &event.TaskID, &event.TaskDesc, &event.TaskGoal, &payload); err != nil {
			return nil, err
		}
		var parsed struct{ Text, Summary string }
		_ = json.Unmarshal([]byte(payload), &parsed)
		if parsed.Text != "" {
			event.Summary = parsed.Text
		} else {
			event.Summary = parsed.Summary
		}
		out = append(out, event)
	}
	return out, rows.Err()
}

var _ = strings.TrimSpace
