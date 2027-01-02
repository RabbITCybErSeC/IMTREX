package db

import (
	"database/sql"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (store *Store) InsertSkillUsage(usage *SkillUsage) error {
	if usage == nil {
		return nil
	}
	return store.withTransaction("insert skill usage", func(txApp core.App) error {
		_, err := createRecord(txApp, "skill_usage", map[string]any{
			"ts":             pbNow(),
			"skill":          usage.Skill,
			"agent_key":      usage.AgentKey,
			"task_id":        usage.TaskID,
			"exploration_id": usage.ExplorationID,
			"intent_id":      usage.IntentID,
			"session_id":     usage.SessionID,
			"args_len":       usage.ArgsLen,
			"found":          usage.Found,
		})
		return err
	})
}

func splitAgentKeys(raw string) []string {
	if raw == "" {
		return []string{}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return out
}

func parseOptionalTime(raw sql.NullString) *time.Time {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil
	}
	parsed := parsePBTime(raw.String)
	if parsed.IsZero() {
		return nil
	}
	return &parsed
}

func (store *Store) SkillStats() ([]SkillStat, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT skill, COUNT(*) AS calls,
       COUNT(DISTINCT CASE WHEN COALESCE(task_id, '') <> '' THEN task_id END) AS tasks,
       COALESCE(GROUP_CONCAT(DISTINCT COALESCE(agent_key, '')), '') AS agents,
       MAX(ts) AS last_used
FROM skill_usage
WHERE found = 1
GROUP BY skill
ORDER BY COUNT(*) DESC, skill ASC`).Rows()
	if err != nil {
		return nil, err
	}
	out := []SkillStat{}
	for rows.Next() {
		var stat SkillStat
		var agents string
		var lastUsed sql.NullString
		if err := rows.Scan(&stat.Skill, &stat.Calls, &stat.Tasks, &agents, &lastUsed); err != nil {
			rows.Close()
			return nil, err
		}
		stat.Agents = splitAgentKeys(agents)
		stat.LastUsed = parseOptionalTime(lastUsed)
		out = append(out, stat)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	archived, err := store.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	return mergeArchivedSkillStats(out, archived, false), nil
}

func (store *Store) MissingSkillStats(limit int) ([]SkillStat, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT skill, COUNT(*) AS calls,
       COALESCE(GROUP_CONCAT(DISTINCT COALESCE(agent_key, '')), '') AS agents,
       MAX(ts) AS last_used
FROM skill_usage
WHERE found = 0
GROUP BY skill
ORDER BY COUNT(*) DESC, skill ASC`).Rows()
	if err != nil {
		return nil, err
	}
	out := []SkillStat{}
	for rows.Next() {
		var stat SkillStat
		var agents string
		var lastUsed sql.NullString
		if err := rows.Scan(&stat.Skill, &stat.Calls, &agents, &lastUsed); err != nil {
			rows.Close()
			return nil, err
		}
		stat.Agents = splitAgentKeys(agents)
		stat.LastUsed = parseOptionalTime(lastUsed)
		out = append(out, stat)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	archived, err := store.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	out = mergeArchivedSkillStats(out, archived, true)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (store *Store) RecentSkillCalls(skill string, limit int) ([]SkillCall, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ts, COALESCE(agent_key, ''), COALESCE(task_id, ''), COALESCE(session_id, ''), args_len
FROM skill_usage
WHERE skill = {:skill} AND found = 1
ORDER BY ts DESC, seq DESC
LIMIT {:limit}`).Bind(dbx.Params{"skill": skill, "limit": limit}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SkillCall{}
	for rows.Next() {
		var call SkillCall
		var ts string
		if err := rows.Scan(&ts, &call.AgentKey, &call.TaskID, &call.SessionID, &call.ArgsLen); err != nil {
			return nil, err
		}
		call.TS = parsePBTime(ts)
		out = append(out, call)
	}
	return out, rows.Err()
}

func (store *Store) SkillCallsByTask(taskID string) ([]SkillStat, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT skill, COUNT(*) AS calls, MAX(ts) AS last_used
FROM skill_usage
WHERE task_id = {:task} AND found = 1
GROUP BY skill
ORDER BY COUNT(*) DESC, skill ASC`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SkillStat{}
	for rows.Next() {
		var stat SkillStat
		var lastUsed sql.NullString
		if err := rows.Scan(&stat.Skill, &stat.Calls, &lastUsed); err != nil {
			return nil, err
		}
		stat.Agents = []string{}
		stat.LastUsed = parseOptionalTime(lastUsed)
		out = append(out, stat)
	}
	return out, rows.Err()
}

func (store *Store) InsertToolUsage(usage *ToolUsage) error {
	if usage == nil {
		return nil
	}
	return store.withTransaction("insert tool usage", func(txApp core.App) error {
		_, err := createRecord(txApp, "tool_usage", map[string]any{
			"ts":             pbNow(),
			"tool_key":       usage.ToolKey,
			"agent_key":      usage.AgentKey,
			"task_id":        usage.TaskID,
			"exploration_id": usage.ExplorationID,
			"intent_id":      usage.IntentID,
			"session_id":     usage.SessionID,
		})
		return err
	})
}

func (store *Store) ToolUsageCounts() (map[string]int, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT tool_key, COUNT(*) FROM tool_usage GROUP BY tool_key`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key string
		var calls int
		if err := rows.Scan(&key, &calls); err != nil {
			return nil, err
		}
		out[key] = calls
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := store.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	for _, aggregate := range archived {
		for key, calls := range aggregate.Tools {
			out[key] += calls
		}
	}
	return out, nil
}
