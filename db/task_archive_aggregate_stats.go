package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (store *Store) archivedTaskAggregates() ([]taskArchiveAggregate, error) {
	rawItems, err := store.ArchivedAggregateStats()
	if err != nil {
		return nil, err
	}
	out := make([]taskArchiveAggregate, 0, len(rawItems))
	for _, raw := range rawItems {
		var item taskArchiveAggregate
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func mergeAgentKeys(current, incoming []string) []string {
	seen := make(map[string]bool, len(current)+len(incoming))
	out := make([]string, 0, len(current)+len(incoming))
	for _, group := range [][]string{current, incoming} {
		for _, key := range group {
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func mergeArchivedSkillStats(live []SkillStat, archived []taskArchiveAggregate, missing bool) []SkillStat {
	byName := make(map[string]SkillStat, len(live))
	for _, current := range live {
		byName[current.Skill] = current
	}
	for _, aggregate := range archived {
		coldStats := aggregate.SkillStats
		if missing {
			coldStats = aggregate.MissingSkillStats
		} else if len(coldStats) == 0 {
			for skill, calls := range aggregate.Skills {
				coldStats = append(coldStats, SkillStat{Skill: skill, Calls: calls, Tasks: 1})
			}
		}
		for _, cold := range coldStats {
			current := byName[cold.Skill]
			current.Skill = cold.Skill
			current.Calls += cold.Calls
			current.Tasks += cold.Tasks
			current.Agents = mergeAgentKeys(current.Agents, cold.Agents)
			if cold.LastUsed != nil && (current.LastUsed == nil || cold.LastUsed.After(*current.LastUsed)) {
				current.LastUsed = cold.LastUsed
			}
			byName[cold.Skill] = current
		}
	}
	out := make([]SkillStat, 0, len(byName))
	for _, current := range byName {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Calls != out[j].Calls {
			return out[i].Calls > out[j].Calls
		}
		return out[i].Skill < out[j].Skill
	})
	return out
}

func taskArchiveAggregates(app core.App, taskID, explorationID string) (map[string]any, error) {
	params := dbx.Params{"task": taskID, "exploration": explorationID}
	stats := map[string]any{}
	var calls, inputTokens, outputTokens, cacheRead, cacheWrite int64
	if err := app.NonconcurrentDB().NewQuery(`
SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read), 0), COALESCE(SUM(cache_write), 0)
FROM llm_usage WHERE COALESCE(task_id, '') = {:task} OR exploration_id = {:exploration}`,
	).Bind(params).Row(&calls, &inputTokens, &outputTokens, &cacheRead, &cacheWrite); err != nil {
		return nil, err
	}
	stats["tokens"] = map[string]int64{
		"calls": calls, "input_tokens": inputTokens, "output_tokens": outputTokens,
		"cache_read_tokens": cacheRead, "cache_write_tokens": cacheWrite,
	}

	tokenProfiles, err := queryProfileUsage(app, `
SELECT COALESCE(profile_name, ''), COUNT(*),
       COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read), 0), COALESCE(SUM(cache_write), 0)
FROM llm_usage WHERE COALESCE(task_id, '') = {:task} OR exploration_id = {:exploration}
GROUP BY profile_name
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, profile_name`, params)
	if err != nil {
		return nil, err
	}
	stats["token_profiles"] = tokenProfiles

	tokenDaily := []ProfileDayUsage{}
	rows, err := app.NonconcurrentDB().NewQuery(`
SELECT COALESCE(profile_name, ''), substr(ts, 1, 10),
       COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cache_read), 0)
FROM llm_usage WHERE COALESCE(task_id, '') = {:task} OR exploration_id = {:exploration}
GROUP BY profile_name, substr(ts, 1, 10)
ORDER BY 2, 1`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var item ProfileDayUsage
		if err := rows.Scan(&item.ProfileName, &item.Date, &item.InputTokens, &item.OutputTokens, &item.CacheReadTokens); err != nil {
			rows.Close()
			return nil, err
		}
		tokenDaily = append(tokenDaily, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	stats["token_daily"] = tokenDaily

	skills, err := queryUsageCountMap(app, `
SELECT skill, COUNT(*) FROM skill_usage
WHERE (task_id = {:task} OR exploration_id = {:exploration}) AND found = 1
GROUP BY skill`, params)
	if err != nil {
		return nil, err
	}
	stats["skills"] = skills

	skillStats, err := queryArchivedSkillStats(app, params, true)
	if err != nil {
		return nil, err
	}
	stats["skill_stats"] = skillStats
	missingSkillStats, err := queryArchivedSkillStats(app, params, false)
	if err != nil {
		return nil, err
	}
	stats["missing_skill_stats"] = missingSkillStats

	tools, err := queryUsageCountMap(app, `
SELECT tool_key, COUNT(*) FROM tool_usage
WHERE task_id = {:task} OR exploration_id = {:exploration}
GROUP BY tool_key`, params)
	if err != nil {
		return nil, err
	}
	stats["tools"] = tools

	findings, err := queryUsageCountMap(app, `
SELECT COALESCE(NULLIF(severity, ''), 'unknown'), COUNT(*)
FROM findings WHERE task_id = {:task} GROUP BY severity`, params)
	if err != nil {
		return nil, err
	}
	stats["findings"] = findings

	var total, pending, critical, high, medium, low int
	if err := app.NonconcurrentDB().NewQuery(`
SELECT COUNT(*),
       COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END), 0)
FROM findings WHERE task_id = {:task}`).Bind(params).Row(&total, &pending, &critical, &high, &medium, &low); err != nil {
		return nil, err
	}
	vulnClasses := []string{}
	classRows, err := app.NonconcurrentDB().NewQuery(`
SELECT DISTINCT COALESCE(vulnclass, '') FROM findings
WHERE task_id = {:task} AND COALESCE(vulnclass, '') != '' ORDER BY vulnclass`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	for classRows.Next() {
		var vulnclass string
		if err := classRows.Scan(&vulnclass); err != nil {
			classRows.Close()
			return nil, err
		}
		vulnClasses = append(vulnClasses, vulnclass)
	}
	if err := classRows.Err(); err != nil {
		classRows.Close()
		return nil, err
	}
	classRows.Close()
	stats["finding_stats"] = map[string]any{
		"total": total, "pending": pending, "critical": critical, "high": high,
		"medium": medium, "low": low, "vulnclasses": vulnClasses,
	}
	return stats, nil
}

func queryProfileUsage(app core.App, query string, params dbx.Params) ([]ProfileUsage, error) {
	rows, err := app.NonconcurrentDB().NewQuery(query).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProfileUsage{}
	for rows.Next() {
		var item ProfileUsage
		if err := rows.Scan(&item.ProfileName, &item.Calls, &item.InputTokens, &item.OutputTokens,
			&item.CacheReadTokens, &item.CacheWriteTokens); err != nil {
			return nil, err
		}
		item.Tasks = 1
		out = append(out, item)
	}
	return out, rows.Err()
}

func queryUsageCountMap(app core.App, query string, params dbx.Params) (map[string]int, error) {
	rows, err := app.NonconcurrentDB().NewQuery(query).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var name string
		var count int
		if err := rows.Scan(&name, &count); err != nil {
			return nil, err
		}
		if name != "" {
			out[name] = count
		}
	}
	return out, rows.Err()
}

func queryArchivedSkillStats(app core.App, params dbx.Params, found bool) ([]SkillStat, error) {
	condition := "found = 0"
	tasks := 0
	if found {
		condition = "found = 1"
		tasks = 1
	}
	query := fmt.Sprintf(`
SELECT skill, COUNT(*),
       COALESCE(GROUP_CONCAT(DISTINCT CASE WHEN COALESCE(agent_key, '') != '' THEN agent_key END), ''),
       MAX(ts)
FROM skill_usage
WHERE (task_id = {:task} OR exploration_id = {:exploration}) AND %s
GROUP BY skill`, condition)
	rows, err := app.NonconcurrentDB().NewQuery(query).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SkillStat{}
	for rows.Next() {
		var stat SkillStat
		var agents string
		var lastUsed sql.NullString
		if err := rows.Scan(&stat.Skill, &stat.Calls, &agents, &lastUsed); err != nil {
			return nil, err
		}
		stat.Tasks = tasks
		stat.Agents = splitAgentKeys(agents)
		stat.LastUsed = parseOptionalTime(lastUsed)
		out = append(out, stat)
	}
	return out, rows.Err()
}
