package db

import (
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

func commandFilter(explorationID *string, query string) (string, dbx.Params) {
	params := dbx.Params{}
	where := `WHERE u.kind = 'tool_use'`
	if explorationID != nil && strings.TrimSpace(*explorationID) != "" {
		params["exp"] = strings.TrimSpace(*explorationID)
		where += ` AND u.exploration_id = {:exp}`
	}
	if query != "" {
		params["q"] = "%" + strings.ToLower(query) + "%"
		where += ` AND (LOWER(COALESCE(u.tool, '')) LIKE {:q} OR LOWER(COALESCE(u.detail, '')) LIKE {:q})`
	}
	return where, params
}

func (store *Store) ToolStats(explorationID *string, query string) ([]ToolStat, error) {
	where, params := commandFilter(explorationID, query)
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(NULLIF(u.tool, ''), '-') AS tool, COUNT(*) AS total,
       COALESCE(SUM(CASE WHEN COALESCE(r.is_error, 0) != 0 THEN 1 ELSE 0 END), 0) AS errors
FROM activity u
LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.exploration_id = u.exploration_id AND r.kind = 'tool_result'
` + where + `
GROUP BY 1
ORDER BY total DESC, tool ASC`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ToolStat{}
	for rows.Next() {
		var stat ToolStat
		if err := rows.Scan(&stat.Tool, &stat.Total, &stat.Errors); err != nil {
			return nil, err
		}
		out = append(out, stat)
	}
	return out, rows.Err()
}

func (store *Store) ListCommands(explorationID *string, query string, page, size int) ([]CommandRecord, int, error) {
	if size <= 0 {
		size = 50
	}
	if page < 0 {
		page = 0
	}
	where, params := commandFilter(explorationID, query)
	var total int
	if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM activity u ` + where).Bind(params).Row(&total); err != nil {
		return nil, 0, err
	}
	params["limit"] = size
	params["offset"] = page * size
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT u.id, u.exploration_id, COALESCE(u.worker, ''), COALESCE(u.tool, ''), COALESCE(u.detail, ''),
       COALESCE(r.detail, ''), COALESCE(r.is_error, 0), COALESCE(u.created, '')
FROM activity u
LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.exploration_id = u.exploration_id AND r.kind = 'tool_result'
` + where + `
ORDER BY u.seq DESC
LIMIT {:limit} OFFSET {:offset}`).Bind(params).Rows()
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []CommandRecord{}
	for rows.Next() {
		var record CommandRecord
		var isError int
		var created string
		if err := rows.Scan(&record.ID, &record.ExpID, &record.Worker, &record.Tool, &record.Command,
			&record.Output, &isError, &created); err != nil {
			return nil, 0, err
		}
		record.IsError = isError != 0
		if created != "" {
			record.CreatedAt = parsePBTime(created)
		} else {
			record.CreatedAt = time.Time{}
		}
		out = append(out, record)
	}
	return out, total, rows.Err()
}
