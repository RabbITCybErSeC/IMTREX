package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const toolColumns = `key, system, COALESCE(description, ''), COALESCE(schema, '{}'),
	COALESCE(agents, '[]'), enabled, COALESCE(kind, ''), COALESCE(exec, '{}'), deferred`

func (store *Store) scanTool(row interface{ Scan(...any) error }) (*Tool, error) {
	tool := Tool{}
	var system, enabled, deferred int
	var schemaRaw, agentsRaw, execRaw string
	if err := row.Scan(&tool.Key, &system, &tool.Description, &schemaRaw, &agentsRaw,
		&enabled, &tool.Kind, &execRaw, &deferred); err != nil {
		return nil, err
	}
	tool.System = system != 0
	tool.Enabled = enabled != 0
	tool.Deferred = deferred != 0
	tool.Schema = json.RawMessage(schemaRaw)
	_ = json.Unmarshal([]byte(agentsRaw), &tool.Agents)
	if tool.Agents == nil {
		tool.Agents = []string{}
	}
	opened, err := openJSONSecret(store.currentSecretBox(), execRaw, toolExecAAD)
	if err != nil {
		return nil, fmt.Errorf("tools key=%q exec: %w", tool.Key, err)
	}
	tool.Exec = json.RawMessage(opened)
	return &tool, nil
}

func (store *Store) ListTools() ([]*Tool, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`SELECT ` + toolColumns + ` FROM tools ORDER BY key`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tools []*Tool
	for rows.Next() {
		tool, err := store.scanTool(rows)
		if err != nil {
			return nil, err
		}
		tools = append(tools, tool)
	}
	return tools, rows.Err()
}

func (store *Store) GetTool(key string) (*Tool, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + toolColumns + ` FROM tools WHERE key = {:key}`,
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
	return store.scanTool(rows)
}

func (store *Store) SeedTool(key, desc string, schema, agents json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	return store.withTransaction("seed tool", func(txApp core.App) error {
		existing, err := findByField(txApp, "tools", "key", key)
		if err != nil || existing != nil {
			return err
		}
		_, err = createRecord(txApp, "tools", map[string]any{
			"key": key, "system": true, "description": desc, "schema": string(schema),
			"agents": string(agents), "enabled": true,
		})
		return err
	})
}

func (store *Store) AddAgentToToolBinding(agentKey string, keys []string) error {
	return store.withTransaction("add agent to tool binding", func(txApp core.App) error {
		for _, key := range keys {
			record, err := findByField(txApp, "tools", "key", key)
			if err != nil {
				return err
			}
			if record == nil {
				continue
			}
			var agents []string
			_ = json.Unmarshal([]byte(record.GetString("agents")), &agents)
			found := false
			for _, existing := range agents {
				if existing == agentKey {
					found = true
					break
				}
			}
			if found {
				continue
			}
			agents = append(agents, agentKey)
			encoded, err := json.Marshal(agents)
			if err != nil {
				return err
			}
			record.Set("agents", string(encoded))
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) RemoveAgentFromToolBindings(agentKey string) error {
	return store.withTransaction("remove agent from tool bindings", func(txApp core.App) error {
		rows, err := txApp.NonconcurrentDB().NewQuery(`SELECT id, COALESCE(agents, '[]') FROM tools`).Rows()
		if err != nil {
			return err
		}
		type toolRow struct{ id, agents string }
		var toolRows []toolRow
		for rows.Next() {
			item := toolRow{}
			if err := rows.Scan(&item.id, &item.agents); err != nil {
				rows.Close()
				return err
			}
			toolRows = append(toolRows, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, item := range toolRows {
			var agents []string
			if json.Unmarshal([]byte(item.agents), &agents) != nil {
				continue
			}
			filtered := agents[:0]
			changed := false
			for _, agent := range agents {
				if agent == agentKey {
					changed = true
					continue
				}
				filtered = append(filtered, agent)
			}
			if !changed {
				continue
			}
			record, err := txApp.FindRecordById("tools", item.id)
			if err != nil {
				return err
			}
			encoded, err := json.Marshal(filtered)
			if err != nil {
				return err
			}
			record.Set("agents", string(encoded))
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) RemoveAgentFromTool(agentKey, toolKey string) error {
	return store.withTransaction("remove agent from tool", func(txApp core.App) error {
		record, err := findByField(txApp, "tools", "key", toolKey)
		if err != nil || record == nil {
			return err
		}
		var agents []string
		if json.Unmarshal([]byte(record.GetString("agents")), &agents) != nil {
			return nil
		}
		filtered := agents[:0]
		changed := false
		for _, agent := range agents {
			if agent == agentKey {
				changed = true
				continue
			}
			filtered = append(filtered, agent)
		}
		if !changed {
			return nil
		}
		encoded, err := json.Marshal(filtered)
		if err != nil {
			return err
		}
		record.Set("agents", string(encoded))
		return txApp.Save(record)
	})
}

func (store *Store) UpsertToolForce(key, desc string, schema, agents json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	return store.withTransaction("upsert tool force", func(txApp core.App) error {
		record, err := findByField(txApp, "tools", "key", key)
		if err != nil {
			return err
		}
		if record == nil {
			collection, err := txApp.FindCollectionByNameOrId("tools")
			if err != nil {
				return err
			}
			record = core.NewRecord(collection)
			record.Set("key", key)
			record.Set("system", true)
		}
		record.Set("description", desc)
		record.Set("schema", string(schema))
		record.Set("agents", string(agents))
		record.Set("enabled", true)
		return txApp.Save(record)
	})
}

func (store *Store) RefreshToolDefaults(key, desc string, schema json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	return store.withTransaction("refresh tool defaults", func(txApp core.App) error {
		record, err := findByField(txApp, "tools", "key", key)
		if err != nil || record == nil || !record.GetBool("system") {
			return err
		}
		record.Set("description", desc)
		record.Set("schema", string(schema))
		return txApp.Save(record)
	})
}

func (store *Store) CreateCustomTool(tool *Tool) error {
	if tool == nil {
		return errors.New("tool is required")
	}
	schema := tool.Schema
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	exec := tool.Exec
	if len(exec) == 0 {
		exec = json.RawMessage("{}")
	}
	agents, _ := json.Marshal(tool.Agents)
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	return store.withTransaction("create custom tool", func(txApp core.App) error {
		_, err := createRecord(txApp, "tools", map[string]any{
			"key": tool.Key, "system": false, "description": tool.Description,
			"schema": string(schema), "agents": string(agents), "enabled": tool.Enabled,
			"kind": tool.Kind, "exec": string(exec), "deferred": tool.Deferred,
		})
		return err
	})
}

func (store *Store) UpdateCustomTool(tool *Tool) error {
	if tool == nil {
		return errors.New("tool is required")
	}
	schema := tool.Schema
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	exec := tool.Exec
	if len(exec) == 0 {
		exec = json.RawMessage("{}")
	}
	agents, _ := json.Marshal(tool.Agents)
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	return store.withTransaction("update custom tool", func(txApp core.App) error {
		record, err := findByField(txApp, "tools", "key", tool.Key)
		if err != nil || record == nil || record.GetBool("system") {
			return err
		}
		record.Set("description", tool.Description)
		record.Set("schema", string(schema))
		record.Set("agents", string(agents))
		record.Set("enabled", tool.Enabled)
		record.Set("kind", tool.Kind)
		record.Set("exec", string(exec))
		record.Set("deferred", tool.Deferred)
		return txApp.Save(record)
	})
}

func (store *Store) DeleteCustomTool(key string) error {
	return store.withTransaction("delete custom tool", func(txApp core.App) error {
		record, err := findByField(txApp, "tools", "key", key)
		if err != nil || record == nil || record.GetBool("system") {
			return err
		}
		return txApp.Delete(record)
	})
}

func (store *Store) ListCustomTools() ([]*Tool, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + toolColumns + ` FROM tools WHERE system = false ORDER BY key`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tools []*Tool
	for rows.Next() {
		tool, err := store.scanTool(rows)
		if err != nil {
			return nil, err
		}
		tools = append(tools, tool)
	}
	return tools, rows.Err()
}

func (store *Store) UpdateTool(key, desc string, schema, agents json.RawMessage, enabled bool) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	return store.withTransaction("update tool", func(txApp core.App) error {
		record, err := findByField(txApp, "tools", "key", key)
		if err != nil || record == nil {
			return err
		}
		record.Set("description", desc)
		record.Set("schema", string(schema))
		record.Set("agents", string(agents))
		record.Set("enabled", enabled)
		return txApp.Save(record)
	})
}

func (exploration *ExplorationStore) ToolCallActivities() ([]Activity, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(node_id, ''), COALESCE(worker, ''), COALESCE(kind, ''), COALESCE(tool, ''),
       COALESCE(tool_use_id, ''), is_error, COALESCE(summary, ''), COALESCE(detail, ''),
       COALESCE(created, '')
FROM activity
WHERE exploration_id = {:exp} AND kind IN ('tool_use', 'tool_result')
ORDER BY rowid`).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		activity := Activity{}
		var nodeID, createdAt string
		var isError int
		if err := rows.Scan(&activity.ID, &nodeID, &activity.Worker, &activity.Kind, &activity.Tool,
			&activity.ToolUseID, &isError, &activity.Summary, &activity.Detail, &createdAt); err != nil {
			return nil, err
		}
		if nodeID != "" {
			activity.NodeID = &nodeID
		}
		activity.IsError = isError != 0
		activity.CreatedAt = parsePBTime(createdAt)
		out = append(out, activity)
	}
	return out, rows.Err()
}

var _ = strings.TrimSpace

// MutateSystemTool runs mutate inside a transaction against the current system
// tool row. Returning changed=false leaves the record untouched, so migrations
// can preserve concurrent user edits.
func (store *Store) MutateSystemTool(key string, mutate func(*Tool) (bool, error)) (bool, error) {
	changed := false
	err := store.withTransaction("mutate system tool", func(txApp core.App) error {
		record, err := findByField(txApp, "tools", "key", key)
		if err != nil || record == nil || !record.GetBool("system") {
			return err
		}
		tool := &Tool{
			Key: key, System: true, Description: record.GetString("description"),
			Schema: json.RawMessage(record.GetString("schema")), Enabled: record.GetBool("enabled"),
			Kind: record.GetString("kind"), Deferred: record.GetBool("deferred"),
		}
		if raw := record.GetString("agents"); raw != "" {
			_ = json.Unmarshal([]byte(raw), &tool.Agents)
		}
		if tool.Agents == nil {
			tool.Agents = []string{}
		}
		apply, err := mutate(tool)
		if err != nil || !apply {
			return err
		}
		record.Set("description", tool.Description)
		record.Set("schema", string(tool.Schema))
		encoded, err := json.Marshal(tool.Agents)
		if err != nil {
			return err
		}
		record.Set("agents", string(encoded))
		if err := txApp.Save(record); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed, err
}
