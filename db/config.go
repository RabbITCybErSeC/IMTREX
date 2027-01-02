package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const profileColumns = `id, name, format, COALESCE(base_url, ''), COALESCE(proxy, ''), model,
	COALESCE(api_key, ''), COALESCE(api_key_hint, ''), rate_per_second, rate_per_minute,
	context_window_k, COALESCE(reasoning_effort, ''), is_default, priority, pool_exclude,
	COALESCE(thinking_type, ''), streaming, max_tokens, COALESCE(max_tokens_field, ''),
	COALESCE(session_header_key, ''), COALESCE(custom_headers_enc, ''), COALESCE(user_agent, ''),
	retry_connect_attempts, retry_connect_interval_ms, retry_empty_attempts, retry_empty_interval_ms,
	retry_stream_attempts, retry_stream_interval_ms, input_price_per_1m, output_price_per_1m,
	cache_read_price_per_1m, cache_write_price_per_1m`

func (store *Store) scanProfile(scanner interface{ Scan(...any) error }, profile *LLMProfile, includeKey bool) error {
	var rawKey, rawProxy, rawHeaders string
	var isDefault, poolExclude, streaming int
	var inputPrice, outputPrice, cacheReadPrice, cacheWritePrice sql.NullFloat64
	if err := scanner.Scan(
		&profile.ID, &profile.Name, &profile.Format, &profile.BaseURL, &rawProxy, &profile.Model,
		&rawKey, &profile.APIKeyHint, &profile.RatePerSecond, &profile.RatePerMinute,
		&profile.ContextWindowK, &profile.ReasoningEffort, &isDefault, &profile.Priority, &poolExclude,
		&profile.ThinkingType, &streaming, &profile.MaxTokens, &profile.MaxTokensField,
		&profile.SessionHeaderKey, &rawHeaders, &profile.UserAgent,
		&profile.Retry.Connect.Attempts, &profile.Retry.Connect.IntervalMS,
		&profile.Retry.Empty.Attempts, &profile.Retry.Empty.IntervalMS,
		&profile.Retry.Stream.Attempts, &profile.Retry.Stream.IntervalMS,
		&inputPrice, &outputPrice, &cacheReadPrice, &cacheWritePrice,
	); err != nil {
		return err
	}
	profile.IsDefault = isDefault != 0
	profile.PoolExclude = poolExclude != 0
	profile.Streaming = streaming != 0
	profile.InputPricePer1M = floatPointerIfValid(inputPrice)
	profile.OutputPricePer1M = floatPointerIfValid(outputPrice)
	profile.CacheReadPricePer1M = floatPointerIfValid(cacheReadPrice)
	profile.CacheWritePricePer1M = floatPointerIfValid(cacheWritePrice)
	var err error
	if profile.Proxy, err = store.openText(rawProxy, llmProxyAAD); err != nil {
		return err
	}
	if includeKey {
		if profile.APIKey, err = store.openText(rawKey, llmAPIKeyAAD); err != nil {
			return err
		}
	}
	openedHeaders, err := store.openText(rawHeaders, llmCustomHeadersAAD)
	if err != nil {
		return err
	}
	if openedHeaders != "" {
		if err := json.Unmarshal([]byte(openedHeaders), &profile.CustomHeaders); err != nil {
			return fmt.Errorf("decode llm_profiles id=%s custom_headers: %w", profile.ID, err)
		}
	}
	return nil
}

func floatPointerIfValid(value sql.NullFloat64) *float64 {
	if !value.Valid || value.Float64 < 0 {
		return nil
	}
	copied := value.Float64
	return &copied
}

func (store *Store) ListProfiles() ([]*LLMProfile, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`SELECT ` + profileColumns + ` FROM llm_profiles ORDER BY rowid`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var profiles []*LLMProfile
	for rows.Next() {
		profile := LLMProfile{}
		if err := store.scanProfile(rows, &profile, false); err != nil {
			return nil, err
		}
		profiles = append(profiles, &profile)
	}
	return profiles, rows.Err()
}

func (store *Store) ActiveProfile() (*LLMProfile, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + profileColumns + ` FROM llm_profiles WHERE is_default = true LIMIT 1`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	profile := LLMProfile{}
	if err := store.scanProfile(rows, &profile, true); err != nil {
		return nil, err
	}
	return &profile, rows.Err()
}

func (store *Store) ProfileByID(id string) (*LLMProfile, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + profileColumns + ` FROM llm_profiles WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	profile := LLMProfile{}
	if err := store.scanProfile(rows, &profile, true); err != nil {
		return nil, err
	}
	return &profile, rows.Err()
}

func (store *Store) PoolProfiles() ([]*LLMProfile, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + profileColumns + ` FROM llm_profiles
WHERE COALESCE(api_key, '') <> '' AND (is_default = true OR pool_exclude = false)
ORDER BY is_default DESC, priority DESC, rowid ASC`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var profiles []*LLMProfile
	for rows.Next() {
		profile := LLMProfile{}
		if err := store.scanProfile(rows, &profile, true); err != nil {
			return nil, err
		}
		profiles = append(profiles, &profile)
	}
	return profiles, rows.Err()
}

var (
	ErrActiveLLMProfileDelete      = errors.New("cannot delete the active LLM profile; activate another profile first")
	ErrLLMProfileReferencesChanged = errors.New("LLM profile references changed while deleting; retry the request")
	ErrLLMProfileNotFound          = errors.New("LLM profile not found")
)

func applyProfileFields(record *core.Record, profile *LLMProfile) {
	record.Set("name", profile.Name)
	record.Set("format", profile.Format)
	record.Set("base_url", profile.BaseURL)
	record.Set("model", profile.Model)
	record.Set("rate_per_second", profile.RatePerSecond)
	record.Set("rate_per_minute", profile.RatePerMinute)
	record.Set("context_window_k", profile.ContextWindowK)
	record.Set("reasoning_effort", profile.ReasoningEffort)
	record.Set("priority", profile.Priority)
	record.Set("pool_exclude", profile.PoolExclude)
	record.Set("thinking_type", profile.ThinkingType)
	record.Set("streaming", profile.Streaming)
	record.Set("max_tokens", profile.MaxTokens)
	record.Set("max_tokens_field", profile.MaxTokensField)
	record.Set("session_header_key", profile.SessionHeaderKey)
	record.Set("user_agent", profile.UserAgent)
	retry := profile.Retry.Clamped()
	record.Set("retry_connect_attempts", retry.Connect.Attempts)
	record.Set("retry_connect_interval_ms", retry.Connect.IntervalMS)
	record.Set("retry_empty_attempts", retry.Empty.Attempts)
	record.Set("retry_empty_interval_ms", retry.Empty.IntervalMS)
	record.Set("retry_stream_attempts", retry.Stream.Attempts)
	record.Set("retry_stream_interval_ms", retry.Stream.IntervalMS)
	setProfilePrice(record, "input_price_per_1m", profile.InputPricePer1M)
	setProfilePrice(record, "output_price_per_1m", profile.OutputPricePer1M)
	setProfilePrice(record, "cache_read_price_per_1m", profile.CacheReadPricePer1M)
	setProfilePrice(record, "cache_write_price_per_1m", profile.CacheWritePricePer1M)
}

func setProfilePrice(record *core.Record, field string, price *float64) {
	if price == nil {
		if record.IsNew() {
			record.Set(field, -1)
		}
		return
	}
	if *price < 0 {
		record.Set(field, -1)
		return
	}
	record.Set(field, *price)
}

func (store *Store) SaveProfile(profile *LLMProfile) (string, error) {
	if profile == nil {
		return "", errors.New("llm profile is required")
	}
	hint := profile.APIKeyHint
	if len(profile.APIKey) >= 4 {
		hint = apiKeyHint(profile.APIKey)
	}
	encodedHeaders := ""
	if len(profile.CustomHeaders) > 0 {
		rawHeaders, err := json.Marshal(profile.CustomHeaders)
		if err != nil {
			return "", fmt.Errorf("encode llm_profiles custom_headers: %w", err)
		}
		encodedHeaders = string(rawHeaders)
	}
	var savedID string
	err := store.withTransaction("save llm profile", func(txApp core.App) error {
		var record *core.Record
		if profile.ID != "" {
			existing, err := txApp.FindRecordById("llm_profiles", profile.ID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			record = existing
		}
		if record == nil {
			collection, err := txApp.FindCollectionByNameOrId("llm_profiles")
			if err != nil {
				return err
			}
			record = core.NewRecord(collection)
		}
		applyProfileFields(record, profile)
		if profile.Proxy != "" {
			record.Set("proxy", profile.Proxy)
		} else {
			record.Set("proxy", "")
		}
		if profile.APIKey != "" || record.IsNew() {
			record.Set("api_key", profile.APIKey)
			record.Set("api_key_hint", hint)
		}
		record.Set("custom_headers_enc", encodedHeaders)
		if err := txApp.Save(record); err != nil {
			return err
		}
		savedID = record.Id
		return nil
	})
	if err != nil {
		return "", err
	}
	return savedID, nil
}

func (store *Store) DeleteProfile(id string) error {
	return store.DeleteProfileContext(context.Background(), id)
}

func (store *Store) DeleteProfileContext(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("delete llm profile", func(txApp core.App) error {
		profile, err := txApp.FindRecordById("llm_profiles", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLLMProfileNotFound
		}
		if err != nil {
			return err
		}
		if profile.GetBool("is_default") {
			return ErrActiveLLMProfileDelete
		}
		type affectedTask struct {
			id        string
			position  int
			wasActive bool
		}
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT x.task_id, x.position, CASE WHEN t.active_llm_profile_id = {:id} THEN 1 ELSE 0 END
FROM task_llm_profiles x
JOIN tasks t ON t.id = x.task_id
WHERE x.profile_id = {:id}
ORDER BY x.task_id, x.position`).Bind(dbx.Params{"id": id}).Rows()
		if err != nil {
			return err
		}
		var affected []affectedTask
		for rows.Next() {
			item := affectedTask{}
			var wasActive int
			if err := rows.Scan(&item.id, &item.position, &wasActive); err != nil {
				rows.Close()
				return err
			}
			item.wasActive = wasActive != 0
			affected = append(affected, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if err := deleteRecordsWhere(txApp, "task_llm_profiles", "profile_id = {:id}", dbx.Params{"id": id}); err != nil {
			return err
		}
		if err := clearRelationWhere(txApp, "agents", "llm_profile_id", id); err != nil {
			return err
		}
		if err := clearRelationWhere(txApp, "conversations", "llm_profile_id", id); err != nil {
			return err
		}
		if err := clearRelationWhere(txApp, "tasks", "llm_profile_id", id); err != nil {
			return err
		}
		if err := clearRelationWhere(txApp, "tasks", "active_llm_profile_id", id); err != nil {
			return err
		}
		for _, task := range affected {
			taskRecord, err := txApp.FindRecordById("tasks", task.id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			revision := taskRecord.GetInt("llm_chain_revision") + 1
			if !task.wasActive {
				taskRecord.Set("llm_chain_revision", revision)
				if err := txApp.Save(taskRecord); err != nil {
					return err
				}
				continue
			}
			var nextID string
			err = txApp.NonconcurrentDB().NewQuery(`
SELECT profile_id FROM task_llm_profiles
WHERE task_id = {:task} AND position > {:position} AND status = 'ready'
ORDER BY position LIMIT 1`).Bind(dbx.Params{"task": task.id, "position": task.position}).Row(&nextID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if errors.Is(err, sql.ErrNoRows) || nextID == "" {
				if err := deleteRecordsWhere(txApp, "task_llm_profiles", "task_id = {:task}", dbx.Params{"task": task.id}); err != nil {
					return err
				}
				taskRecord.Set("active_llm_profile_id", "")
				taskRecord.Set("llm_profile_id", "")
			} else {
				taskRecord.Set("active_llm_profile_id", nextID)
				taskRecord.Set("llm_profile_id", nextID)
			}
			taskRecord.Set("llm_chain_revision", revision)
			if err := txApp.Save(taskRecord); err != nil {
				return err
			}
		}
		return txApp.Delete(profile)
	})
}

func clearRelationWhere(txApp core.App, collection, field, value string) error {
	rows, err := txApp.NonconcurrentDB().NewQuery(
		`SELECT id FROM ` + collection + ` WHERE ` + field + ` = {:value}`,
	).Bind(dbx.Params{"value": value}).Rows()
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
		record, err := txApp.FindRecordById(collection, id)
		if err != nil {
			return err
		}
		record.Set(field, "")
		if err := txApp.Save(record); err != nil {
			return err
		}
	}
	return nil
}

func deleteRecordsWhere(txApp core.App, collection, condition string, params dbx.Params) error {
	rows, err := txApp.NonconcurrentDB().NewQuery(
		`SELECT id FROM ` + collection + ` WHERE ` + condition,
	).Bind(params).Rows()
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
		record, err := txApp.FindRecordById(collection, id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if err := txApp.Delete(record); err != nil {
			return err
		}
	}
	return nil
}

func (store *Store) SetActiveProfile(id string) error {
	return store.withTransaction("set active llm profile", func(txApp core.App) error {
		target, err := txApp.FindRecordById("llm_profiles", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLLMProfileNotFound
		}
		if err != nil {
			return err
		}
		if err := clearDefaultProfiles(txApp); err != nil {
			return err
		}
		target.Set("is_default", true)
		return txApp.Save(target)
	})
}

func clearDefaultProfiles(txApp core.App) error {
	rows, err := txApp.NonconcurrentDB().NewQuery(
		`SELECT id FROM llm_profiles WHERE is_default = true`,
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
		record, err := txApp.FindRecordById("llm_profiles", id)
		if err != nil {
			return err
		}
		record.Set("is_default", false)
		if err := txApp.Save(record); err != nil {
			return err
		}
	}
	return nil
}

const agentColumns = `id, key, name, COALESCE(description, ''), role, builtin, enabled, max_turns,
	run_seconds, web_search, interactive_shell, COALESCE(wrapup_prompt, ''), wrapup_max_turns,
	COALESCE(task_timeout_wrapup_prompt, ''), task_timeout_wrapup_max_turns,
	COALESCE(NULLIF(trigger_run_mode, ''), 'serial'), COALESCE(NULLIF(trigger_merge_mode, ''), 'all'),
	trigger_max_parallel, COALESCE(llm_profile_id, '')`

func scanAgent(row interface{ Scan(...any) error }) (*Agent, error) {
	agent := &Agent{}
	var builtin, enabled, webSearch, interactiveShell int
	var profileID string
	if err := row.Scan(
		&agent.ID, &agent.Key, &agent.Name, &agent.Description, &agent.Role, &builtin, &enabled,
		&agent.MaxTurns, &agent.RunSecs, &webSearch, &interactiveShell, &agent.WrapupPrompt,
		&agent.WrapupMaxTurns, &agent.TaskTimeoutWrapupPrompt, &agent.TaskTimeoutWrapupMaxTurns,
		&agent.TriggerRunMode, &agent.TriggerMergeMode, &agent.TriggerMaxParallel, &profileID,
	); err != nil {
		return nil, err
	}
	agent.Builtin = builtin != 0
	agent.Enabled = enabled != 0
	agent.WebSearch = webSearch != 0
	agent.InteractiveShell = interactiveShell != 0
	if profileID != "" {
		agent.LLMProfileID = &profileID
	}
	return agent, nil
}

func (store *Store) ListAgents() ([]*Agent, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`SELECT ` + agentColumns + ` FROM agents ORDER BY rowid`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var agents []*Agent
	for rows.Next() {
		agent, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		agents = append(agents, agent)
	}
	return agents, rows.Err()
}

func (store *Store) GetAgentByKey(key string) (*Agent, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + agentColumns + ` FROM agents WHERE key = {:key}`,
	).Bind(dbx.Params{"key": key}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	return scanAgent(rows)
}

func (store *Store) AgentBindingCounts() (mcp map[string]int, skill map[string]int, tools map[string]int, err error) {
	mcp, skill, tools = map[string]int{}, map[string]int{}, map[string]int{}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT agent_id, COUNT(DISTINCT resource_id) FROM agent_visibility WHERE resource_kind = 'mcp' AND enabled = 1 GROUP BY agent_id`,
	).Rows()
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var id string
		var count int
		if err := rows.Scan(&id, &count); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		mcp[id] = count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, nil, err
	}
	rows.Close()
	rows, err = store.NonconcurrentDB().NewQuery(
		`SELECT agent_id, COUNT(*) FROM agent_skill_visibility WHERE enabled = 1 GROUP BY agent_id`,
	).Rows()
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var id string
		var count int
		if err := rows.Scan(&id, &count); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		skill[id] = count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, nil, err
	}
	rows.Close()
	rows, err = store.NonconcurrentDB().NewQuery(`SELECT COALESCE(agents, '[]') FROM tools`).Rows()
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, nil, nil, err
		}
		var keys []string
		if err := json.Unmarshal([]byte(raw), &keys); err != nil {
			continue
		}
		for _, key := range keys {
			tools[key]++
		}
	}
	return mcp, skill, tools, rows.Err()
}

func (store *Store) CreateAgent(key, name, description string) (*Agent, error) {
	err := store.withTransaction("create agent", func(txApp core.App) error {
		_, err := createRecord(txApp, "agents", map[string]any{
			"key": key, "name": name, "description": description, "role": "assistant",
			"builtin": false, "enabled": true,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return store.GetAgentByKey(key)
}

func (store *Store) UpdateAgentMeta(key, name, description string) error {
	return store.updateAgentByKey(key, true, func(record *core.Record) {
		record.Set("name", name)
		record.Set("description", description)
	})
}

func (store *Store) DeleteAgent(key string) error {
	return store.withTransaction("delete agent", func(txApp core.App) error {
		record, err := findByField(txApp, "agents", "key", key)
		if err != nil || record == nil || record.GetBool("builtin") {
			return err
		}
		return txApp.Delete(record)
	})
}

func (store *Store) updateAgentByKey(key string, requireCustom bool, update func(*core.Record)) error {
	return store.withTransaction("update agent", func(txApp core.App) error {
		record, err := findByField(txApp, "agents", "key", key)
		if err != nil || record == nil {
			return err
		}
		if requireCustom && record.GetBool("builtin") {
			return nil
		}
		update(record)
		return txApp.Save(record)
	})
}

func (store *Store) SetAgentMaxTurns(key string, maxTurns int) error {
	if maxTurns < 0 {
		maxTurns = 0
	}
	return store.updateAgentByKey(key, false, func(record *core.Record) { record.Set("max_turns", maxTurns) })
}

func (store *Store) SetAgentLLMProfile(key string, id *string) error {
	return store.withTransaction("set agent llm profile", func(txApp core.App) error {
		record, err := findByField(txApp, "agents", "key", key)
		if err != nil || record == nil {
			return err
		}
		value := ""
		if id != nil {
			if _, err := txApp.FindRecordById("llm_profiles", *id); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrLLMProfileNotFound
				}
				return err
			}
			value = *id
		}
		record.Set("llm_profile_id", value)
		return txApp.Save(record)
	})
}

func (store *Store) SetAgentWebSearch(key string, on bool) error {
	return store.updateAgentByKey(key, false, func(record *core.Record) { record.Set("web_search", on) })
}

func (store *Store) SetAgentInteractiveShell(key string, on bool) error {
	return store.updateAgentByKey(key, false, func(record *core.Record) { record.Set("interactive_shell", on) })
}

func (store *Store) SetAgentWrapupPrompt(key, prompt string) error {
	return store.updateAgentByKey(key, false, func(record *core.Record) { record.Set("wrapup_prompt", prompt) })
}

func (store *Store) SetAgentWrapupMaxTurns(key string, n int) error {
	return store.updateAgentByKey(key, false, func(record *core.Record) { record.Set("wrapup_max_turns", n) })
}

func (store *Store) SetAgentTaskTimeoutWrapup(key, prompt string, maxTurns int) error {
	return store.updateAgentByKey(key, false, func(record *core.Record) {
		record.Set("task_timeout_wrapup_prompt", prompt)
		record.Set("task_timeout_wrapup_max_turns", maxTurns)
	})
}

func (store *Store) SetAgentRunSeconds(key string, runSecs int) error {
	if runSecs < 0 {
		runSecs = 0
	}
	return store.updateAgentByKey(key, false, func(record *core.Record) { record.Set("run_seconds", runSecs) })
}

func (store *Store) SetAgentTriggerBehavior(key, runMode, mergeMode string, maxParallel int) error {
	switch runMode {
	case "serial", "parallel":
	default:
		runMode = "serial"
	}
	switch mergeMode {
	case "by_task", "all", "none":
	default:
		mergeMode = "by_task"
	}
	if maxParallel < 0 {
		maxParallel = 0
	}
	return store.updateAgentByKey(key, false, func(record *core.Record) {
		record.Set("trigger_run_mode", runMode)
		record.Set("trigger_merge_mode", mergeMode)
		record.Set("trigger_max_parallel", maxParallel)
	})
}

func (store *Store) PromptVars(agentID string) ([]PromptVar, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT var_name, COALESCE(description, ''), COALESCE(example, ''), COALESCE(source, '')
FROM agent_prompt_vars WHERE agent_id = {:agent} ORDER BY var_name`).
		Bind(dbx.Params{"agent": agentID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PromptVar{}
	for rows.Next() {
		var promptVar PromptVar
		if err := rows.Scan(&promptVar.Name, &promptVar.Description, &promptVar.Example, &promptVar.Source); err != nil {
			return nil, err
		}
		out = append(out, promptVar)
	}
	return out, rows.Err()
}

func (store *Store) CurrentPrompt(agentID string) (string, error) {
	var template string
	err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(p.template_text, '') FROM agents a
JOIN agent_prompts p ON p.id = a.current_prompt_id
WHERE a.id = {:agent}`).Bind(dbx.Params{"agent": agentID}).Row(&template)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return template, err
}

func (store *Store) SeedPromptIfEmpty(agentID string, template string) error {
	var currentID string
	err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(current_prompt_id, '') FROM agents WHERE id = {:agent}`,
	).Bind(dbx.Params{"agent": agentID}).Row(&currentID)
	if err != nil {
		return err
	}
	if currentID != "" {
		return nil
	}
	_, err = store.SavePrompt(agentID, template, "builtin default", "system")
	return err
}

func (store *Store) ResetPromptToDefault(agentID string, template string) (int, error) {
	return store.SavePrompt(agentID, template, "restored to the builtin default", "system")
}

func (store *Store) SavePrompt(agentID string, template, note, updatedBy string) (int, error) {
	var version int
	err := store.withTransaction("save prompt", func(txApp core.App) error {
		var maxVersion int
		if err := txApp.NonconcurrentDB().NewQuery(
			`SELECT COALESCE(MAX(version), 0) FROM agent_prompts WHERE agent_id = {:agent}`,
		).Bind(dbx.Params{"agent": agentID}).Row(&maxVersion); err != nil {
			return err
		}
		version = maxVersion + 1
		promptRecord, err := createRecord(txApp, "agent_prompts", map[string]any{
			"agent_id": agentID, "version": version, "template_text": template,
			"note": note, "updated_by": updatedBy,
		})
		if err != nil {
			return err
		}
		agent, err := txApp.FindRecordById("agents", agentID)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("agent %s not found", agentID)
		}
		if err != nil {
			return err
		}
		agent.Set("current_prompt_id", promptRecord.Id)
		return txApp.Save(agent)
	})
	return version, err
}

func (store *Store) ListPromptVersions(agentID string) ([]PromptVersion, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT version, COALESCE(template_text, ''), COALESCE(note, ''), COALESCE(created, '')
FROM agent_prompts WHERE agent_id = {:agent} ORDER BY version DESC`).
		Bind(dbx.Params{"agent": agentID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PromptVersion{}
	for rows.Next() {
		var promptVersion PromptVersion
		var createdAt string
		if err := rows.Scan(&promptVersion.Version, &promptVersion.Template, &promptVersion.Note, &createdAt); err != nil {
			return nil, err
		}
		promptVersion.CreatedAt = parsePBTime(createdAt)
		out = append(out, promptVersion)
	}
	return out, rows.Err()
}

func (store *Store) ListMCP() ([]*MCPServer, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, name, transport, COALESCE(command, ''), COALESCE(args, '[]'), COALESCE(env, ''),
       COALESCE(url, ''), enabled, insecure
FROM mcp_servers ORDER BY rowid`).Rows()
	if err != nil {
		return nil, err
	}
	var servers []*MCPServer
	for rows.Next() {
		server := MCPServer{}
		var args, env string
		var enabled, insecure int
		if err := rows.Scan(&server.ID, &server.Name, &server.Transport, &server.Command, &args, &env,
			&server.URL, &enabled, &insecure); err != nil {
			rows.Close()
			return nil, err
		}
		server.Enabled = enabled != 0
		server.Insecure = insecure != 0
		server.Args = json.RawMessage(args)
		opened, err := openJSONSecret(store.currentSecretBox(), env, mcpEnvAAD)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("mcp_servers id=%s env: %w", server.ID, err)
		}
		server.Env = json.RawMessage(opened)
		servers = append(servers, &server)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, server := range servers {
		server.Tools, _ = store.MCPToolNames(server.ID)
	}
	return servers, nil
}

func (store *Store) MCPToolNames(serverID string) ([]string, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT tool_name FROM mcp_tools_cache WHERE server_id = {:server} ORDER BY tool_name`,
	).Bind(dbx.Params{"server": serverID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (store *Store) MCPToolsDetailed(serverID string) ([]MCPTool, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT tool_name, COALESCE(description, '') FROM mcp_tools_cache WHERE server_id = {:server} ORDER BY tool_name`,
	).Bind(dbx.Params{"server": serverID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tools []MCPTool
	for rows.Next() {
		tool := MCPTool{}
		if err := rows.Scan(&tool.Name, &tool.Description); err != nil {
			return nil, err
		}
		tools = append(tools, tool)
	}
	return tools, rows.Err()
}

func (store *Store) SaveMCPTools(serverID string, tools []MCPTool) error {
	return store.withTransaction("save mcp tools", func(txApp core.App) error {
		if err := deleteRecordsWhere(txApp, "mcp_tools_cache", "server_id = {:server}", dbx.Params{"server": serverID}); err != nil {
			return err
		}
		for _, tool := range tools {
			if _, err := createRecord(txApp, "mcp_tools_cache", map[string]any{
				"server_id": serverID, "tool_name": tool.Name, "description": tool.Description,
				"discovered_at": pbNow(),
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) SaveMCP(server *MCPServer) (string, error) {
	if server == nil {
		return "", errors.New("mcp server is required")
	}
	args := string(server.Args)
	if args == "" {
		args = "[]"
	}
	envRaw := string(server.Env)
	if envRaw == "" {
		envRaw = "{}"
	}
	var savedID string
	err := store.withTransaction("save mcp server", func(txApp core.App) error {
		var record *core.Record
		if server.ID != "" {
			existing, err := txApp.FindRecordById("mcp_servers", server.ID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			record = existing
		}
		if record == nil {
			collection, err := txApp.FindCollectionByNameOrId("mcp_servers")
			if err != nil {
				return err
			}
			record = core.NewRecord(collection)
		}
		record.Set("name", server.Name)
		record.Set("transport", server.Transport)
		record.Set("command", server.Command)
		record.Set("args", args)
		record.Set("env", envRaw)
		record.Set("url", server.URL)
		record.Set("enabled", server.Enabled)
		record.Set("insecure", server.Insecure)
		if err := txApp.Save(record); err != nil {
			return err
		}
		savedID = record.Id
		return nil
	})
	if err != nil {
		return "", err
	}
	return savedID, nil
}

func (store *Store) DeleteMCP(id string) error {
	return store.withTransaction("delete mcp server", func(txApp core.App) error {
		if err := deleteRecordsWhere(txApp, "agent_visibility", "resource_kind = 'mcp' AND resource_id = {:id}", dbx.Params{"id": id}); err != nil {
			return err
		}
		record, err := txApp.FindRecordById("mcp_servers", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}

func (store *Store) AgentSkillNames(agentID string) ([]string, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT skill_name FROM agent_skill_visibility WHERE agent_id = {:agent} AND enabled = 1 ORDER BY skill_name`,
	).Bind(dbx.Params{"agent": agentID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (store *Store) SkillAgents(skillName string) ([]string, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT agent_id FROM agent_skill_visibility WHERE skill_name = {:skill} AND enabled = 1`,
	).Bind(dbx.Params{"skill": skillName}).Rows()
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

func (store *Store) SetAgentSkillVisibility(agentID string, names []string) error {
	return store.withTransaction("set agent skill visibility", func(txApp core.App) error {
		if _, err := txApp.NonconcurrentDB().NewQuery(
			`UPDATE agent_skill_visibility SET enabled = 0 WHERE agent_id = {:agent}`,
		).Bind(dbx.Params{"agent": agentID}).Execute(); err != nil {
			return err
		}
		for _, name := range names {
			record, err := findVisibilitySkill(txApp, agentID, name)
			if err != nil {
				return err
			}
			if record == nil {
				if _, err := createRecord(txApp, "agent_skill_visibility", map[string]any{
					"agent_id": agentID, "skill_name": name, "enabled": true,
				}); err != nil {
					return err
				}
				continue
			}
			record.Set("enabled", true)
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func findVisibilitySkill(txApp core.App, agentID, skillName string) (*core.Record, error) {
	return findByFilter(txApp, "agent_skill_visibility", "agent_id = {:agent} && skill_name = {:skill}",
		dbx.Params{"agent": agentID, "skill": skillName})
}

func (store *Store) ToggleSkillVisibility(agentID string, skillName string, on bool) error {
	return store.withTransaction("toggle skill visibility", func(txApp core.App) error {
		record, err := findVisibilitySkill(txApp, agentID, skillName)
		if err != nil {
			return err
		}
		if record == nil {
			_, err := createRecord(txApp, "agent_skill_visibility", map[string]any{
				"agent_id": agentID, "skill_name": skillName, "enabled": on,
			})
			return err
		}
		record.Set("enabled", on)
		return txApp.Save(record)
	})
}

func (store *Store) DeleteSkillVisibility(skillName string) error {
	return store.withTransaction("delete skill visibility", func(txApp core.App) error {
		return deleteRecordsWhere(txApp, "agent_skill_visibility", "skill_name = {:skill}", dbx.Params{"skill": skillName})
	})
}

func (store *Store) AgentVisible(agentID string, kind string) ([]string, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT resource_id FROM agent_visibility WHERE agent_id = {:agent} AND resource_kind = {:kind} AND enabled = 1`,
	).Bind(dbx.Params{"agent": agentID, "kind": kind}).Rows()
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

func (store *Store) ResourceAgents(kind string, resourceID string) ([]string, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT agent_id FROM agent_visibility WHERE resource_kind = {:kind} AND resource_id = {:resource} AND enabled = 1`,
	).Bind(dbx.Params{"kind": kind, "resource": resourceID}).Rows()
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

func (store *Store) SetAgentVisibilityKind(agentID string, kind string, resourceIDs []string) error {
	return store.withTransaction("set agent visibility", func(txApp core.App) error {
		if _, err := txApp.NonconcurrentDB().NewQuery(
			`DELETE FROM agent_visibility WHERE agent_id = {:agent} AND resource_kind = {:kind}`,
		).Bind(dbx.Params{"agent": agentID, "kind": kind}).Execute(); err != nil {
			return err
		}
		for _, resourceID := range resourceIDs {
			if _, err := createRecord(txApp, "agent_visibility", map[string]any{
				"agent_id": agentID, "resource_kind": kind, "resource_id": resourceID,
				"mcp_tool_name": "", "enabled": true,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) ToggleVisibility(agentID string, kind string, resourceID string, on bool) error {
	return store.withTransaction("toggle visibility", func(txApp core.App) error {
		record, err := findByFilter(txApp, "agent_visibility",
			"agent_id = {:agent} && resource_kind = {:kind} && resource_id = {:resource}",
			dbx.Params{"agent": agentID, "kind": kind, "resource": resourceID})
		if err != nil {
			return err
		}
		if !on {
			if record == nil {
				return nil
			}
			return txApp.Delete(record)
		}
		if record != nil {
			record.Set("enabled", true)
			return txApp.Save(record)
		}
		_, err = createRecord(txApp, "agent_visibility", map[string]any{
			"agent_id": agentID, "resource_kind": kind, "resource_id": resourceID,
			"mcp_tool_name": "", "enabled": true,
		})
		return err
	})
}
