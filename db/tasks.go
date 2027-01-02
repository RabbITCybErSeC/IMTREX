package db

import (
	"context"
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

const MinPlanHeartbeatSeconds = 600
const MaxTaskSourceCount = 8
const MaxTaskCompanyCount = 32
const taskCompanyAssetSource = "company"

var (
	ErrTaskCompanyIDsInvalid = errors.New("invalid task company ids")
	ErrTaskCompanyNotFound   = errors.New("task company not found")
)

func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

func NormalizeTaskCompanyIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, min(len(ids), MaxTaskCompanyCount))
	normalized := make([]string, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, fmt.Errorf("%w: company id must be non-empty", ErrTaskCompanyIDsInvalid)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	return normalized, nil
}

func normalizeHeartbeat(seconds int) int {
	if seconds < MinPlanHeartbeatSeconds {
		return MinPlanHeartbeatSeconds
	}
	return seconds
}

func (store *Store) CreateTask(description, goal string, llmProfileID *string, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []string
	if llmProfileID != nil {
		ids = []string{*llmProfileID}
	}
	return store.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (store *Store) CreateTaskWithOptions(description, goal string, options TaskCreateOptions) (*Task, error) {
	if len(options.SourceTaskIDs) > MaxTaskSourceCount {
		return nil, fmt.Errorf("too many source tasks: got %d, maximum is %d", len(options.SourceTaskIDs), MaxTaskSourceCount)
	}
	companyIDs, err := NormalizeTaskCompanyIDs(options.CompanyIDs)
	if err != nil {
		return nil, err
	}
	options.CompanyIDs = companyIDs
	if options.TimeoutSeconds < 0 {
		options.TimeoutSeconds = 0
	}
	options.PlanHeartbeatSeconds = normalizeHeartbeat(options.PlanHeartbeatSeconds)
	coverageEnabled := options.CoverageEnabled == nil || *options.CoverageEnabled
	var taskID string
	err = store.withTransaction("create task", func(txApp core.App) error {
		var categoryName string
		if options.CategoryID != nil {
			if strings.TrimSpace(*options.CategoryID) == "" {
				return fmt.Errorf("%w: category id is required", ErrTaskCategoryInvalid)
			}
			category, err := txApp.FindRecordById("task_categories", *options.CategoryID)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrTaskCategoryNotFound
			}
			if err != nil {
				return err
			}
			categoryName = category.GetString("name")
		}
		exploration, err := createRecord(txApp, "explorations", map[string]any{
			"description": description, "goal": goal, "status": "open", "round_no": 0,
		})
		if err != nil {
			return err
		}
		originPayload, _ := json.Marshal(map[string]any{
			"summary":     "task start: " + description + "; goal: " + goal,
			"description": description,
			"goal":        goal,
		})
		if _, err := createRecord(txApp, "exploration_nodes", map[string]any{
			"exploration_id": exploration.Id, "kind": KindFact, "payload": string(originPayload),
			"priority": 0, "state": StateOrigin, "origin": "system",
		}); err != nil {
			return err
		}
		activeProfileID := ""
		if len(options.LLMProfileIDs) > 0 {
			activeProfileID = options.LLMProfileIDs[0]
		}
		fields := map[string]any{
			"name": options.Name, "description": description, "goal": goal,
			"exploration_id": exploration.Id, "status": "created",
			"llm_profile_id": activeProfileID, "active_llm_profile_id": activeProfileID,
			"timeout_seconds": options.TimeoutSeconds, "plan_heartbeat_seconds": options.PlanHeartbeatSeconds,
			"coverage_enabled": coverageEnabled, "token_budget": options.TokenBudget,
			"turn_budget": options.TurnBudget, "intent_token_budget": options.IntentTokenBudget,
			"intent_turn_budget": options.IntentTurnBudget, "wrapup_reserve_tokens": options.WrapupReserveTokens,
			"wrapup_reserve_turns": options.WrapupReserveTurns, "quiet_mode": options.QuietMode,
			"llm_rotate": options.LLMRotate, "turbo": options.Turbo,
		}
		if options.CategoryID != nil {
			fields["category_id"] = *options.CategoryID
		}
		_ = categoryName
		record, err := createRecord(txApp, "tasks", fields)
		if err != nil {
			return err
		}
		taskID = record.Id
		if err := insertTaskRelations(txApp, taskID, options.SourceTaskIDs); err != nil {
			return err
		}
		if err := insertTaskCompanies(txApp, taskID, options.CompanyIDs); err != nil {
			return err
		}
		if err := insertTaskLLMProfiles(txApp, taskID, options.LLMProfileIDs); err != nil {
			return err
		}
		return insertTaskInterceptRules(txApp, taskID, options.InterceptRules)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTask(taskID)
}

func insertTaskRelations(txApp core.App, taskID string, sourceIDs []string) error {
	seen := map[string]bool{}
	for _, sourceID := range sourceIDs {
		sourceID = strings.TrimSpace(sourceID)
		if sourceID == "" || sourceID == taskID || seen[sourceID] {
			return fmt.Errorf("invalid or duplicate source task id %s", sourceID)
		}
		seen[sourceID] = true
		source, err := findByFilter(txApp, "tasks", "id = {:id} && deleted_at = ''", dbx.Params{"id": sourceID})
		if err != nil {
			return err
		}
		if source == nil {
			return fmt.Errorf("source task %s not found", sourceID)
		}
		if _, err := createRecord(txApp, "task_relations", map[string]any{
			"task_id": taskID, "source_task_id": sourceID,
		}); err != nil {
			return err
		}
	}
	return nil
}

func insertTaskCompanies(txApp core.App, taskID string, companyIDs []string) error {
	if len(companyIDs) == 0 {
		return nil
	}
	inserted := 0
	for _, companyID := range companyIDs {
		company, err := findByField(txApp, "companies", "id", companyID)
		if err != nil {
			return err
		}
		if company == nil {
			return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
		}
		now := pbNow()
		if _, err := createRecord(txApp, "task_scope", map[string]any{
			"task_id": taskID, "kind": "company", "company_id": companyID,
			"source": "manual", "reason": "company linked when the task was created",
			"approved_by_operator": false, "expanded": false, "ip_family": 0,
			"net_start": "", "net_end": "",
		}); err != nil {
			return err
		}
		inserted++
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id, COALESCE(task_ids, '[]') FROM assets WHERE company_id = {:company}`,
		).Bind(dbx.Params{"company": companyID}).Rows()
		if err != nil {
			return err
		}
		type companyAsset struct {
			id      string
			taskIDs []string
		}
		var assets []companyAsset
		for rows.Next() {
			var assetID, encoded string
			if err := rows.Scan(&assetID, &encoded); err != nil {
				rows.Close()
				return err
			}
			var taskIDs []string
			_ = json.Unmarshal([]byte(encoded), &taskIDs)
			assets = append(assets, companyAsset{id: assetID, taskIDs: taskIDs})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, asset := range assets {
			taskIDs := mergeTaskIDs(asset.taskIDs, taskID)
			encoded, err := encodeJSON(taskIDs)
			if err != nil {
				return err
			}
			if _, err := txApp.NonconcurrentDB().NewQuery(
				`UPDATE assets SET task_ids = {:tasks}, updated = {:now} WHERE id = {:id}`,
			).Bind(dbx.Params{"tasks": encoded, "now": now, "id": asset.id}).Execute(); err != nil {
				return err
			}
			if _, err := txApp.NonconcurrentDB().NewQuery(`
INSERT INTO task_asset_links (id, task_id, asset_id, source, source_summary, source_node_id, created, updated)
VALUES ({:id}, {:task}, {:asset}, {:source}, {:summary}, '', {:now}, {:now})
ON CONFLICT (task_id, asset_id) DO UPDATE SET
    source = {:source}, source_summary = {:summary}, source_node_id = '', updated = {:now}`).Bind(dbx.Params{
				"id":      core.GenerateDefaultRandomId(),
				"task":    taskID,
				"asset":   asset.id,
				"source":  taskCompanyAssetSource,
				"summary": "company linked when the task was created: " + company.GetString("name"),
				"now":     now,
			}).Execute(); err != nil {
				return err
			}
		}
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}
	return nil
}

const taskColumns = `id, COALESCE(name, ''), COALESCE(category_id, ''),
COALESCE((SELECT category.name FROM task_categories category WHERE category.id = tasks.category_id), ''),
COALESCE(description, ''), COALESCE(goal, ''), COALESCE(exploration_id, ''), COALESCE(status, ''),
paused, queued, COALESCE(queued_at, ''), COALESCE(queue_mode, ''), COALESCE(llm_profile_id, ''),
COALESCE(active_llm_profile_id, ''), COALESCE(parent_ref, ''), COALESCE(pinned_at, ''),
COALESCE(created, ''), COALESCE(completed_at, ''), timeout_seconds, plan_heartbeat_seconds,
coverage_enabled, COALESCE(first_run_at, ''), COALESCE(deadline_at, ''), token_budget, turn_budget,
intent_token_budget, intent_turn_budget, wrapup_reserve_tokens, wrapup_reserve_turns, quiet_mode,
COALESCE(paused_at, ''), paused_total_seconds, llm_rotate, turbo`

func scanTask(row interface{ Scan(...any) error }) (*Task, error) {
	task := &Task{}
	var categoryID, categoryName, queuedAt, llmProfileID, activeProfileID, parentRef, pinnedAt, createdAt,
		completedAt, firstRunAt, deadlineAt, pausedAt string
	var paused, queued, coverageEnabled, quietMode, llmRotate, turbo int
	if err := row.Scan(
		&task.ID, &task.Name, &categoryID, &categoryName, &task.Description, &task.Goal,
		&task.ExplorationID, &task.Status, &paused, &queued, &queuedAt, &task.QueueMode,
		&llmProfileID, &activeProfileID, &parentRef, &pinnedAt, &createdAt, &completedAt,
		&task.TimeoutSeconds, &task.PlanHeartbeatSeconds, &coverageEnabled, &firstRunAt,
		&deadlineAt, &task.TokenBudget, &task.TurnBudget, &task.IntentTokenBudget,
		&task.IntentTurnBudget, &task.WrapupReserveTokens, &task.WrapupReserveTurns, &quietMode,
		&pausedAt, &task.PausedTotalSeconds, &llmRotate, &turbo,
	); err != nil {
		return nil, err
	}
	if categoryID != "" {
		task.CategoryID = &categoryID
		task.CategoryName = categoryName
	}
	if llmProfileID != "" {
		task.LLMProfileID = &llmProfileID
	}
	if activeProfileID != "" {
		task.ActiveLLMProfileID = &activeProfileID
	}
	task.ParentRef = parentRef
	if pinnedAt != "" {
		task.Pinned = true
		parsed := parsePBTime(pinnedAt)
		task.PinnedAt = &parsed
	}
	task.CreatedAt = parsePBTime(createdAt)
	task.CompletedAt = optionalPBTime(completedAt)
	task.FirstRunAt = optionalPBTime(firstRunAt)
	task.DeadlineAt = optionalPBTime(deadlineAt)
	task.PausedAt = optionalPBTime(pausedAt)
	if queuedAt != "" {
		parsed := parsePBTime(queuedAt)
		task.QueuedAt = &parsed
	}
	task.Paused = paused != 0
	task.Queued = queued != 0
	task.CoverageEnabled = coverageEnabled != 0
	task.QuietMode = quietMode != 0
	task.LLMRotate = llmRotate != 0
	task.Turbo = turbo != 0
	return task, nil
}

func optionalPBTime(value string) *time.Time {
	if value == "" {
		return nil
	}
	parsed := parsePBTime(value)
	return &parsed
}

func (store *Store) SetParentRef(id, parentRef string) error {
	return store.withTransaction("set task parent ref", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("parent_ref", parentRef)
		return txApp.Save(record)
	})
}

func (store *Store) ListTasks() ([]*Task, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + taskColumns + ` FROM tasks WHERE deleted_at = ''
ORDER BY (COALESCE(pinned_at, '') != '') DESC, pinned_at DESC, rowid DESC`).Rows()
	if err != nil {
		return nil, err
	}
	var tasks []*Task
	for rows.Next() {
		task, err := scanTask(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if err := store.hydrateTasksContext(tasks); err != nil {
		return nil, err
	}
	return tasks, nil
}

func (store *Store) UpdateTask(id string, patch TaskPatch) (*Task, error) {
	err := store.withTransaction("update task", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" {
			return nil
		}
		if patch.Name != nil {
			record.Set("name", *patch.Name)
		}
		if patch.Pinned != nil {
			if *patch.Pinned {
				if strings.TrimSpace(record.GetString("pinned_at")) == "" {
					record.Set("pinned_at", pbNow())
				}
			} else {
				record.Set("pinned_at", "")
			}
		}
		if patch.Turbo != nil {
			record.Set("turbo", *patch.Turbo)
		}
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetTask(id)
}

func (store *Store) GetTask(id string) (*Task, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + taskColumns + ` FROM tasks WHERE id = {:id} AND deleted_at = ''`,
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
	task, err := scanTask(rows)
	if err != nil {
		return nil, err
	}
	rows.Close()
	if err := store.hydrateTaskContext(task); err != nil {
		return nil, err
	}
	return task, nil
}

func (store *Store) TaskTurboEnabled(ctx context.Context, taskID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var turbo int
	err := store.NonconcurrentDB().NewQuery(
		`SELECT turbo FROM tasks WHERE id = {:id} AND deleted_at = ''`,
	).Bind(dbx.Params{"id": taskID}).Row(&turbo)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return turbo != 0, err
}

func (store *Store) ListTaskTurboStates(ctx context.Context) (map[string]bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT id, turbo FROM tasks WHERE deleted_at = ''`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := map[string]bool{}
	for rows.Next() {
		var id string
		var turbo int
		if err := rows.Scan(&id, &turbo); err != nil {
			return nil, err
		}
		states[id] = turbo != 0
	}
	return states, rows.Err()
}

func (store *Store) SetTaskTurbo(ctx context.Context, taskID string, turbo bool) (previous bool, found bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, false, err
	}
	err = store.withTransaction("set task turbo", func(txApp core.App) error {
		previous, found = false, false
		record, err := txApp.FindRecordById("tasks", taskID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" {
			return nil
		}
		previous = record.GetBool("turbo")
		found = true
		record.Set("turbo", turbo)
		return txApp.Save(record)
	})
	return previous, found, err
}

func (store *Store) SetPaused(id string, paused bool) error {
	return store.withTransaction("set task paused", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("paused", paused)
		return txApp.Save(record)
	})
}

func (store *Store) SetTaskLLMRotate(taskID string, rotate bool) error {
	return store.withTransaction("set task llm rotate", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", taskID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" {
			return nil
		}
		record.Set("llm_rotate", rotate)
		return txApp.Save(record)
	})
}

func (store *Store) ReplaceTaskLLMProfilesWithRotate(taskID string, profileIDs []string, activeProfileID string, rotate *bool) error {
	return store.ReplaceTaskLLMProfiles(taskID, profileIDs, activeProfileID, rotate)
}

func (store *Store) Enqueue(id string, mode string) error {
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	return store.withTransaction("enqueue task", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		queuedAt := record.GetString("queued_at")
		if !record.GetBool("queued") || queuedAt == "" {
			queuedAt = pbNow()
		}
		queueMode := record.GetString("queue_mode")
		if queueMode == "bootstrap" || mode == "bootstrap" {
			queueMode = "bootstrap"
		} else {
			queueMode = "resume"
		}
		record.Set("queued", true)
		record.Set("queued_at", queuedAt)
		record.Set("queue_mode", queueMode)
		return txApp.Save(record)
	})
}

func (store *Store) Dequeue(id string, clearMode bool) error {
	return store.withTransaction("dequeue task", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("queued", false)
		record.Set("queued_at", "")
		if clearMode {
			record.Set("queue_mode", "")
		}
		return txApp.Save(record)
	})
}

func (store *Store) SetQueued(id string, queued bool) error {
	if queued {
		return store.Enqueue(id, "bootstrap")
	}
	return store.Dequeue(id, true)
}

func (store *Store) SetStatus(id, status string) error {
	return store.withTransaction("set task status", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("status", status)
		if IsTerminal(status) {
			if strings.TrimSpace(record.GetString("completed_at")) == "" {
				record.Set("completed_at", pbNow())
			}
		} else {
			record.Set("completed_at", "")
		}
		return txApp.Save(record)
	})
}

func (store *Store) SetTerminalStatusGuarded(id, status string) (bool, error) {
	won := false
	err := store.withTransaction("set terminal status guarded", func(txApp core.App) error {
		won = false
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if IsTerminal(record.GetString("status")) {
			return nil
		}
		record.Set("status", status)
		if strings.TrimSpace(record.GetString("completed_at")) == "" {
			record.Set("completed_at", pbNow())
		}
		if err := txApp.Save(record); err != nil {
			return err
		}
		won = true
		return nil
	})
	return won, err
}

func (store *Store) StampFirstRun(id string, timeoutSeconds int) (*time.Time, error) {
	var deadline *time.Time
	err := store.withTransaction("stamp task first run", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return sql.ErrNoRows
		}
		if err != nil {
			return err
		}
		deadline = nil
		firstRun := strings.TrimSpace(record.GetString("first_run_at"))
		if firstRun != "" {
			deadline = optionalPBTime(record.GetString("deadline_at"))
			return nil
		}
		now := time.Now().UTC()
		record.Set("first_run_at", formatPBTime(now))
		if timeoutSeconds > 0 {
			value := now.Add(time.Duration(timeoutSeconds) * time.Second)
			record.Set("deadline_at", formatPBTime(value))
			deadline = &value
		} else {
			record.Set("deadline_at", "")
		}
		return txApp.Save(record)
	})
	return deadline, err
}

func (store *Store) TaskBudgetUsage(taskID string) (BudgetUsage, error) {
	var usage BudgetUsage
	var turns int64
	err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(SUM(COALESCE(input_tokens,0)+COALESCE(output_tokens,0)+COALESCE(cache_read,0)+COALESCE(cache_write,0)),0),
       COUNT(*)
FROM llm_usage
WHERE task_id = {:task} AND worker IN ('planner','worker','judge','compactor')`).
		Bind(dbx.Params{"task": taskID}).Row(&usage.Tokens, &turns)
	usage.Turns = int(turns)
	return usage, err
}

func (store *Store) TaskBudgetSettings(taskID string) (TaskBudgetSettings, error) {
	var settings TaskBudgetSettings
	var quietMode int
	err := store.NonconcurrentDB().NewQuery(`
SELECT token_budget, turn_budget, intent_token_budget, intent_turn_budget,
       wrapup_reserve_tokens, wrapup_reserve_turns, quiet_mode
FROM tasks WHERE id = {:id} AND deleted_at = ''`).
		Bind(dbx.Params{"id": taskID}).Row(&settings.TokenBudget, &settings.TurnBudget,
		&settings.IntentTokenBudget, &settings.IntentTurnBudget, &settings.WrapupReserveTokens,
		&settings.WrapupReserveTurns, &quietMode)
	settings.QuietMode = quietMode != 0
	return settings, err
}

func (store *Store) PauseTaskClock(id string) error {
	return store.withTransaction("pause task clock", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" {
			return nil
		}
		if strings.TrimSpace(record.GetString("paused_at")) == "" {
			record.Set("paused_at", pbNow())
		}
		return txApp.Save(record)
	})
}

func (store *Store) ResumeTaskClock(id string) (time.Duration, *time.Time, error) {
	var credited time.Duration
	var deadline *time.Time
	err := store.withTransaction("resume task clock", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" {
			return nil
		}
		now := time.Now().UTC()
		pausedAt := strings.TrimSpace(record.GetString("paused_at"))
		if pausedAt != "" {
			paused := parsePBTime(pausedAt)
			if !paused.IsZero() && now.After(paused) {
				credited = now.Sub(paused)
				record.Set("paused_total_seconds", int64(record.GetInt("paused_total_seconds"))+int64(credited.Seconds()))
				if deadlineAt := strings.TrimSpace(record.GetString("deadline_at")); deadlineAt != "" {
					value := parsePBTime(deadlineAt).Add(credited)
					record.Set("deadline_at", formatPBTime(value))
				}
			}
		}
		record.Set("paused_at", "")
		if err := txApp.Save(record); err != nil {
			return err
		}
		deadline = optionalPBTime(record.GetString("deadline_at"))
		return nil
	})
	return credited, deadline, err
}

func (store *Store) DeleteTask(id string) error {
	_, err := store.DeleteTaskCascade(id, false, false)
	return err
}

func (store *Store) DeleteTaskCascade(id string, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	records := len(deleteLLMRecords) > 0 && deleteLLMRecords[0]
	return store.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, records, nil)
}

func (store *Store) DeleteTaskCascadePrepared(id string, deleteAssets, deleteFindings, deleteLLMRecords bool, prepare func(TaskDeletePreparation) error) (TaskDeleteResult, error) {
	var result TaskDeleteResult
	var explorationID string
	err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(exploration_id, '') FROM tasks WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Row(&explorationID)
	if errors.Is(err, sql.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if prepare != nil {
		hosts, err := store.Assets().HostsForTaskDeletion(id, explorationID)
		if err != nil {
			return result, err
		}
		if err := prepare(TaskDeletePreparation{ExplorationID: explorationID, TrafficHosts: hosts}); err != nil {
			return result, err
		}
	}
	err = store.withTransaction("delete task cascade", func(txApp core.App) error {
		if deleteAssets {
			deleted, detached, err := deleteTaskAssets(txApp, id, explorationID)
			if err != nil {
				return err
			}
			result.AssetsDeleted = deleted
			result.AssetsDetached = detached
		}
		if deleteFindings {
			var count int
			_ = txApp.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM findings WHERE task_id = {:task}`).
				Bind(dbx.Params{"task": id}).Row(&count)
			if err := deleteRecordsWhere(txApp, "findings", "task_id = {:task}", dbx.Params{"task": id}); err != nil {
				return err
			}
			result.FindingsDeleted = int64(count)
		} else {
			if err := clearRelationWhere(txApp, "findings", "task_id", id); err != nil {
				return err
			}
		}
		if err := clearFindingsNodeForExploration(txApp, explorationID); err != nil {
			return err
		}
		if deleteLLMRecords {
			var before int
			_ = txApp.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM llm_records WHERE COALESCE(task_id,'') = {:task}`).
				Bind(dbx.Params{"task": id}).Row(&before)
			if err := deleteRecordsWhere(txApp, "llm_records", "COALESCE(task_id,'') = {:task}", dbx.Params{"task": id}); err != nil {
				return err
			}
			result.LLMRecordsDeleted = int64(before)
		}
		taskRecord, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := txApp.Delete(taskRecord); err != nil {
			return err
		}
		if explorationID != "" {
			explorationRecord, err := txApp.FindRecordById("explorations", explorationID)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			return txApp.Delete(explorationRecord)
		}
		return nil
	})
	return result, err
}

func clearFindingsNodeForExploration(txApp core.App, explorationID string) error {
	if explorationID == "" {
		return nil
	}
	rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM findings WHERE node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id = {:exp})`).
		Bind(dbx.Params{"exp": explorationID}).Rows()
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
		record, err := txApp.FindRecordById("findings", id)
		if err != nil {
			return err
		}
		record.Set("node_id", "")
		if err := txApp.Save(record); err != nil {
			return err
		}
	}
	return nil
}

func deleteTaskAssets(txApp core.App, taskID, explorationID string) (deleted int64, detached int64, err error) {
	rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM assets WHERE EXISTS (SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})
UNION
SELECT anchor.asset_id FROM exploration_anchors anchor
JOIN exploration_nodes node ON node.id = anchor.node_id
WHERE node.exploration_id = {:exploration}`).
		Bind(dbx.Params{"task": taskID, "exploration": explorationID}).Rows()
	if err != nil {
		return 0, 0, err
	}
	var candidateIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, 0, err
		}
		candidateIDs = append(candidateIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()
	for _, assetID := range candidateIDs {
		record, err := txApp.FindRecordById("assets", assetID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return deleted, detached, err
		}
		var taskIDs []string
		_ = json.Unmarshal([]byte(record.GetString("task_ids")), &taskIDs)
		shared := assetSharedWithOtherTask(txApp, assetID, taskID, taskIDs)
		if shared {
			remaining := make([]string, 0, len(taskIDs))
			changed := false
			for _, candidate := range taskIDs {
				if candidate == taskID {
					changed = true
					continue
				}
				remaining = append(remaining, candidate)
			}
			if changed {
				encoded, err := encodeJSON(remaining)
				if err != nil {
					return deleted, detached, err
				}
				record.Set("task_ids", encoded)
				if err := txApp.Save(record); err != nil {
					return deleted, detached, err
				}
				if err := syncTaskAssetLinks(txApp, assetID, remaining); err != nil {
					return deleted, detached, err
				}
				detached++
			}
			continue
		}
		if err := txApp.Delete(record); err != nil {
			return deleted, detached, err
		}
		deleted++
	}
	return deleted, detached, nil
}

func assetSharedWithOtherTask(txApp core.App, assetID, taskID string, taskIDs []string) bool {
	for _, candidate := range taskIDs {
		if candidate == taskID {
			continue
		}
		var exists int
		if err := txApp.NonconcurrentDB().NewQuery(
			`SELECT EXISTS(SELECT 1 FROM tasks WHERE id = {:id} AND deleted_at = '')`,
		).Bind(dbx.Params{"id": candidate}).Row(&exists); err == nil && exists != 0 {
			return true
		}
	}
	var anchorShared int
	_ = txApp.NonconcurrentDB().NewQuery(`
SELECT EXISTS(
  SELECT 1
  FROM exploration_anchors anchor
  JOIN exploration_nodes node ON node.id = anchor.node_id
  JOIN tasks task ON task.exploration_id = node.exploration_id
  WHERE anchor.asset_id = {:asset} AND task.id != {:task} AND COALESCE(task.deleted_at, '') = ''
)`).Bind(dbx.Params{"asset": assetID, "task": taskID}).Row(&anchorShared)
	return anchorShared != 0
}

var _ = sort.Strings

type TaskAdmissionState struct {
	Status      string
	Paused      bool
	Queued      bool
	QueueMode   string
	QueuedAt    *time.Time
	CompletedAt *time.Time
	FirstRunAt  *time.Time
	DeadlineAt  *time.Time
}

func (store *Store) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) (TaskAdmissionState, error) {
	if queued && mode != "bootstrap" && mode != "resume" {
		return TaskAdmissionState{}, fmt.Errorf("invalid queue mode %q", mode)
	}
	if !queued {
		mode = ""
	}
	var state TaskAdmissionState
	err := store.withTransaction("apply task admission", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" || record.GetString("status") != expectedStatus {
			return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
		}
		now := time.Now().UTC()
		completedAt := record.GetString("completed_at")
		if IsTerminal(status) {
			if strings.TrimSpace(completedAt) == "" {
				completedAt = formatPBTime(now)
				record.Set("completed_at", completedAt)
			}
		} else {
			completedAt = ""
			record.Set("completed_at", "")
		}
		firstRunAt := record.GetString("first_run_at")
		deadlineAt := record.GetString("deadline_at")
		if expectedStatus == "timeout" && !IsTerminal(status) {
			firstRunAt = ""
			deadlineAt = ""
			record.Set("first_run_at", "")
			record.Set("deadline_at", "")
		}
		queuedAt := record.GetString("queued_at")
		queueMode := record.GetString("queue_mode")
		if queued {
			wasQueued := record.GetBool("queued")
			if !(preservePosition && wasQueued && queuedAt != "") {
				queuedAt = formatPBTime(now)
			}
			if (preservePosition && wasQueued && queueMode == "bootstrap") || mode == "bootstrap" {
				queueMode = "bootstrap"
			} else {
				queueMode = "resume"
			}
		} else {
			queuedAt = ""
			queueMode = ""
		}
		record.Set("status", status)
		record.Set("paused", false)
		record.Set("queued", queued)
		record.Set("queued_at", queuedAt)
		record.Set("queue_mode", queueMode)
		if err := txApp.Save(record); err != nil {
			return err
		}
		state = TaskAdmissionState{
			Status: status, Paused: false, Queued: queued, QueueMode: queueMode,
			QueuedAt: optionalPBTime(queuedAt), CompletedAt: optionalPBTime(completedAt),
			FirstRunAt: optionalPBTime(firstRunAt), DeadlineAt: optionalPBTime(deadlineAt),
		}
		return nil
	})
	return state, err
}

func (store *Store) ApplyTaskPause(id string) (string, error) {
	var mode string
	err := store.withTransaction("apply task pause", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task %s is unavailable for pause", id)
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" || record.GetBool("paused") || IsTerminal(record.GetString("status")) {
			return fmt.Errorf("task %s is unavailable for pause", id)
		}
		mode = record.GetString("queue_mode")
		record.Set("paused", true)
		record.Set("queued", false)
		record.Set("queued_at", "")
		return txApp.Save(record)
	})
	return mode, err
}

func (store *Store) ApplyTaskEnqueue(id, mode string) (time.Time, string, error) {
	if mode != "bootstrap" && mode != "resume" {
		return time.Time{}, "", fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var queueMode string
	err := store.withTransaction("apply task enqueue", func(txApp core.App) error {
		record, err := txApp.FindRecordById("tasks", id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task %s is unavailable for enqueue", id)
		}
		if err != nil {
			return err
		}
		if record.GetString("deleted_at") != "" {
			return fmt.Errorf("task %s is unavailable for enqueue", id)
		}
		now := time.Now().UTC()
		queuedAt = now
		if record.GetBool("queued") {
			if existing := optionalPBTime(record.GetString("queued_at")); existing != nil {
				queuedAt = *existing
			}
		}
		queueMode = record.GetString("queue_mode")
		if queueMode == "bootstrap" || mode == "bootstrap" {
			queueMode = "bootstrap"
		} else {
			queueMode = "resume"
		}
		record.Set("queued", true)
		record.Set("queued_at", formatPBTime(queuedAt))
		record.Set("queue_mode", queueMode)
		return txApp.Save(record)
	})
	return queuedAt, queueMode, err
}
