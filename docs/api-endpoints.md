# IMTREX HTTP Endpoint Index & Security Audit

Complete index of all HTTP endpoints exposed by the IMTREX server, together with a security and instance-information leakage audit.

## HTTP Listeners, Router & Service Layer

- **Primary HTTP API & WebUI** (`cmd/imtrex/main.go`, `server/server.go`, `server/api/`):
  - Default bind: `-addr :8787` (`ReadHeaderTimeout: 10s`).
  - **Gin router** (`server/api/router.go`): `api.NewEngine()` configures single-pass path decoding parity (`UseRawPath=true`, `UnescapePathValues=true`, `RedirectTrailingSlash=false`, `RedirectFixedPath=false`, `RemoveExtraSlash=false`, `HandleMethodNotAllowed=true`) plus panic recovery. `api.NewRouter(...)` attaches `SecurityHeaders()`, `/api/`-scoped `CORS -> RequireAuth` (`server/api/middleware.go`), and `NoRoute` WebUI / `/api/*` 404 isolation.
  - **Handler / Service boundary**: `Server.Handler()` mounts 15 dedicated Gin handlers in `server/api/` backed by transport-agnostic domain services in `server/*_service.go`. Services return `*api.ServiceError` and handlers map errors uniformly via `api.WriteError` (logging 5xx causes server-side and returning sanitized client messages).
  - Pre-auth allowlist (`server/api/middleware.go`): `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/init`, and `POST /api/auth/login`. Every other `/api/*` route requires a valid HS256 JWT (`Authorization: Bearer`, `imtrex_token` cookie, or `?token=` on SSE routes only).
  - `/` falls through `NoRoute` to the embedded Next.js static export (`server/webui_embed.go`, built with `-tags embedui`) or returns `404 Not Found` (`server/webui_stub.go`, default dev build).
- **Traffic Recording MITM Proxy** (`traffic/traffic.go`, started by `server/manager.go`):
  - Default bind: `-proxy 127.0.0.1:8788` (loopback only; empty disables). No proxy auth; CA files stored in `<dataDir>/traffic/_ca`.

Total registered concrete routes: **262** (261 Gin API routes across `server/api/*.go` + 1 WebUI `NoRoute` fallback).

### Handler & Service Layout

| Domain | Gin Handler (`server/api/`) | Service (`server/`) | Routes |
| --- | --- | --- | --- |
| Auth | `AuthHandler` (`auth.go`) | `authService` (`auth_service.go`) | 4 |
| System, Logs, Report & Update | `SystemHandler` (`system.go`) | `systemService` (`system_service.go`) | 12 |
| Workspace & Chat Uploads | `WorkspaceHandler` (`workspace.go`) | `workspaceService` (`workspace_service.go`) | 8 |
| Assets, Companies & ScopeSentry | `AssetHandler` (`assets.go`) | `assetService` (`assets_service.go`) | 15 |
| Commands, LLM Records & Settings | `CommandsSettingsHandler` (`commands_settings.go`) | `commandsSettingsService` (`commands_settings_service.go`) | 12 |
| Notifications | `NotifyHandler` (`notify.go`) | `notifyService` (`notify_service.go`) | 8 |
| Interception & Asset Blocklist | `InterceptHandler` (`intercept.go`) | `interceptService` (`intercept_service.go`) | 27 |
| Task Auxiliary (Meta/Cat/Tpl/Archive/Assets/LLM) | `TaskAuxHandler` (`task_aux.go`) | `taskAuxService` (`task_aux_service.go`) | 23 |
| Tasks Lifecycle, Control, Scope, Goals & Constraints | `TaskHandler` (`tasks.go`) | `taskService` (`tasks_service.go`) | 26 |
| Findings, Groups, Retests & Evidence | `FindingHandler` (`findings.go`) | `findingService` (`findings_service.go`) | 20 |
| Exploration Graph, Activity SSE & Traffic | `ExplorationHandler` (`exploration.go`) | `explorationService` (`exploration_service.go`) | 20 |
| Chat, Conversations, Mentions & Side Questions | `ConversationHandler` (`conversations.go`) | `conversationService` + `sideQuestionService` (`conversations_service.go`) | 25 |
| Agents, Prompts, Wrapup, Triggers & Visibility | `AgentsHandler` (`agents.go`) | `agentService` (`agents_service.go`) | 25 |
| Tools, Custom Tools, MCP & Skills FS | `ToolsSkillsHandler` (`tools_skills.go`) | `toolService` + `mcpService` + `skillService` (`tools_skills_service.go`) | 24 |
| LLM Config, Profiles, Pool & Retry | `LLMHandler` (`llm.go`) | `llmService` (`llm_service.go`) | 12 |
| WebUI Fallback | `NoRoute` (`router.go`) | `webui_embed.go` / `webui_stub.go` | 1 |

---

## Endpoint Index

### 1. Auth (4 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/auth/status` | `authStatus` (`server/auth.go`) | Exempt | Reports whether the admin password is initialized (`{"initialized": bool}`). |
| `POST` | `/api/auth/init` | `authInit` (`server/auth.go`) | Exempt | Sets the initial admin password and returns a JWT (`403` once initialized). |
| `POST` | `/api/auth/login` | `authLogin` (`server/auth.go`) | Exempt | Validates `username == "IMTREX"` and bcrypt password, returning a 7-day HS256 JWT. |
| `POST` | `/api/auth/change-password` | `authChangePassword` (`server/auth.go`) | JWT | Changes the admin password given a valid JWT and current password. |

### 2. Health, System & Logs (7 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/health` | `health` (`server/server.go`) | Exempt (minimal) / JWT (full) | Unauthenticated: `{"ok": true}`. Authenticated: adds `service` and `version`. |
| `GET` | `/api/stats` | `stats` (`server/server.go`) | JWT | Global and per-task engine mode, asset/traffic counts, goals, and activity heartbeat. |
| `GET` | `/api/logs` | `getLogs` (`server/server.go`) | JWT | Recent in-memory ring-buffer backend logs (`?since=&limit=`). |
| `GET` | `/api/logs/history` | `getLogsHistory` (`server/server.go`) | JWT | Paginated persisted backend logs from `server_logs` (`?before=&limit=`). |
| `GET` | `/api/logs/stream` | `streamLogs` (`server/server.go`) | JWT | SSE live stream of backend logs. |
| `GET` | `/api/audit` | `getAudit` (`server/server.go`) | JWT | Guard audit entries and attributions for a task. |
| `POST` | `/api/gc` | `gc` (`server/server.go`) | JWT | No-op stub returning `{"removed": 0}`. |

### 3. Self-Update (4 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/update/check` | `updateCheck` (`server/update.go`) | JWT | Queries GitHub releases and returns version comparison, platform, mode, and boot status. |
| `POST` | `/api/update/apply` | `updateApply` (`server/update.go`) | JWT | Downloads, verifies SHA256, stages new binary, and signals restart (`exit 75`). |
| `POST` | `/api/update/rollback` | `updateRollback` (`server/update.go`) | JWT | Stages rollback to `imtrex.old` and signals restart (`exit 75`). |
| `GET` | `/api/update/stream` | `updateStream` (`server/update.go`) | JWT | SSE stream of self-update download and staging progress. |

### 4. Tasks & Task Lifecycle (27 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/tasks` | `listTasks` (`server/server.go`) | JWT | Lists active tasks with metrics and the active task ID. |
| `POST` | `/api/tasks` | `createTask` (`server/server.go`) | JWT | Creates and optionally starts or queues a new task. |
| `GET` | `/api/tasks/{id}` | `getTask` (`server/server.go`) | JWT | Fetches details for a single task. |
| `PATCH` | `/api/tasks/{id}` | `updateTaskMetadata` (`server/task_metadata.go`) | JWT | Updates task metadata (name, pinned state, etc.). |
| `DELETE` | `/api/tasks/{id}` | `pgDeleteTask` (`server/server_mgmt.go`) | JWT | Deletes a task and optionally removes files, findings, and LLM records. |
| `PATCH` | `/api/tasks/{id}/category` | `updateTaskCategory` (`server/task_categories.go`) | JWT | Assigns or clears a task's category. |
| `POST` | `/api/tasks/category/batch` | `updateTasksCategoryBatch` (`server/task_categories.go`) | JWT | Batch assigns a category to multiple tasks. |
| `POST` | `/api/tasks/control/batch` | `controlTasksBatch` (`server/task_control.go`) | JWT | Batch pause/resume/stop control for multiple tasks. |
| `POST` | `/api/tasks/{id}/control` | `control` (`server/server.go`) | JWT | Controls a single task (pause, resume, stop, finish). |
| `PUT` | `/api/tasks/{id}/llm` | `updateTaskLLMProfiles` (`server/server.go`) | JWT | Sets the explicit task-level LLM profile chain. |
| `GET` | `/api/tasks/{id}/llm/resolution` | `taskLLMResolutionHandler` (`server/task_resolution.go`) | JWT | Returns the resolved effective LLM provider chain for a task. |
| `POST` | `/api/tasks/{id}/intents/{iid}/control` | `controlIntent` (`server/server.go`) | JWT | Controls a worker intent. |
| `POST` | `/api/tasks/{id}/intents/{iid}/messages` | `sendWorkerMessage` (`server/intent_intervention.go`) | JWT | Sends a live intervention message to a worker intent. |
| `POST` | `/api/tasks/{id}/intents/{iid}/rerun` | `rerunIntent` (`server/server.go`) | JWT | Reruns a blocked, exhausted, or stopped intent. |
| `POST` | `/api/tasks/{id}/intents/rerun-blocked` | `rerunBlocked` (`server/server.go`) | JWT | Bulk reruns all blocked intents for a task. |
| `POST` | `/api/active` | `setActive` (`server/server.go`) | JWT | Sets the globally active task ID. |
| `GET` | `/api/tasks/{id}/coverage` | `taskCoverage` (`server/server.go`) | JWT | Returns asset coverage metrics for a task. |
| `GET` | `/api/tasks/{id}/coverage-graph` | `taskCoverageGraph` (`server/server.go`) | JWT | Returns coverage graph nodes and edges for a task. |
| `GET` | `/api/tasks/{id}/asset-refs` | `taskAssetRefs` (`server/server.go`) | JWT | Lists assets attached or referenced by a task. |
| `POST` | `/api/tasks/{id}/assets` | `attachTaskAssets` (`server/task_assets.go`) | JWT | Attaches assets to a task. |
| `DELETE` | `/api/tasks/{id}/assets/{assetID}` | `detachTaskAsset` (`server/task_assets.go`) | JWT | Detaches an asset from a task. |
| `GET` | `/api/tasks/{id}/intent-assets` | `taskIntentAssets` (`server/task_assets.go`) | JWT | Lists assets associated with task intents. |
| `GET` | `/api/tasks/{id}/intercept-rules` | `taskInterceptListRules` (`server/task_intercept.go`) | JWT | Lists task-scoped asset allow/block rules. |
| `POST` | `/api/tasks/{id}/intercept-rules` | `taskInterceptCreateRule` (`server/task_intercept.go`) | JWT | Creates a task-scoped asset intercept rule. |
| `PUT` | `/api/tasks/{id}/intercept-rules/{rid}` | `taskInterceptUpdateRule` (`server/task_intercept.go`) | JWT | Updates a task-scoped asset intercept rule. |
| `DELETE` | `/api/tasks/{id}/intercept-rules/{rid}` | `taskInterceptDeleteRule` (`server/task_intercept.go`) | JWT | Deletes a task-scoped asset intercept rule. |
| `POST` | `/api/tasks/{id}/intercept-rules/{rid}/toggle` | `taskInterceptToggleRule` (`server/task_intercept.go`) | JWT | Toggles a task-scoped asset intercept rule. |

### 5. Task Categories, Templates & Archives (16 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/task-categories` | `pgListTaskCategories` (`server/task_categories.go`) | JWT | Lists task categories. |
| `POST` | `/api/task-categories` | `pgCreateTaskCategory` (`server/task_categories.go`) | JWT | Creates a task category. |
| `PATCH` | `/api/task-categories/{id}` | `pgRenameTaskCategory` (`server/task_categories.go`) | JWT | Renames a task category. |
| `DELETE` | `/api/task-categories/{id}` | `pgDeleteTaskCategory` (`server/task_categories.go`) | JWT | Deletes a task category. |
| `GET` | `/api/task-templates` | `pgListTaskTemplates` (`server/task_templates.go`) | JWT | Lists saved task templates. |
| `POST` | `/api/task-templates` | `pgCreateTaskTemplate` (`server/task_templates.go`) | JWT | Creates a task template. |
| `PATCH` | `/api/task-templates/{id}` | `pgUpdateTaskTemplate` (`server/task_templates.go`) | JWT | Updates a task template. |
| `DELETE` | `/api/task-templates/{id}` | `pgDeleteTaskTemplate` (`server/task_templates.go`) | JWT | Deletes a task template. |
| `GET` | `/api/task-archives` | `listTaskArchives` (`server/task_archives.go`) | JWT | Lists cold task archives and job status. |
| `GET` | `/api/task-archives/{id}` | `getTaskArchive` (`server/task_archives.go`) | JWT | Gets details for a single cold task archive. |
| `POST` | `/api/tasks/{id}/archive` | `queueTaskArchive` (`server/task_archives.go`) | JWT | Queues a task for cold archiving. |
| `POST` | `/api/tasks/archive/batch` | `queueTaskArchivesBatch` (`server/task_archives.go`) | JWT | Batch queues tasks for cold archiving. |
| `POST` | `/api/task-archives/{id}/restore` | `queueTaskArchiveRestore` (`server/task_archives.go`) | JWT | Queues restoration of an archived task. |
| `POST` | `/api/task-archives/restore/batch` | `restoreTaskArchivesBatch` (`server/task_archives.go`) | JWT | Batch queues archive restorations. |
| `DELETE` | `/api/task-archives/{id}` | `queueTaskArchiveDelete` (`server/task_archives.go`) | JWT | Queues deletion of a cold task archive. |
| `POST` | `/api/task-archives/delete/batch` | `deleteTaskArchivesBatch` (`server/task_archives.go`) | JWT | Batch queues cold archive deletions. |

### 6. Workspace File Manager (7 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/workspace/list` | `wsList` (`server/workspace.go`) | JWT | Lists entries under `dataDir` (excluding protected internal `traffic/_ca`). |
| `GET` | `/api/workspace/read` | `wsRead` (`server/workspace.go`) | JWT | Reads a UTF-8 workspace file (<= 2 MiB). |
| `POST` | `/api/workspace/write` | `wsWrite` (`server/workspace.go`) | JWT | Creates or overwrites a text file in the workspace. |
| `POST` | `/api/workspace/mkdir` | `wsMkdir` (`server/workspace.go`) | JWT | Creates a directory tree in the workspace. |
| `DELETE` | `/api/workspace/delete` | `wsDelete` (`server/workspace.go`) | JWT | Deletes a file or directory in the workspace. |
| `GET` | `/api/workspace/download` | `wsDownload` (`server/workspace.go`) | JWT | Downloads a workspace file as an attachment. |
| `POST` | `/api/workspace/upload` | `wsUpload` (`server/workspace.go`) | JWT | Uploads files via multipart form (<= 512 MiB). |

### 7. Goals, Constraints & Task Scope (11 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/tasks/{id}/scope` | `taskScopeList` (`server/server.go`) | JWT | Lists scope items for a task. |
| `POST` | `/api/tasks/{id}/scope` | `taskScopeAdd` (`server/server.go`) | JWT | Adds a scope item to a task. |
| `DELETE` | `/api/tasks/{id}/scope/{sid}` | `taskScopeDelete` (`server/server.go`) | JWT | Deletes a scope item from a task. |
| `GET` | `/api/tasks/{id}/goals` | `listGoals` (`server/goals_api.go`) | JWT | Lists task goals. |
| `POST` | `/api/tasks/{id}/goals` | `addGoal` (`server/goals_api.go`) | JWT | Adds a manual goal and revives the task. |
| `PATCH` | `/api/tasks/{id}/goals/{gid}` | `editGoal` (`server/goals_api.go`) | JWT | Edits a goal and revives the task. |
| `DELETE` | `/api/tasks/{id}/goals/{gid}` | `deleteGoal` (`server/goals_api.go`) | JWT | Hard-deletes a goal. |
| `GET` | `/api/tasks/{id}/constraints` | `listConstraints` (`server/constraints_api.go`) | JWT | Lists allow/deny operating constraints. |
| `POST` | `/api/tasks/{id}/constraints` | `addConstraint` (`server/constraints_api.go`) | JWT | Adds an operating constraint. |
| `PATCH` | `/api/tasks/{id}/constraints/{cid}` | `editConstraint` (`server/constraints_api.go`) | JWT | Edits an operating constraint. |
| `DELETE` | `/api/tasks/{id}/constraints/{cid}` | `deleteConstraint` (`server/constraints_api.go`) | JWT | Deletes an operating constraint. |

### 8. LLM Configuration, Profiles, Pool & Retry (12 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/llm` | `getLLM` (`server/server.go`) | JWT | Gets active global LLM configuration (`key_set` bool, API key omitted). |
| `POST` | `/api/llm` | `setLLM` (`server/server.go`) | JWT | Saves and applies the active global LLM configuration. |
| `POST` | `/api/llm/test` | `testLLM` (`server/server.go`) | JWT | Runs a live completion probe against an LLM configuration. |
| `GET` | `/api/llm/profiles` | `pgListProfiles` (`server/server_mgmt.go`) | JWT | Lists configured LLM profiles (`api_key_hint` only). |
| `POST` | `/api/llm/profiles` | `pgSaveProfile` (`server/server_mgmt.go`) | JWT | Creates or updates an LLM profile. |
| `DELETE` | `/api/llm/profiles/{id}` | `pgDeleteProfile` (`server/server_mgmt.go`) | JWT | Deletes a non-active LLM profile. |
| `POST` | `/api/llm/profiles/active` | `pgActivateProfile` (`server/server_mgmt.go`) | JWT | Activates a profile as the global default. |
| `GET` | `/api/llm/retry-policy` | `pgGetLLMRetryPolicy` (`server/server_mgmt.go`) | JWT | Gets the global LLM retry policy. |
| `POST` | `/api/llm/retry-policy` | `pgSaveLLMRetryPolicy` (`server/server_mgmt.go`) | JWT | Saves the global LLM retry policy. |
| `GET` | `/api/llm/pool` | `pgLLMPoolStatus` (`server/server_mgmt.go`) | JWT | Returns failover chain order and circuit-breaker states. |
| `POST` | `/api/llm/pool/reset` | `pgLLMPoolReset` (`server/server_mgmt.go`) | JWT | Resets circuit-breaker state for one or all profiles. |
| `POST` | `/api/llm/models` | `pgListModels` (`server/server_mgmt.go`) | JWT | Queries a provider's `/models` endpoint. |

### 9. Assets & Companies (10 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/assets` | `listAssets` (`server/assets.go`) | JWT | Queries and filters assets (supports asset query DSL). |
| `GET` | `/api/assets/counts` | `assetCounts` (`server/assets.go`) | JWT | Returns asset counts grouped by type. |
| `POST` | `/api/assets` | `insertAssets` (`server/assets.go`) | JWT | Inserts or upserts assets. |
| `DELETE` | `/api/assets` | `deleteAssets` (`server/assets.go`) | JWT | Deletes specified assets. |
| `GET` | `/api/companies` | `listCompanies` (`server/assets.go`) | JWT | Lists companies. |
| `POST` | `/api/companies` | `createCompany` (`server/assets.go`) | JWT | Creates a company. |
| `GET` | `/api/companies/{id}` | `getCompany` (`server/assets.go`) | JWT | Gets company details and scope rules. |
| `DELETE` | `/api/companies/{id}` | `deleteCompany` (`server/assets.go`) | JWT | Deletes a company. |
| `POST` | `/api/companies/{id}/scope` | `addCompanyScope` (`server/assets.go`) | JWT | Adds scope rules to a company. |
| `POST` | `/api/companies/reattribute` | `reattribute` (`server/assets.go`) | JWT | Reattributes assets across company scopes. |

### 10. Exploration, Findings, Evidence, Tokens & Traffic (41 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/exploration/frontier` | `frontier` (`server/server.go`) | JWT | Gets pending exploration frontier items. |
| `GET` | `/api/exploration/findings` | `findings` (`server/server.go`) | JWT | Lists and filters findings. |
| `GET` | `/api/exploration/findings/groups` | `findingGroups` (`server/findings_groups.go`) | JWT | Lists grouped findings. |
| `GET` | `/api/exploration/findings/asset-tree` | `findingAssetTree` (`server/findings_groups.go`) | JWT | Returns asset hierarchy tree for findings. |
| `GET` | `/api/exploration/findings/stats` | `findingStats` (`server/server.go`) | JWT | Aggregate severity/status statistics for findings. |
| `GET` | `/api/exploration/findings/export` | `findingsExport` (`server/server.go`) | JWT | Exports findings (`md-single`, `md-zip`, `csv`, `json`). |
| `GET` | `/api/exploration/findings/{id}/traffic` | `getFindingTraffic` (`server/finding_traffic.go`) | JWT | Lists traffic evidence bindings for a finding. |
| `POST` | `/api/exploration/findings/{id}/traffic` | `bindFindingTraffic` (`server/finding_traffic.go`) | JWT | Binds recorded traffic exchanges as finding evidence. |
| `PATCH` | `/api/exploration/findings/{id}/traffic/{binding_id}` | `editFindingTraffic` (`server/finding_traffic.go`) | JWT | Edits a traffic evidence binding role/note. |
| `DELETE` | `/api/exploration/findings/{id}/traffic/{binding_id}` | `editFindingTraffic` (`server/finding_traffic.go`) | JWT | Unbinds a traffic evidence item. |
| `PUT` | `/api/exploration/findings/{id}/traffic/order` | `editFindingTraffic` (`server/finding_traffic.go`) | JWT | Reorders traffic evidence bindings. |
| `GET` | `/api/exploration/findings/{id}/traffic/{binding_id}` | `getFindingTrafficDetail` (`server/finding_traffic.go`) | JWT | Gets binding metadata and body previews. |
| `GET` | `/api/exploration/findings/{id}/traffic/{binding_id}/body` | `getFindingTrafficBody` (`server/finding_traffic.go`) | JWT | Streams or slices a bound traffic body. |
| `GET` | `/api/exploration/findings/{id}` | `getFinding` (`server/server.go`) | JWT | Gets single finding details. |
| `GET` | `/api/exploration/findings/{id}/lineage` | `findingLineage` (`server/server.go`) | JWT | Gets exploration DAG lineage for a finding. |
| `POST` | `/api/exploration/findings/{id}/deepen` | `deepenFinding` (`server/findings_groups.go`) | JWT | Spawns a follow-up investigation intent. |
| `GET` | `/api/exploration/findings/{id}/retests` | `listFindingRetests` (`server/finding_retests.go`) | JWT | Lists retest runs for a finding. |
| `GET` | `/api/exploration/findings/retests/active` | `listActiveFindingRetests` (`server/finding_retests.go`) | JWT | Lists active finding retests. |
| `POST` | `/api/exploration/findings/{id}/retests` | `startFindingRetest` (`server/finding_retests.go`) | JWT | Starts an automated finding retest. |
| `PATCH` | `/api/exploration/findings/{id}` | `patchFinding` (`server/server.go`) | JWT | Updates finding fields (status, severity, report). |
| `DELETE` | `/api/exploration/findings/{id}` | `deleteFinding` (`server/server.go`) | JWT | Deletes a finding. |
| `GET` | `/api/exploration/intents` | `intents` (`server/server.go`) | JWT | Lists task intents and worker states. |
| `GET` | `/api/exploration/graph` | `explorationGraph` (`server/server.go`) | JWT | Gets full exploration graph nodes and edges. |
| `GET` | `/api/exploration/nodes` | `explorationNodes` (`server/server.go`) | JWT | Lists exploration nodes filtered by kind/state. |
| `GET` | `/api/exploration/activity` | `activity` (`server/server.go`) | JWT | Gets recent activity stream entries for a task. |
| `GET` | `/api/exploration/activity/history` | `activityHistory` (`server/server.go`) | JWT | Paginates older activity entries. |
| `GET` | `/api/exploration/main-sessions` | `mainSessions` (`server/server.go`) | JWT | Lists main-agent conversation segments for a task. |
| `POST` | `/api/exploration/main-session/new` | `newMainSession` (`server/server.go`) | JWT | Starts a new main-agent conversation segment. |
| `GET` | `/api/exploration/activity/stream` | `streamActivity` (`server/server.go`) | JWT | SSE live stream of task/worker activity. |
| `GET` | `/api/exploration/activity/{seq}` | `activityDetail` (`server/server.go`) | JWT | Lazy-loads full details of one activity entry. |
| `GET` | `/api/exploration/tokens` | `tokenStats` (`server/server.go`) | JWT | Token usage statistics for a task. |
| `GET` | `/api/tokens/daily` | `tokenDailyStats` (`server/server.go`) | JWT | Daily aggregated token usage. |
| `GET` | `/api/tokens/conversations` | `conversationTokens` (`server/server.go`) | JWT | Token usage by conversation. |
| `GET` | `/api/tokens/usage` | `pgUsageStats` (`server/commands.go`) | JWT | Global `llm_usage` aggregate statistics. |
| `GET` | `/api/traffic` | `getTraffic` (`server/server.go`) | JWT | Paged/filtered recorded HTTP traffic exchanges. |
| `GET` | `/api/traffic/hosts` | `getTrafficHosts` (`server/server.go`) | JWT | Lists recorded hosts with exchange counts. |
| `DELETE` | `/api/traffic` | `deleteTraffic` (`server/server.go`) | JWT | Deletes traffic matching a host substring. |
| `DELETE` | `/api/traffic/hosts` | `deleteTrafficHosts` (`server/server.go`) | JWT | Deletes traffic for an exact host list. |
| `DELETE` | `/api/traffic/all` | `deleteAllTraffic` (`server/server.go`) | JWT | Purges all recorded traffic and compacts SQLite storage. |
| `GET` | `/api/traffic/exchange` | `getTrafficExchange` (`server/server.go`) | JWT | Gets raw request/response of one recorded exchange. |
| `GET` | `/api/traffic/blob` | `getTrafficBlob` (`server/server.go`) | JWT | Streams an oversized traffic body by SHA256 hash. |

### 11. Commands & LLM Records (7 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/commands` | `pgListCommands` (`server/commands.go`) | JWT | Lists executed tool/command history. |
| `GET` | `/api/commands/stats` | `pgToolStats` (`server/commands.go`) | JWT | Aggregated call counts per tool. |
| `GET` | `/api/llm/records` | `pgListLLMRecords` (`server/commands.go`) | JWT | Lists recorded LLM request/response transcripts. |
| `DELETE` | `/api/llm/records` | `pgDeleteLLMRecords` (`server/commands.go`) | JWT | Deletes recorded LLM transcripts. |
| `GET` | `/api/llm/records/tasks` | `pgLLMTasks` (`server/commands.go`) | JWT | Lists tasks that have recorded LLM transcripts. |
| `GET` | `/api/llm/records/by-model` | `pgTokenByModel` (`server/commands.go`) | JWT | Task token usage aggregated per model. |
| `GET` | `/api/llm/records/{id}` | `pgGetLLMRecord` (`server/commands.go`) | JWT | Gets full detail of a recorded LLM exchange. |

### 12. Settings & Notifications (12 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/settings` | `getSettings` (`server/server.go`) | JWT | Returns global runtime settings. |
| `PUT` | `/api/settings` | `putSettings` (`server/server.go`) | JWT | Updates runtime settings. |
| `POST` | `/api/settings/web-search/test` | `testWebSearch` (`server/server.go`) | JWT | Probes the configured web search backend. |
| `POST` | `/api/settings/python/detect` | `pgDetectPython` (`server/server.go`) | JWT | Detects `python3`/`python` on `PATH` and persists it. |
| `GET` | `/api/notify/meta` | `notifyMeta` (`server/notify_api.go`) | JWT | Returns notification channel kinds, global settings, and stats. |
| `GET` | `/api/notify/channels` | `notifyListChannels` (`server/notify_api.go`) | JWT | Lists notification channels (with secrets masked). |
| `POST` | `/api/notify/channels` | `notifyCreateChannel` (`server/notify_api.go`) | JWT | Creates a notification channel. |
| `PATCH` | `/api/notify/channels/{id}` | `notifyUpdateChannel` (`server/notify_api.go`) | JWT | Updates a notification channel. |
| `DELETE` | `/api/notify/channels/{id}` | `notifyDeleteChannel` (`server/notify_api.go`) | JWT | Deletes a notification channel. |
| `POST` | `/api/notify/channels/{id}/test` | `notifyTestChannel` (`server/notify_api.go`) | JWT | Sends a test notification synchronously. |
| `GET` | `/api/notify/deliveries` | `notifyListDeliveries` (`server/notify_api.go`) | JWT | Lists notification delivery history. |
| `POST` | `/api/notify/deliveries/{id}/retry` | `notifyRetryDelivery` (`server/notify_api.go`) | JWT | Retries a failed notification delivery. |

### 13. Reports (1 route)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/report` | `getReport` (`server/server.go`) | JWT | Generates a Markdown report for a task. |

### 14. Chat & Conversations (15 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/chat/mentions` | `searchChatMentions` (`server/chat_mentions.go`) | JWT | Searches mentionable findings/assets for chat autocomplete. |
| `POST` | `/api/chat` | `chat` (`server/server.go`) | JWT | Sends a steering chat message to a task's main agent. |
| `POST` | `/api/chat/upload` | `chatUpload` (`server/chatupload.go`) | JWT | Uploads chat attachments (<= 128 MiB) to task/session/staging `uploads/`. |
| `GET` | `/api/tasks/{id}/chat/status` | `taskChatStatus` (`server/server.go`) | JWT | Reports whether task main-agent chat is busy. |
| `POST` | `/api/tasks/{id}/chat/stop` | `stopChat` (`server/server.go`) | JWT | Cancels an in-flight task chat turn. |
| `GET` | `/api/conversations` | `pgListConversations` (`server/conversations.go`) | JWT | Lists standalone chat conversations. |
| `POST` | `/api/conversations` | `pgCreateConversation` (`server/conversations.go`) | JWT | Creates a standalone conversation. |
| `POST` | `/api/conversations/delete/batch` | `pgDeleteConversationsBatch` (`server/conversations.go`) | JWT | Batch deletes standalone conversations. |
| `PATCH` | `/api/conversations/{id}` | `pgRenameConversation` (`server/conversations.go`) | JWT | Renames a conversation. |
| `PATCH` | `/api/conversations/{id}/profile` | `pgUpdateConversation` (`server/conversations.go`) | JWT | Changes the LLM profile bound to a conversation. |
| `DELETE` | `/api/conversations/{id}` | `pgDeleteConversation` (`server/conversations.go`) | JWT | Deletes a conversation. |
| `GET` | `/api/conversations/{id}/messages` | `pgConversationMessages` (`server/conversations.go`) | JWT | Lists messages in a conversation. |
| `POST` | `/api/conversations/{id}/messages` | `pgSendConversationMessage` (`server/conversations.go`) | JWT | Sends a message in a conversation. |
| `POST` | `/api/conversations/{id}/stop` | `pgStopConversation` (`server/conversations.go`) | JWT | Stops an active conversation run. |
| `GET` | `/api/conversations/{id}/messages/{seq}` | `pgConversationMsgDetail` (`server/conversations.go`) | JWT | Gets full detail of a conversation message. |

### 15. Agents, Prompts & Triggers (21 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/agents` | `pgListAgents` (`server/server_mgmt.go`) | JWT | Lists builtin and custom agents. |
| `POST` | `/api/agents` | `pgCreateAgent` (`server/server_mgmt.go`) | JWT | Creates a custom agent. |
| `GET` | `/api/agents/{key}` | `pgGetAgent` (`server/server_mgmt.go`) | JWT | Gets agent config, current prompt, and wrap-up settings. |
| `PATCH` | `/api/agents/{key}` | `pgUpdateAgent` (`server/server_mgmt.go`) | JWT | Updates agent metadata. |
| `DELETE` | `/api/agents/{key}` | `pgDeleteAgent` (`server/server_mgmt.go`) | JWT | Deletes a custom agent. |
| `PUT` | `/api/agents/{key}/config` | `pgSaveAgentConfig` (`server/server_mgmt.go`) | JWT | Saves agent runtime config, LLM binding, and trigger policy. |
| `PUT` | `/api/agents/{key}/prompt` | `pgSavePrompt` (`server/server_mgmt.go`) | JWT | Saves a new system prompt version. |
| `POST` | `/api/agents/{key}/prompt/reset` | `pgResetPrompt` (`server/server_mgmt.go`) | JWT | Resets the prompt to builtin defaults. |
| `PUT` | `/api/agents/{key}/wrapup` | `pgSaveWrapup` (`server/server_mgmt.go`) | JWT | Saves wrap-up prompt and turn budget. |
| `POST` | `/api/agents/{key}/wrapup/reset` | `pgResetWrapup` (`server/server_mgmt.go`) | JWT | Resets wrap-up prompt to default. |
| `PUT` | `/api/agents/{key}/wrapup/task-timeout` | `pgSaveTaskTimeoutWrapup` (`server/server_mgmt.go`) | JWT | Saves task-timeout wrap-up prompt. |
| `POST` | `/api/agents/{key}/wrapup/task-timeout/reset` | `pgResetTaskTimeoutWrapup` (`server/server_mgmt.go`) | JWT | Resets task-timeout wrap-up prompt. |
| `GET` | `/api/agents/{key}/triggers` | `pgListTriggers` (`server/triggers.go`) | JWT | Lists triggers for an agent. |
| `POST` | `/api/agents/{key}/triggers` | `pgCreateTrigger` (`server/triggers.go`) | JWT | Creates a trigger for an agent. |
| `PATCH` | `/api/triggers/{id}` | `pgUpdateTrigger` (`server/triggers.go`) | JWT | Updates a trigger. |
| `DELETE` | `/api/triggers/{id}` | `pgDeleteTrigger` (`server/triggers.go`) | JWT | Deletes a trigger. |
| `GET` | `/api/agents/{key}/prompts` | `pgListPromptVersions` (`server/server_mgmt.go`) | JWT | Lists prompt version history. |
| `GET` | `/api/agents/{key}/variables` | `pgPromptVars` (`server/server_mgmt.go`) | JWT | Lists allowed prompt template variables. |
| `POST` | `/api/agents/{key}/prompt/preview` | `pgPreviewPrompt` (`server/server_mgmt.go`) | JWT | Renders a prompt template with sample values. |
| `GET` | `/api/agents/{key}/visibility` | `pgGetAgentVisibility` (`server/server_mgmt.go`) | JWT | Lists MCPs and skills visible to an agent. |
| `PUT` | `/api/agents/{key}/visibility` | `pgSetAgentVisibility` (`server/server_mgmt.go`) | JWT | Sets MCPs and skills visible to an agent. |

### 16. Tools, MCP, Sync, Skills & Visibility (33 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/tools` | `pgListTools` (`server/server_mgmt.go`) | JWT | Lists builtin and custom tools. |
| `PUT` | `/api/tools/{key}` | `pgUpdateTool` (`server/server_mgmt.go`) | JWT | Updates builtin tool metadata and bindings. |
| `POST` | `/api/tools/{key}/reset` | `pgResetTool` (`server/server_mgmt.go`) | JWT | Resets a builtin tool to code defaults. |
| `POST` | `/api/tools/custom` | `pgCreateCustomTool` (`server/customtool.go`) | JWT | Creates a custom command/script/http/shell tool. |
| `POST` | `/api/tools/custom/test` | `pgTestCustomTool` (`server/customtool.go`) | JWT | Dry-runs a custom tool spec on the server. |
| `PUT` | `/api/tools/custom/{key}` | `pgUpdateCustomTool` (`server/customtool.go`) | JWT | Updates a custom tool. |
| `DELETE` | `/api/tools/custom/{key}` | `pgDeleteCustomTool` (`server/customtool.go`) | JWT | Deletes a custom tool. |
| `GET` | `/api/mcp` | `pgListMCP` (`server/server_mgmt.go`) | JWT | Lists MCP server configurations. |
| `POST` | `/api/mcp` | `pgSaveMCP` (`server/server_mgmt.go`) | JWT | Creates or updates an MCP server. |
| `DELETE` | `/api/mcp/{id}` | `pgDeleteMCP` (`server/server_mgmt.go`) | JWT | Deletes an MCP server. |
| `GET` | `/api/mcp/{id}/tools` | `pgMCPTools` (`server/server_mgmt.go`) | JWT | Gets cached tool definitions for an MCP server. |
| `POST` | `/api/mcp/{id}/refresh` | `pgRefreshMCP` (`server/server_mgmt.go`) | JWT | Connects to an MCP server and refreshes its tool cache. |
| `GET` | `/api/sync/scopesentry/status` | `syncSSStatus` (`server/sync_scopesentry.go`) | JWT | Checks ScopeSentry MCP configuration and reachability. |
| `POST` | `/api/sync/scopesentry/datasource` | `syncSSDatasource` (`server/sync_scopesentry.go`) | JWT | Configures ScopeSentry MCP URL and API key. |
| `GET` | `/api/sync/scopesentry/projects` | `syncSSProjects` (`server/sync_scopesentry.go`) | JWT | Lists ScopeSentry projects. |
| `GET` | `/api/sync/scopesentry/tasks` | `syncSSTasks` (`server/sync_scopesentry.go`) | JWT | Lists ScopeSentry tasks. |
| `POST` | `/api/sync/scopesentry/sync` | `syncSSRun` (`server/sync_scopesentry.go`) | JWT | Imports assets from ScopeSentry. |
| `GET` | `/api/skills` | `fsListSkills` (`server/server_mgmt.go`) | JWT | Lists skills on disk with usage stats and file trees. |
| `POST` | `/api/skills` | `fsCreateSkill` (`server/server_mgmt.go`) | JWT | Creates a new skill directory and `SKILL.md`. |
| `POST` | `/api/skills/upload` | `fsUploadSkill` (`server/server_mgmt.go`) | JWT | Uploads and extracts a skill zip archive. |
| `DELETE` | `/api/skills/{name}` | `fsDeleteSkill` (`server/server_mgmt.go`) | JWT | Deletes a skill and its visibility records. |
| `GET` | `/api/skills/missing` | `fsMissingSkills` (`server/server_mgmt.go`) | JWT | Lists requested skill names that do not exist. |
| `GET` | `/api/skills/{name}/usage` | `fsSkillUsage` (`server/server_mgmt.go`) | JWT | Lists recent invocations of a skill. |
| `PUT` | `/api/skills/{name}/meta` | `fsUpdateSkillMeta` (`server/server_mgmt.go`) | JWT | Updates `SKILL.md` frontmatter metadata. |
| `POST` | `/api/skills/{name}/dirs` | `fsCreateDir` (`server/server_mgmt.go`) | JWT | Creates a subdirectory inside a skill. |
| `GET` | `/api/skills/{name}/files` | `fsListFiles` (`server/server_mgmt.go`) | JWT | Lists files inside a skill. |
| `GET` | `/api/skills/{name}/files/{file...}` | `fsReadFile` (`server/server_mgmt.go`) | JWT | Reads a file inside a skill. |
| `PUT` | `/api/skills/{name}/files/{file...}` | `fsWriteFile` (`server/server_mgmt.go`) | JWT | Writes a file inside a skill. |
| `DELETE` | `/api/skills/{name}/files/{file...}` | `fsDeletePath` (`server/server_mgmt.go`) | JWT | Deletes a file or directory inside a skill. |
| `GET` | `/api/visibility/{kind}/{id}` | `pgResourceVisibility` (`server/server_mgmt.go`) | JWT | Lists agents allowed to access a resource. |
| `POST` | `/api/visibility/toggle` | `pgToggleVisibility` (`server/server_mgmt.go`) | JWT | Toggles agent visibility for a resource. |
| `GET` | `/api/visibility/skill/{name}` | `pgSkillVisibility` (`server/server_mgmt.go`) | JWT | Lists agents allowed to access a skill. |
| `POST` | `/api/visibility/skill/toggle` | `pgToggleSkillVisibility` (`server/server_mgmt.go`) | JWT | Toggles agent visibility for a skill. |

### 17. Interception & Asset Blocklist (22 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/intercept/rules` | `interceptListRules` (`server/intercept.go`) | JWT | Lists command/tool interception rules. |
| `POST` | `/api/intercept/rules` | `interceptCreateRule` (`server/intercept.go`) | JWT | Creates an interception rule. |
| `PUT` | `/api/intercept/rules/{id}` | `interceptUpdateRule` (`server/intercept.go`) | JWT | Updates an interception rule. |
| `DELETE` | `/api/intercept/rules/{id}` | `interceptDeleteRule` (`server/intercept.go`) | JWT | Deletes an interception rule. |
| `POST` | `/api/intercept/rules/{id}/toggle` | `interceptToggleRule` (`server/intercept.go`) | JWT | Toggles an interception rule. |
| `GET` | `/api/asset-intercept/rules` | `assetInterceptListRules` (`server/asset_intercept.go`) | JWT | Lists global asset blocklist rules. |
| `POST` | `/api/asset-intercept/rules` | `assetInterceptCreateRule` (`server/asset_intercept.go`) | JWT | Creates a global asset blocklist rule. |
| `PUT` | `/api/asset-intercept/rules/{id}` | `assetInterceptUpdateRule` (`server/asset_intercept.go`) | JWT | Updates a global asset blocklist rule. |
| `DELETE` | `/api/asset-intercept/rules/{id}` | `assetInterceptDeleteRule` (`server/asset_intercept.go`) | JWT | Deletes a global asset blocklist rule. |
| `POST` | `/api/asset-intercept/rules/{id}/toggle` | `assetInterceptToggleRule` (`server/asset_intercept.go`) | JWT | Toggles a global asset blocklist rule. |
| `GET` | `/api/intercept/pending` | `interceptListPending` (`server/intercept.go`) | JWT | Lists pending human approval requests. |
| `GET` | `/api/intercept/pending/{id}` | `interceptGetOne` (`server/intercept.go`) | JWT | Gets one pending approval item. |
| `POST` | `/api/intercept/pending/{id}/decide` | `interceptDecide` (`server/intercept.go`) | JWT | Approves or denies a pending intercepted action. |
| `GET` | `/api/intercept/history` | `interceptHistory` (`server/intercept.go`) | JWT | Paginated interception approval history. |
| `GET` | `/api/intercept/history/{id}` | `interceptDetail` (`server/intercept.go`) | JWT | Gets full detail of an interception history item. |
| `GET` | `/api/intercept/history/{id}/execution` | `interceptExecution` (`server/intercept.go`) | JWT | Gets execution output for an approved interception. |
| `GET` | `/api/intercept/task/{taskID}` | `interceptListTaskItems` (`server/intercept.go`) | JWT | Lists interception items for a specific task. |
| `GET` | `/api/intercept/tool-config` | `interceptGetToolConfig` (`server/intercept.go`) | JWT | Gets per-tool interception settings. |
| `PUT` | `/api/intercept/tool-config` | `interceptSetToolConfig` (`server/intercept.go`) | JWT | Saves per-tool interception settings. |
| `GET` | `/api/intercept/judge` | `interceptGetJudgeConfig` (`server/intercept.go`) | JWT | Gets fallback LLM judge configuration. |
| `PUT` | `/api/intercept/judge` | `interceptSetJudgeConfig` (`server/intercept.go`) | JWT | Saves fallback LLM judge configuration. |
| `GET` | `/api/intercept/judge/usage` | `interceptJudgeUsage` (`server/intercept.go`) | JWT | Gets cumulative token usage of the fallback judge. |

### 18. Side Questions (11 routes)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `GET` / `POST` / `DELETE` | `/api/conversations/{id}/side-questions` | `handleSideQuestions` (`server/side_questions.go`) | JWT | Lists, asks, or clears side questions for a conversation (3 routes). |
| `GET` / `POST` / `DELETE` | `/api/tasks/{id}/chat/side-questions` | `handleSideQuestions` (`server/side_questions.go`) | JWT | Lists, asks, or clears side questions for task main chat (3 routes). |
| `GET` / `POST` / `DELETE` | `/api/tasks/{id}/intents/{iid}/side-questions` | `handleSideQuestions` (`server/side_questions.go`) | JWT | Lists, asks, or clears side questions for a worker intent (3 routes). |
| `GET` | `/api/side-questions/{requestID}/events` | `sideEvents` (`server/side_questions.go`) | JWT | SSE stream of side-question progress. |
| `POST` | `/api/side-questions/{requestID}/cancel` | `cancelSideRequest` (`server/side_questions.go`) | JWT | Cancels a running side question. |

### 19. WebUI Static / SPA Handler (1 route)

| Method | Path | Handler | Auth | Description |
| --- | --- | --- | --- | --- |
| `ANY` | `/` | `webuiHandler` (`server/webui_embed.go` / `server/webui_stub.go`) | Exempt | Serves embedded Next.js static export (`-tags embedui`) or `404 Not Found`. |

---

## Security & Instance Information-Leakage Audit

### Controls Implemented

1. **Unauthenticated `/api/health` fingerprinting removed** (`server/api/system.go`, `server/system_service.go`, `web/src/app/(main)/system/settings/_components/update-card.tsx`):
   - Unauthenticated `GET /api/health` returns only `{"ok": true}` without `service` or `version`.
   - Authenticated `GET /api/health` (valid current-version JWT) continues returning `service` and `version` for the top bar and post-update restart check.
2. **Non-embedded WebUI fallback sanitized** (`server/webui_stub.go`, `server/api/router.go`):
   - Replaced the verbose build-tag / `next dev` error body with standard `404 Not Found`.
3. **Auth, session & query-token hardening** (`server/api/middleware.go`, `server/api/auth.go`, `server/auth_service.go`, `web/src/lib/auth.ts`):
   - Explicit pre-auth allowlist (`/api/health`, `/api/auth/status`, `/api/auth/init`, `/api/auth/login`), enforcing JWT at middleware for `/api/auth/change-password` and any future `/api/auth/*` routes.
   - Per-IP sliding-window rate limiting (10 attempts / 5 min, bounded map) on `POST /api/auth/login` and `POST /api/auth/init` returning `429 Too Many Requests` + `Retry-After`.
   - Persisted `auth.token_version` JWT revocation: changing the password increments the version so all previously issued JWTs are immediately rejected.
   - `?token=` query-string JWT restricted strictly to SSE routes (`/api/logs/stream`, `/api/update/stream`, `/api/exploration/activity/stream`, `/api/side-questions/:requestID/events`).
   - Removed PostgreSQL engine disclosure when disconnected (`503` via unified `(*Server).requirePG()`), removed raw DB `err.Error()` from auth 500s, capped auth POST bodies to `4 KiB`, and added `; Secure` cookie flag on HTTPS.
4. **Baseline security headers, restricted CORS & centralized 5xx redaction** (`server/api/middleware.go`, `server/api/errors.go`, `server/api/router.go`):
   - Added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` on all responses, plus `Cache-Control: no-store` on `/api/*` responses.
   - Restricted CORS to `http(s)://localhost[:port]`, `http(s)://127.0.0.1[:port]`, and optional `IMTREX_CORS_ORIGINS`, setting `Vary: Origin` and aligning `PATCH` + `Authorization`.
   - Centralized 5xx error logging and client-message redaction in `api.WriteError` and custom panic recovery in `api.NewEngine()`.
5. **Stored secret isolation & SSRF guards on probe/test endpoints** (`notify/http.go`, `server/llm_service.go`, `server/commands_settings_service.go`, `server/dto.go`):
   - `POST /api/llm/test`, `POST /api/llm/models`, and `POST /api/settings/web-search/test` reject `400` when reusing stored API keys while overriding `base_url` or `proxy`.
   - Reused `notify.BlockInternalDial` and `notify.CheckSameHostRedirect` to block non-http(s) schemes, loopback/link-local/metadata targets (unless `IMTREX_NOTIFY_ALLOW_LOCAL=1`), and cross-host redirects on `/api/llm/models`, plus pre-dial scheme/IP/DNS validation on `/api/llm/test` and `/api/settings/web-search/test`.
   - Masked proxy URL `user:pass@` credentials on read in `/api/settings`, `/api/llm`, and `/api/llm/profiles`, preserving stored proxy credentials when unchanged masked placeholders are submitted back.
6. **MCP secret masking** (`server/tools_skills_service.go`):
   - `GET /api/mcp` masks sensitive `env` values using `notify.MaskedValue`; `POST /api/mcp` restores stored values when `notify.IsMasked` placeholders are submitted on update.
7. **Workspace & skills filesystem confinement** (`server/workspace_service.go`, `server/tools_skills_service.go`):
   - Blocked `traffic/_ca` (MITM CA private key) from workspace access/listings and enforced `filepath.EvalSymlinks` confinement (including dangling symlinks) on both `/api/workspace/*` and `/api/skills/:name/files/*file`.
   - Added write body caps (`4 MiB` workspace, `2 MiB` skills) and replaced raw OS `err.Error()` in 500 responses with server-side logging + generic messages.
8. **Chat upload absolute path scoping & centralized log redaction** (`server/workspace_service.go`, `server/logsink.go`):
   - Restricted `"abs"` path emission on `/api/chat/upload` to `scope=staging` and removed raw `err.Error()` from 500s.
   - Centralized URL credential (`scheme://***@host`) and host home/cwd path redaction in `server/logsink.go` before entries reach the ring buffer, SSE stream, or `server_logs` table.

### Remaining Open Findings (Deferred / Architectural Follow-Ups)

| Severity | Confidence | Finding | Location | Preconditions & Impact | Recommended Fix |
| --- | --- | --- | --- | --- | --- |
| **Medium** | High | **Client JWT stored in `localStorage` + non-`HttpOnly` cookie; unprotected `/api/auth/init` on fresh exposed install**: Auth cookie is now `Secure` on HTTPS, but `localStorage` remains readable to XSS, and a fresh uninitialized instance exposed on `:8787` accepts the first `/api/auth/init` caller. | `web/src/lib/auth.ts`, `server/auth_service.go` | Requires XSS (for token theft) or network access before initial setup. | Migrate frontend auth & SSE to `HttpOnly` session cookies (removing `localStorage`) and require a startup bootstrap token or localhost bind for `/api/auth/init`. |
| **Medium** | High | **Dial-time DNS rebinding inside `agent.TestConnection` / `actool.WebSearchProbe`**: `testLLM` and `testWebSearch` now validate schemes and resolved IPs before dialing, but `agent/` and `internal/agentkit/tool/` construct their own HTTP clients without `notify.BlockInternalDial` / `CheckSameHostRedirect`. | `agent/provider.go`, `internal/agentkit/tool/` | Requires valid JWT + attacker-controlled DNS rebinding server. | Wire `notify.BlockInternalDial` and `notify.CheckSameHostRedirect` into the underlying HTTP transports in `agent` and `internal/agentkit/tool`. |
| **Low** | High | **Authenticated host metadata disclosure**: `/api/update/check` returns `os`, `arch`, `mode`, `boot_notice`; `/api/settings` returns `python_interpreter`; `/api/traffic` returns internal proxy bind address. | `server/system_service.go`, `server/commands_settings_service.go`, `server/exploration_service.go` | Requires valid JWT. Used by current UI cards (`update-card.tsx`, `settings/page.tsx`). | Trim host metadata if UI cards no longer require it. |
