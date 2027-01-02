# IMTREX HTTP Endpoint Reference

IMTREX serves three surfaces from the single binary: PocketBase `/pb/api/*` for collection CRUD
and Realtime, a retained Gin `/api/*` control-plane/streaming API, and the embedded Next.js UI.

## Listeners & Routing

- **Primary HTTP (`:8787`, `-addr`)** — unified outer middleware (`SecurityHeaders`,
  `Cache-Control: no-store`, strict CORS, request-size caps, panic recovery) fronts:
  - **PocketBase `/pb/api/*`** (`server/pb_mount.go`): `/pb/api/health`, `/pb/api/realtime`, and
    `/pb/api/collections/{collection}/...` for an exact non-system collection-name allowlist.
    Internal collection IDs (`pbc_...`, `_pb_users_auth_`), `_superusers`, `settings`,
    `/api/batch`, `/api/files`, `/api/collections`, `/api/settings*`, `/api/backups*`,
    `/api/logs*`, `/api/crons*`, and `/_*` return `404`; `_superusers` JWTs return `403`.
  - **Gin `/api/*`** (`server/api/router.go`): retained auth, orchestration, control-plane,
    skills-filesystem, workspace, traffic, archive, and ephemeral SSE routes. Pre-auth allowlist:
    `GET /api/ready`, `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/init`, and
    `POST /api/auth/login`; every other route requires a PocketBase `users` JWT
    (`Authorization: Bearer`; SSE also requires the Bearer header, never `?token=`).
  - **WebUI `/*`** (`NoRoute`): embedded Next.js static export (`-tags embedui`) or `404`.
- **Opt-in PocketBase Admin UI (`127.0.0.1:8090`, `/_/`)** — bound only when
  `IMTREX_PB_ADMIN_UI=true` (default `false`). `IMTREX_PB_ADMIN_ADDR` defaults to
  `127.0.0.1:8090`; non-loopback binds require `IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK=true`, and every
  request must carry a loopback `Host` header (`localhost`, `127.0.0.1`, `[::1]`). Production
  Compose keeps the UI disabled and port `8090` unpublished.
- **Traffic recording MITM proxy (`127.0.0.1:8788`, `-proxy`)** — loopback only; empty disables.
  CA material lives in `<dataDir>/traffic/_ca` and is blocked from workspace APIs.

## PocketBase API (`/pb/api/*`)

Authenticate through the `users` auth collection (`username` identity, 12–72 byte password); tokens
work for both `/pb/api/*` and Gin `/api/*`. Disabled users (`disabled_at != ''`) are rejected on
login, refresh, and every request.

| Surface | Endpoints / Collections |
| --- | --- |
| Health & Realtime | `GET /pb/api/health`, `GET /pb/api/realtime` (SSE) |
| Auth | `POST /pb/api/collections/users/auth-with-password`, `POST /pb/api/collections/users/auth-refresh` |
| Read + Write (21) | `companies`, `company_scope`, `assets`, `task_categories`, `task_templates`, `task_constraints`, `task_intercept_rules`, `asset_intercept_rules`, `intercept_rules`, `agents`, `agent_prompts`, `agent_visibility`, `agent_skill_visibility`, `agent_triggers`, `llm_profiles`, `mcp_servers`, `notification_channels`, `chat_bridges`, `task_credentials`, `traffic_rewrite_rules`, `lessons` |
| Read-Only (45) | `tasks`, `explorations`, `exploration_nodes`, `exploration_edges`, `exploration_anchors`, `activity`, `main_sessions`, `conversations`, `conversation_activities`, `findings`, `finding_retests`, `traffic_evidence_snapshots`, `finding_traffic_bindings`, `intercept_pending`, `target_pins`, `tools`, `proxy_pool`, `traffic_tamper_hooks`, `traffic_tamper_hook_versions`, `notification_events`, `notification_deliveries`, `llm_profile_health`, `llm_context`, `llm_usage`, `llm_records`, `skill_usage`, `tool_usage`, `task_archives`, `task_asset_links`, `task_relations`, `task_llm_profiles`, `task_scope`, `task_scope_egress`, `task_coverage`, `coverage_frontier`, `lesson_evidence`, `task_dreamer_settings`, `task_dreamer_batches`, `side_question_sessions`, `side_question_requests`, `chat_bridge_approvals`, `mcp_tools_cache`, `agent_prompt_vars`, `scheduler_state`, `server_logs` |
| Server-Private (blocked) | `settings` (all rules `null`; accessed only through `GET/PUT /api/settings`) |

Collection records use 15-character PocketBase string IDs. Mutation-rich collections run
server-side validation, SecretBox sealing, and secret masking hooks; `Hidden` fields (sealed
credentials, `proxy_pool.address_hmac`, `finding_retests.snapshot`) reject filter/sort oracles and
are only exposed as masked custom fields.

## Retained Gin API (`/api/*`)

Pure-CRUD collection routes moved to `/pb/api/collections/*`; the routes below remain in Gin for
validation, orchestration, filesystem access, and ephemeral streaming.

| Domain | Retained routes |
| --- | --- |
| Auth & Session | `GET /api/auth/status`, `POST /api/auth/init`, `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/change-password`, `GET /api/me` |
| Health, Logs, Report & Update | `GET /api/ready`, `GET /api/health`, `GET /api/stats`, `GET /api/logs`, `GET /api/logs/history`, `GET /api/logs/stream`, `GET /api/audit`, `POST /api/gc`, `GET /api/report`, `GET /api/system/update-status`, `GET /api/update/check`, `POST /api/update/apply`, `POST /api/update/rollback`, `GET /api/update/stream` |
| Settings, Tools, Proxy Pool & Hooks | `GET/PUT /api/settings`, `GET /api/settings/noise`, `POST /api/settings/web-search/test`, `POST /api/settings/python/detect`; `/api/tools` (`PUT /:key`, `/custom`, `/custom/test`, `/:key/reset`); `/api/proxy-pool` CRUD + `/:id/activate`, `/:id/check`; `/api/traffic/hooks` CRUD + `/:id/toggle`, `/:id/versions`, `/:id/rollback`, `/:id/dry-run`; `GET /api/target-gate/posture`, `GET /api/tasks/:id/target-pins`, `DELETE /api/tasks/:id/target-pins/:pinId` |
| Skills, MCP & Prompt Actions | `/api/skills` (`POST /upload`, `/:name/meta`, `/:name/dirs`, `/:name/files/*file`, `/:name/usage`, `/missing`); `POST /api/mcp/:id/refresh`; `POST /api/agents/:key/prompt/{preview,reset}`, `POST /api/agents/:key/wrapup/{reset,task-timeout/reset}` |
| Tasks & Orchestration | `/api/tasks` (`GET`, `POST`, `GET/PATCH/DELETE /:id`, `/:id/control`, `/control/batch`, `/:id/category`, `/category/batch`, `/:id/llm`, `/:id/llm/resolution`, `/:id/coverage`, `/:id/coverage-graph`, `/:id/assets`, `/:id/asset-refs`, `/:id/intent-assets`, `/:id/scope`, `/:id/scope/approve`, `/:id/goals`, `/:id/egress`, `/:id/archive`, `/:id/intents/:iid/{control,messages,rerun}`, `/:id/intents/rerun-blocked`, `/:id/chat/{status,stop}`); `/api/active` |
| Task Archives | `GET /api/task-archives`, `GET/DELETE /api/task-archives/:id`, `POST /api/task-archives/:id/restore`, `POST /api/task-archives/{restore,delete}/batch` |
| Assets, Companies & Sync | `GET /api/assets`, `GET /api/assets/counts`, `POST/DELETE /api/assets`, `POST /api/companies/reattribute`, `/api/sync/scopesentry/{status,datasource,projects,tasks,sync}` |
| Findings, Retests & Evidence | `GET /api/exploration/findings` (+ `/stats`, `/groups`, `/asset-tree`, `/export`, `/retests/active`, `PATCH /bulk`), `/api/exploration/findings/:id` (`GET/PATCH/DELETE`, `/:lineage`, `/:deepen`, `/:retests`, `/:traffic`, `/:traffic/:binding_id`, `/:traffic/:binding_id/body`, `PUT /:traffic/order`) |
| Interception & Approvals | `GET /api/intercept/pending`, `GET /api/intercept/pending/:id`, `POST /api/intercept/pending/:id/decide`, `POST /api/intercept/approvals/batch`, `/api/intercept/history` (+ `/:id`, `/:id/execution`), `GET /api/intercept/task/:taskID`, `GET/PUT /api/intercept/tool-config`, `GET/PUT /api/intercept/judge`, `GET /api/intercept/judge/usage` |
| Conversations, Chat & Side Questions | `/api/conversations` (`GET/POST`, `/:id`, `/:id/profile`, `/:id/messages`, `/:id/messages/:seq`, `/:id/stop`, `/:id/side-questions`, `/delete/batch`); `POST /api/chat`, `POST /api/chat/upload`, `GET /api/chat/mentions`, `/api/tasks/:id/chat/side-questions`; `GET /api/side-questions/:requestID/events`, `POST /api/side-questions/:requestID/cancel` |
| Exploration, Tokens & Traffic | `/api/exploration/{frontier,intents,graph,nodes,activity,activity/history,activity/:seq,activity/stream,main-sessions,tokens}`, `POST /api/exploration/main-session/new`; `/api/tokens/{usage,daily,conversations}`; `/api/traffic` (`GET/POST/DELETE`, `/hosts`, `/all`, `/exchange`, `/blob`, `/stream`, `/replay`, `/export/har`, `/import/har`, `/retention/run`) |
| Commands, LLM & Notifications | `/api/commands`, `/api/commands/stats`, `/api/llm/records` (+ `/:id`, `/tasks`, `/by-model`), `GET/POST /api/llm`, `POST /api/llm/{test,models}`, `/api/llm/retry-policy`, `/api/llm/pool` (+ `/reset`), `/api/llm/context/summary`, `/api/notify/{meta,deliveries}`, `POST /api/notify/channels/:id/test`, `POST /api/notify/deliveries/:id/retry` |
| Workspace | `/api/workspace/{list,read,write,mkdir,delete,download,upload}` (confined to `<dataDir>`; `pb_data`, `keys`, `traffic/_ca`, and internal staging paths are blocked) |

## Security Controls

- **PocketBase perimeter**: strict collection-name allowlist after path canonicalization, disabled
  wildcard CORS, security headers and `no-store`, unified CORS/size limits, `404` on admin/system
  paths and `403` on `_superusers` tokens.
- **Auth & sessions**: serialized `POST /api/auth/init` guarded by `settings.key = "auth.setup_completed"`;
  the one-time setup token is printed only to stderr. `users`-only JWT verification, per-IP login/init
  rate limiting, `4 KiB` caps on auth paths, Bearer-only SSE, and immediate `sessionCache` + Gin SSE
  + PocketBase Realtime revocation on logout, password change, user disable, or rotation.
- **Secrets**: AES-256-GCM `SecretBox` sealing and `Hidden` fields for all sealed columns plus
  `proxy_pool.address_hmac` and `finding_retests.snapshot`; enrich views mask secrets and skip
  superuser Admin UI requests; startup `verifySecretKey` fails closed on key mismatch.
- **Workspace, storage & logs**: `os.OpenRoot` confinement with symlink rejection; `pb_data` lives
  outside `./data` and is blocked in `protectedWorkspaceRoots`; URL credentials and host paths are
  redacted from captured logs; startup isolation self-test verifies owner-only `pb_data`, `keys`, and
  config permissions and scrubs secret environment variables.
- **Admin UI**: opt-in, loopback bind by default, explicit non-loopback opt-in, and loopback `Host`
  header enforcement against DNS rebinding.
- **Client note**: browser auth tokens are stored by the PocketBase SDK in `localStorage`; protect
  the browser origin and use HTTPS behind a reverse proxy.
