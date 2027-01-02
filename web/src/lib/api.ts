// Real backend client. Retained Gin routes remain on /api/*; pure-CRUD and
// authentication calls use the official PocketBase SDK against /pb/api/*.
// Returns the domain types in lib/types.ts.

import { auth } from "@/lib/auth";
import type { ChatMention } from "@/lib/chat-mentions";
import { companyScopeRecordFields, companyScopeRuleError } from "@/lib/company-scope";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle } from "@/lib/mock/handler";
import { pb, recordDate, recordID } from "@/lib/pb";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  Audit,
  BatchCategoryItem,
  BatchControlItem,
  ChatAttachment,
  ChatBridge,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  PromptVar,
  PromptVersion,
  ScopeRow,
  SessionTokenUsage,
  Settings,
  Severity,
  SkillCall,
  SkillItem,
  SSProject,
  SSTask,
  Stats,
  TargetGateMode,
  TargetGatePosture,
  TargetPin,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskCredential,
  TaskGoal,
  TaskLLMResolutions,
  TaskNode,
  TaskScopeRow,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UpdateCheck,
  UsageStats,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

type PBRecord = { id: string; [key: string]: any };

function getToken(): string | null {
  return auth.getToken();
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    if (typeof window !== "undefined") {
      auth.clearToken();
      window.location.href = "/login";
    }
    throw new Error("Unauthorized");
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    throw new Error(message);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

function mockReport(_task?: string): string {
  return `# IMTREX Penetration Test Report — Acme Corp

## Overview
- Scope: acme.com (including www / admin / api / shop / vpn subdomains)
- Confirmed findings: 6 (3 high · 3 medium · 2 low)
- Engine mode: exploring

## Key findings
1. **[High] Default admin credentials** admin.acme.com admin/admin123 → full admin takeover possible.
2. **[High] SQL injection** www.acme.com/search?q= → can read the acme_prod database.
3. **[High] IDOR** api.acme.com/v1/orders?id= → can read other users' orders (incl. phone/address).
4. **[Medium] Reflected XSS**, **exposed .git source**, **no login rate limiting**.

## Recommendations
- Force a password change in the admin panel + enable MFA, and ban default credentials.
- Parameterize queries and encode output for the search endpoint.
- Add object-level authorization checks (IDOR) to the API and rotate the JWT secret.

> (demo) This report is generated from mock data and is for UI demonstration only.`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  return `${base}${path}`;
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  return query.toString();
}

function isoDate(value: unknown): string {
  return recordDate(value);
}

function asObject(value: unknown): Record<string, any> {
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, any>;
  if (typeof value === "string" && value.trim()) {
    try {
      const parsed = JSON.parse(value) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, any>;
    } catch {
      return {};
    }
  }
  return {};
}

function asArray(value: unknown): any[] {
  if (Array.isArray(value)) return value;
  if (typeof value === "string" && value.trim()) {
    try {
      const parsed = JSON.parse(value) as unknown;
      if (Array.isArray(parsed)) return parsed;
    } catch {
      return [];
    }
  }
  return [];
}

function asNumber(value: unknown, fallback = 0): number {
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined;
}

function compactFields(body: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(body)) {
    if (value !== undefined) out[key] = value;
  }
  return out;
}

function mapActivityRecord(record: PBRecord): Activity {
  const metadata =
    record.metadata && typeof record.metadata === "object" ? (record.metadata as Activity["metadata"]) : undefined;
  const tokenNumber = (value: unknown) => (typeof value === "number" && value > 0 ? value : undefined);
  return {
    seq: asNumber(record.seq),
    intent_id: record.node_id ? recordID(record.node_id) : undefined,
    worker: String(record.worker ?? ""),
    ts: isoDate(record.created),
    kind: String(record.kind ?? "text") as Activity["kind"],
    tool: optionalString(record.tool),
    tool_use_id: optionalString(record.tool_use_id),
    is_error: Boolean(record.is_error),
    summary: String(record.summary ?? ""),
    detail: optionalString(record.detail),
    metadata,
    main_seg: typeof record.main_seg === "number" && record.main_seg > 0 ? record.main_seg : undefined,
    input_tokens: tokenNumber(record.input_tokens),
    output_tokens: tokenNumber(record.output_tokens),
    cache_read_tokens: tokenNumber(record.cache_read_tokens),
    cache_write_tokens: tokenNumber(record.cache_write_tokens),
  };
}

function mapLLMProfile(record: PBRecord): LLMProfile {
  const price = (value: unknown) => (typeof value === "number" && value >= 0 ? value : null);
  return {
    id: record.id,
    name: String(record.name ?? ""),
    format: String(record.format ?? "openai") as LLMProfile["format"],
    base_url: String(record.base_url ?? "") || undefined,
    proxy: String(record.proxy_masked ?? record.proxy ?? "") || undefined,
    model: String(record.model ?? ""),
    api_key_hint: String(record.api_key_hint ?? "") || undefined,
    api_key_set: Boolean(record.api_key_set || record.api_key_hint),
    rate_per_second: asNumber(record.rate_per_second),
    rate_per_minute: asNumber(record.rate_per_minute),
    context_window_k: asNumber(record.context_window_k),
    thinking_type: String(record.thinking_type ?? ""),
    reasoning_effort: String(record.reasoning_effort ?? ""),
    is_default: Boolean(record.is_default),
    priority: asNumber(record.priority),
    pool_exclude: Boolean(record.pool_exclude),
    streaming: record.streaming !== false,
    max_tokens: asNumber(record.max_tokens),
    max_tokens_field: String(record.max_tokens_field ?? ""),
    session_header_key: String(record.session_header_key ?? ""),
    retry: {
      connect: {
        attempts: asNumber(record.retry_connect_attempts),
        interval_ms: asNumber(record.retry_connect_interval_ms),
      },
      empty: { attempts: asNumber(record.retry_empty_attempts), interval_ms: asNumber(record.retry_empty_interval_ms) },
      stream: {
        attempts: asNumber(record.retry_stream_attempts),
        interval_ms: asNumber(record.retry_stream_interval_ms),
      },
    },
    custom_headers: record.custom_headers ? (asObject(record.custom_headers) as Record<string, string>) : undefined,
    user_agent: String(record.user_agent ?? ""),
    input_price_per_1m: price(record.input_price_per_1m),
    output_price_per_1m: price(record.output_price_per_1m),
    cache_read_price_per_1m: price(record.cache_read_price_per_1m),
    cache_write_price_per_1m: price(record.cache_write_price_per_1m),
  };
}

function mapAgent(
  record: PBRecord,
  counts?: { mcp: Record<string, number>; skill: Record<string, number>; tools: Record<string, number> },
): Agent {
  const profileID = recordID(record.llm_profile_id);
  return {
    id: record.id,
    key: String(record.key ?? ""),
    name: String(record.name ?? ""),
    description: String(record.description ?? ""),
    role: String(record.role ?? ""),
    builtin: Boolean(record.builtin),
    enabled: record.enabled !== false,
    llm_profile_id: profileID || null,
    max_turns: asNumber(record.max_turns),
    run_seconds: asNumber(record.run_seconds),
    web_search: Boolean(record.web_search),
    interactive_shell: Boolean(record.interactive_shell),
    trigger_run_mode: String(record.trigger_run_mode || "serial") as Agent["trigger_run_mode"],
    trigger_merge_mode: String(record.trigger_merge_mode || "all") as Agent["trigger_merge_mode"],
    trigger_max_parallel: asNumber(record.trigger_max_parallel),
    mcp_count: counts?.mcp[record.id] ?? 0,
    skill_count: counts?.skill[record.id] ?? 0,
    tool_count: counts?.tools[String(record.key ?? "")] ?? 0,
  };
}

function mapTrigger(record: PBRecord): AgentTrigger {
  return {
    id: record.id,
    agent_key: String(record.agent_key ?? ""),
    enabled: Boolean(record.enabled),
    interval_sec: asNumber(record.interval_sec),
    on_finding: Boolean(record.on_finding),
    on_goal_met: Boolean(record.on_goal_met),
    on_task_timeout: Boolean(record.on_task_timeout),
    on_tool_call: Boolean(record.on_tool_call),
    on_task_create: Boolean(record.on_task_create),
    interval_message: String(record.interval_message ?? ""),
    finding_message: String(record.finding_message ?? ""),
    goal_message: String(record.goal_message ?? ""),
    task_timeout_message: String(record.task_timeout_message ?? ""),
    tool_call_message: String(record.tool_call_message ?? ""),
    task_create_message: String(record.task_create_message ?? ""),
    tool_names: asArray(record.tool_names).map(String),
    last_fire: record.last_fire ? isoDate(record.last_fire) : undefined,
  };
}

function mapTaskCategory(record: PBRecord, taskCount = 0): TaskCategory {
  return {
    id: record.id,
    name: String(record.name ?? ""),
    task_count: taskCount,
    created_at: isoDate(record.created),
    updated_at: isoDate(record.updated),
  };
}

function mapTaskTemplate(record: PBRecord): TaskTemplate {
  return {
    id: record.id,
    name: String(record.name ?? ""),
    description: String(record.description ?? ""),
    goal: String(record.goal ?? ""),
    category_id: recordID(record.category_id) || null,
    intercept_rules: asArray(record.intercept_rules) as AssetInterceptRuleInput[],
    created_at: isoDate(record.created),
    updated_at: isoDate(record.updated),
  };
}

function mapInterceptRule(record: PBRecord): InterceptRule {
  return {
    id: record.id,
    name: String(record.name ?? ""),
    enabled: Boolean(record.enabled),
    priority: asNumber(record.priority),
    match_target: String(record.match_target ?? "tool_name") as InterceptRule["match_target"],
    match_type: String(record.match_type ?? "string") as InterceptRule["match_type"],
    pattern: String(record.pattern ?? ""),
    action: String(record.action ?? "ask") as InterceptRule["action"],
    message: String(record.message ?? ""),
    timeout_enabled: Boolean(record.timeout_enabled),
    timeout_seconds: asNumber(record.timeout_seconds),
    timeout_action: String(record.timeout_action ?? "deny") as InterceptRule["timeout_action"],
    created_at: isoDate(record.created),
    updated_at: isoDate(record.updated),
  };
}

function mapAssetInterceptRule(record: PBRecord): AssetInterceptRule {
  return {
    id: record.id,
    enabled: Boolean(record.enabled),
    action: optionalString(record.action) as AssetInterceptRule["action"],
    kind: String(record.kind ?? "") as AssetInterceptRule["kind"],
    pattern: String(record.pattern ?? ""),
    note: String(record.note ?? ""),
    builtin: Boolean(record.builtin),
    created_at: isoDate(record.created),
    updated_at: isoDate(record.updated),
  };
}

function mapTaskCredential(record: PBRecord): TaskCredential {
  return {
    id: record.id,
    task_id: recordID(record.task_id),
    label: String(record.label ?? ""),
    username: String(record.username ?? ""),
    password: String(record.password_masked ?? ""),
    role: String(record.role ?? ""),
    notes: String(record.notes ?? ""),
    source: String(record.source ?? "operator"),
    created_at: isoDate(record.created),
    updated_at: isoDate(record.updated),
  };
}

function mapMCPServer(record: PBRecord, tools?: string[]): MCPServer {
  const envSource = record.env_masked ?? record.env;
  return {
    id: record.id,
    name: String(record.name ?? ""),
    transport: String(record.transport ?? "stdio") as MCPServer["transport"],
    command: String(record.command ?? ""),
    args: asArray(record.args).map(String),
    env: Object.fromEntries(Object.entries(asObject(envSource)).map(([key, value]) => [key, String(value)])),
    env_set: Boolean(record.env_set),
    url: String(record.url ?? ""),
    enabled: Boolean(record.enabled),
    insecure: Boolean(record.insecure),
    tools,
  };
}

function mapNotificationChannel(record: PBRecord): NotificationChannel {
  return {
    id: record.id,
    name: String(record.name ?? ""),
    kind: String(record.kind ?? ""),
    enabled: record.enabled !== false,
    mode: String(record.mode || "realtime") as NotificationChannel["mode"],
    config: asObject(record.config_masked ?? record.config),
    filter: asObject(record.filter) as NotificationFilter,
    rate_per_min: asNumber(record.rate_per_min),
    created_at: isoDate(record.created),
    updated_at: isoDate(record.updated),
    secret_keys: [],
  };
}

function mapChatBridge(record: PBRecord): ChatBridge {
  return {
    id: record.id,
    kind: String(record.kind ?? "telegram"),
    name: String(record.name ?? ""),
    enabled: Boolean(record.enabled),
    has_bot_token: Boolean(record.has_bot_token),
    bot_token_masked: optionalString(record.bot_token_masked),
    allowed_chat_ids: asArray(record.allowed_chat_ids).map(String),
    allowed_user_ids: asArray(record.allowed_user_ids).map(String),
    share_text: Boolean(record.share_text),
    config_version: asNumber(record.config_version),
    created_at: isoDate(record.created),
    updated_at: isoDate(record.updated),
  };
}

function mapScopeRow(record: PBRecord): ScopeRow {
  return {
    id: record.id,
    company_id: recordID(record.company_id),
    kind: String(record.kind ?? "keyword") as ScopeRow["kind"],
    domain: optionalString(record.domain),
    net: optionalString(record.net),
    value: optionalString(record.value),
    raw: String(record.raw ?? ""),
    reason: optionalString(record.reason),
  };
}

async function findByField(collection: string, field: string, value: string): Promise<PBRecord | null> {
  const escaped = value.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
  try {
    return await pb.collection(collection).getFirstListItem<PBRecord>(`${field} = "${escaped}"`);
  } catch (error) {
    if ((error as { status?: number }).status === 404) return null;
    throw error;
  }
}

async function findAgentByKey(key: string): Promise<PBRecord> {
  const agent = await findByField("agents", "key", key);
  if (!agent) throw new Error("agent not found");
  return agent;
}

const explorationByTask = new Map<string, string>();
async function taskExplorationID(taskID: string): Promise<string> {
  const cached = explorationByTask.get(taskID);
  if (cached !== undefined) return cached;
  const task = await pb.collection("tasks").getOne<PBRecord>(taskID);
  const explorationID = recordID(task.exploration_id);
  explorationByTask.set(taskID, explorationID);
  return explorationID;
}

function scopeRuleKey(fields: ReturnType<typeof companyScopeRecordFields>): string {
  return `${fields.kind}|${fields.domain || fields.net || fields.value}`;
}

async function insertCompanyScopes(companyID: string, rules: CompanyScopeRule[], reason: string) {
  const existing = await pb.collection("company_scope").getFullList<PBRecord>({
    filter: pb.filter("company_id = {:company}", { company: companyID }),
  });
  const keys = new Set(
    existing.map((record) => {
      const row = mapScopeRow(record);
      const value = row.domain ?? row.net ?? row.value ?? "";
      return `${row.kind}|${value}`;
    }),
  );
  let added = 0;
  let skipped = 0;
  let invalid = 0;
  const errors: string[] = [];
  for (const rule of rules) {
    const error = companyScopeRuleError(rule);
    if (error) {
      invalid += 1;
      errors.push(error);
      continue;
    }
    const fields = companyScopeRecordFields(rule, companyID, reason);
    const key = scopeRuleKey(fields);
    if (keys.has(key)) {
      skipped += 1;
      continue;
    }
    keys.add(key);
    await pb.collection("company_scope").create(fields);
    added += 1;
  }
  return { added, skipped, invalid, errors };
}

export const api = {
  health: () => get<{ ok: boolean; service: string; version: string }>("/health"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  login: async (username: string, password: string) => {
    const result = await pb.collection("users").authWithPassword<PBRecord>(username, password);
    return { token: result.token };
  },
  initPassword: async (password: string, setupToken: string) => {
    const result = await post<{ token: string }>("/auth/init", { password, setup_token: setupToken });
    pb.authStore.save(result.token, null);
    try {
      const refreshed = await pb.collection("users").authRefresh<PBRecord>();
      return { token: refreshed.token || result.token };
    } catch {
      return { token: result.token };
    }
  },
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (input: {
    name?: string;
    categoryId?: string;
    description: string;
    goal: string;
    llmProfileIds?: string[];
    llmRotate?: boolean;
    sourceTaskIds?: string[];
    companyIds?: string[];
    timeoutSeconds?: number;
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    coverageEnabled?: boolean;
    interceptRules?: AssetInterceptRuleInput[];
    targetGate?: TargetGateMode;
    turbo?: boolean;
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      llm_rotate: input.llmRotate ?? false,
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0,
      coverage_enabled: input.coverageEnabled ?? true,
      intercept_rules: input.interceptRules ?? [],
      target_gate: input.targetGate ?? "auto",
      turbo: input.turbo ?? false,
    }),
  taskCategories: async (): Promise<TaskCategory[]> => {
    const [categories, tasks] = await Promise.all([
      pb.collection("task_categories").getFullList<PBRecord>({ sort: "name" }),
      pb.collection("tasks").getFullList<PBRecord>({ fields: "id,category_id,deleted_at" }),
    ]);
    const counts = new Map<string, number>();
    for (const task of tasks) {
      if (task.deleted_at) continue;
      const categoryID = recordID(task.category_id);
      if (categoryID) counts.set(categoryID, (counts.get(categoryID) ?? 0) + 1);
    }
    return categories.map((record) => mapTaskCategory(record, counts.get(record.id) ?? 0));
  },
  updateTask: (id: string, input: { name?: string; pinned?: boolean; turbo?: boolean }) =>
    patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  setTaskTurbo: (id: string, turbo: boolean) =>
    patch<{ id: string; turbo: boolean; previous?: boolean }>(`/tasks/${encodeURIComponent(id)}`, { turbo }),
  createTaskCategory: async (name: string): Promise<TaskCategory> => {
    const normalized = name.trim().split(/\s+/).join(" ");
    if (!normalized) throw new Error("Category name must not be empty");
    const nkey = normalized.toLowerCase();
    if (await findByField("task_categories", "nkey", nkey)) throw new Error("Category name already exists");
    const record = await pb.collection("task_categories").create<PBRecord>({ name: normalized, nkey });
    return mapTaskCategory(record);
  },
  renameTaskCategory: async (id: string, name: string): Promise<TaskCategory> => {
    const normalized = name.trim().split(/\s+/).join(" ");
    if (!normalized) throw new Error("Category name must not be empty");
    const nkey = normalized.toLowerCase();
    const conflict = await findByField("task_categories", "nkey", nkey);
    if (conflict && conflict.id !== id) throw new Error("Category name already exists");
    const record = await pb.collection("task_categories").update<PBRecord>(id, { name: normalized, nkey });
    const tasks = await pb.collection("tasks").getFullList<PBRecord>({
      filter: pb.filter("category_id = {:id}", { id }),
      fields: "id",
    });
    return mapTaskCategory(record, tasks.filter((task) => !task.deleted_at).length);
  },
  deleteTaskCategory: async (id: string) => {
    const tasks = await pb.collection("tasks").getFullList<PBRecord>({
      filter: pb.filter("category_id = {:id}", { id }),
      fields: "id",
    });
    for (const task of tasks) {
      await pb.collection("tasks").update(task.id, { category_id: "" });
    }
    await pb.collection("task_categories").delete(id);
    return { deleted: id };
  },
  updateTaskCategory: (taskId: string, categoryId?: string) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  updateTasksCategory: (taskIds: string[], categoryId?: string) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: async (): Promise<TaskTemplate[]> => {
    const records = await pb.collection("task_templates").getFullList<PBRecord>({ sort: "-updated" });
    return records.map(mapTaskTemplate);
  },
  createTaskTemplate: async (
    input: Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">,
  ): Promise<TaskTemplate> => {
    const name = input.name.trim().split(/\s+/).join(" ");
    const description = input.description.trim();
    const goal = input.goal.trim();
    if (!name || !description || !goal) throw new Error("Fill in the template name, description and goal");
    const nkey = name.toLowerCase();
    if (await findByField("task_templates", "nkey", nkey)) throw new Error("Template name already exists");
    const record = await pb.collection("task_templates").create<PBRecord>({
      name,
      nkey,
      description,
      goal,
      category_id: input.category_id ?? "",
      intercept_rules: input.intercept_rules ?? [],
    });
    return mapTaskTemplate(record);
  },
  updateTaskTemplate: async (
    id: string,
    input: Partial<Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">>,
  ): Promise<TaskTemplate> => {
    const body: Record<string, unknown> = {};
    if (input.name !== undefined) {
      const name = input.name.trim().split(/\s+/).join(" ");
      if (!name) throw new Error("Fill in the template name, description and goal");
      const nkey = name.toLowerCase();
      const conflict = await findByField("task_templates", "nkey", nkey);
      if (conflict && conflict.id !== id) throw new Error("Template name already exists");
      body.name = name;
      body.nkey = nkey;
    }
    if (input.description !== undefined) {
      const description = input.description.trim();
      if (!description) throw new Error("Fill in the template name, description and goal");
      body.description = description;
    }
    if (input.goal !== undefined) {
      const goal = input.goal.trim();
      if (!goal) throw new Error("Fill in the template name, description and goal");
      body.goal = goal;
    }
    if (input.category_id !== undefined) body.category_id = input.category_id ?? "";
    if (input.intercept_rules !== undefined) body.intercept_rules = input.intercept_rules;
    const record = await pb.collection("task_templates").update<PBRecord>(id, body);
    return mapTaskTemplate(record);
  },
  deleteTaskTemplate: async (id: string) => {
    await pb.collection("task_templates").delete(id);
    return { deleted: id };
  },
  updateTaskLLMProfiles: (id: string, llmProfileIds: string[], activeLLMProfileId?: string, llmRotate?: boolean) =>
    put<{
      id: string;
      llm_profile_ids: string[];
      active_llm_profile_id?: string;
      llm_failover_state: string;
      llm_rotate: boolean;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
      ...(llmRotate === undefined ? {} : { llm_rotate: llmRotate }),
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: string) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: string) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: string) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: string;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: string;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean;
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),

  // ---- Per-task credential vault ----
  taskCredentials: async (id: string) => {
    const records = await pb.collection("task_credentials").getFullList<PBRecord>({
      filter: pb.filter("task_id = {:task}", { task: id }),
      sort: "-created",
    });
    return { credentials: records.map(mapTaskCredential) };
  },
  addTaskCredential: async (
    id: string,
    input: { label: string; username: string; password: string; role?: string; notes?: string },
  ) => {
    const record = await pb.collection("task_credentials").create<PBRecord>({
      task_id: id,
      label: input.label,
      username: input.username,
      password_enc: input.password,
      role: input.role ?? "",
      notes: input.notes ?? "",
      source: "operator",
    });
    return mapTaskCredential(record);
  },
  deleteTaskCredential: async (_id: string, credentialId: string) => {
    await pb.collection("task_credentials").delete(credentialId);
    return { ok: true };
  },

  // ---- Goal management (overview) ----
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- Operation constraint management (overview) ----
  taskConstraints: async (id: string) => {
    const explorationID = await taskExplorationID(id);
    const records = explorationID
      ? await pb.collection("task_constraints").getFullList<PBRecord>({
          filter: pb.filter("exploration_id = {:exp}", { exp: explorationID }),
          sort: "created",
        })
      : [];
    const constraints = records.map<TaskConstraint>((record) => ({
      id: record.id,
      kind: String(record.kind ?? "deny") as TaskConstraint["kind"],
      text: String(record.text ?? ""),
      origin: String(record.origin ?? ""),
      ts: isoDate(record.created),
    }));
    return { constraints };
  },
  addConstraint: async (id: string, text: string, kind: TaskConstraint["kind"]): Promise<TaskConstraint> => {
    const explorationID = await taskExplorationID(id);
    const record = await pb.collection("task_constraints").create<PBRecord>({
      exploration_id: explorationID,
      kind,
      text,
      origin: "operator",
    });
    return { id: record.id, kind, text, origin: "operator", ts: isoDate(record.created) };
  },
  updateConstraint: async (
    _id: string,
    constraintId: string,
    text: string,
    kind: TaskConstraint["kind"],
  ): Promise<TaskConstraint> => {
    const record = await pb.collection("task_constraints").update<PBRecord>(constraintId, { text, kind });
    return {
      id: record.id,
      kind,
      text,
      origin: String(record.origin ?? ""),
      ts: isoDate(record.created),
    };
  },
  deleteConstraint: async (_id: string, constraintId: string) => {
    await pb.collection("task_constraints").delete(constraintId);
    return { ok: true };
  },

  // ---- Network target gate ----
  targetGatePosture: () => get<TargetGatePosture>("/target-gate/posture"),
  targetPins: (id: string) =>
    get<{
      pins: TargetPin[] | null;
      mode?: TargetGateMode;
      target_gate?: boolean | null;
      target_gate_opt_out?: boolean;
      effective?: boolean;
      turbo?: boolean;
    }>(`/tasks/${encodeURIComponent(id)}/target-pins`).then((response) => ({
      pins: arr(response.pins),
      mode: response.mode ?? (response.target_gate == null ? "auto" : response.target_gate ? "on" : "off"),
      target_gate: response.target_gate ?? null,
      target_gate_opt_out: response.target_gate_opt_out ?? false,
      effective: response.effective ?? false,
      turbo: response.turbo ?? false,
    })),
  setTaskTargetGate: (id: string, mode: TargetGateMode) =>
    patch<{
      id: string;
      mode: TargetGateMode;
      target_gate: boolean | null;
      target_gate_opt_out: boolean;
      effective: boolean;
      released_approvals?: number;
    }>(`/tasks/${encodeURIComponent(id)}`, { target_gate: mode }),
  revokeTargetPin: (id: string, pinId: string) =>
    del<{ ok: boolean; revoked: number }>(`/tasks/${encodeURIComponent(id)}/target-pins/${pinId}`),

  // ---- Task-level asset intercept/allow rules ----
  taskInterceptRules: async (id: string): Promise<AssetInterceptRule[]> => {
    const records = await pb.collection("task_intercept_rules").getFullList<PBRecord>({
      filter: pb.filter("task_id = {:task}", { task: id }),
      sort: "created",
    });
    return records.map(mapAssetInterceptRule);
  },
  createTaskInterceptRule: async (id: string, rule: AssetInterceptRuleInput): Promise<AssetInterceptRule> => {
    const record = await pb.collection("task_intercept_rules").create<PBRecord>({ task_id: id, ...rule });
    return mapAssetInterceptRule(record);
  },
  updateTaskInterceptRule: async (
    id: string,
    ruleId: string,
    rule: AssetInterceptRuleInput,
  ): Promise<AssetInterceptRule> => {
    const record = await pb.collection("task_intercept_rules").update<PBRecord>(ruleId, { ...rule, task_id: id });
    return mapAssetInterceptRule(record);
  },
  deleteTaskInterceptRule: async (_id: string, ruleId: string) => {
    await pb.collection("task_intercept_rules").delete(ruleId);
    return { deleted: true };
  },
  toggleTaskInterceptRule: async (_id: string, ruleId: string, enabled: boolean) => {
    await pb.collection("task_intercept_rules").update(ruleId, { enabled });
    return { ok: true, enabled };
  },

  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  deleteTaskScope: (id: string, scopeId: string) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  taskAssetRefs: (id: string, assetId: string) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`Upload failed: ${r.status}`);
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) {
      blob = new Blob([`(demo) sample download content for ${path}.`], { type: "text/plain" });
    } else {
      const token = getToken();
      const r = await fetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      });
      if (!r.ok) throw new Error(`Download failed: ${r.status}`);
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: string[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: string[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: string) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (company + asset scope via PocketBase collections) ----
  companies: async (): Promise<Company[]> => {
    const [companyRecords, scopeRecords] = await Promise.all([
      pb.collection("companies").getFullList<PBRecord>({ sort: "name" }),
      pb.collection("company_scope").getFullList<PBRecord>({ sort: "created" }),
    ]);
    const scopesByCompany = new Map<string, ScopeRow[]>();
    for (const record of scopeRecords) {
      const row = mapScopeRow(record);
      scopesByCompany.set(row.company_id, [...(scopesByCompany.get(row.company_id) ?? []), row]);
    }
    const counts = await Promise.all(
      companyRecords.map(async (company) => {
        const page = await pb.collection("assets").getList<PBRecord>(1, 1, {
          filter: pb.filter("company_id = {:company}", { company: company.id }),
        });
        return [company.id, page.totalItems] as const;
      }),
    );
    const countByCompany = new Map(counts);
    return companyRecords.map((record) => ({
      id: record.id,
      name: String(record.name ?? ""),
      logo: optionalString(record.logo),
      asset_count: countByCompany.get(record.id) ?? 0,
      scope: scopesByCompany.get(record.id) ?? [],
    }));
  },
  createCompany: async (name: string, scope: CompanyScopeRule[]) => {
    const trimmed = name.trim();
    if (!trimmed) throw new Error("Company name must not be empty");
    const nkey = trimmed.split(/\s+/).join(" ").toLowerCase();
    if (await findByField("companies", "nkey", nkey)) throw new Error("Company already exists");
    const company = await pb.collection("companies").create<PBRecord>({ name: trimmed, nkey, logo: "" });
    const inserted = await insertCompanyScopes(company.id, scope, "");
    return {
      id: company.id,
      created: true,
      scope_added: inserted.added,
      scope_skipped: inserted.skipped,
      scope_invalid: inserted.invalid,
      scope_errors: inserted.errors,
    };
  },
  addCompanyScope: async (id: string, scope: CompanyScopeRule[], reason = ""): Promise<CompanyScopeMutation> => {
    const inserted = await insertCompanyScopes(id, scope, reason);
    return { added: inserted.added, skipped: inserted.skipped, invalid: inserted.invalid, errors: inserted.errors };
  },
  updateCompanyScope: async (id: string, scope: CompanyScopeRule[], reason = ""): Promise<CompanyScopeMutation> => {
    for (const rule of scope) {
      const error = companyScopeRuleError(rule);
      if (error)
        throw new Error(`The company scope contains invalid rules; the existing scope was not overwritten: ${error}`);
    }
    const existing = await pb.collection("company_scope").getFullList<PBRecord>({
      filter: pb.filter("company_id = {:company}", { company: id }),
    });
    for (const record of existing) {
      await pb.collection("company_scope").delete(record.id);
    }
    const inserted = await insertCompanyScopes(id, scope, reason);
    return { added: inserted.added, skipped: inserted.skipped, invalid: inserted.invalid, errors: inserted.errors };
  },
  deleteCompany: async (id: string, deleteAssets = false) => {
    let assetsDeleted = 0;
    if (deleteAssets) {
      const assets = await pb.collection("assets").getFullList<PBRecord>({
        filter: pb.filter("company_id = {:company}", { company: id }),
        fields: "id",
      });
      for (const asset of assets) {
        await pb.collection("assets").delete(asset.id);
      }
      assetsDeleted = assets.length;
    }
    await pb.collection("companies").delete(id);
    return { deleted: 1, assets_deleted: assetsDeleted };
  },

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),
  findingStats: () => get<FindingStats>("/exploration/findings/stats"),
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await fetch(`/api/exploration/findings/export?${p.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const token = getToken();
    const response = await fetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "Download failed" }));
      throw new Error(error.error ?? "Download failed");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  updateFinding: (
    id: string,
    fields: { name?: string; vulnclass?: string; severity?: Severity; status?: FindingStatus },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  deleteFinding: (id: string) => del<{ deleted: boolean; id: string }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1");
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // ---- Finding IM notifications ----
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: async (): Promise<NotificationChannel[]> => {
    const records = await pb.collection("notification_channels").getFullList<PBRecord>({ sort: "created" });
    return records.map(mapNotificationChannel);
  },
  notifyCreateChannel: async (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => {
    const record = await pb.collection("notification_channels").create<PBRecord>({
      name: payload.name,
      kind: payload.kind,
      enabled: payload.enabled ?? true,
      mode: payload.mode ?? "realtime",
      config: payload.config,
      filter: payload.filter ?? {},
      rate_per_min: payload.rate_per_min ?? 0,
    });
    return { id: record.id };
  },
  notifyUpdateChannel: async (
    id: string,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => {
    const body = compactFields(payload as Record<string, unknown>);
    const record = await pb.collection("notification_channels").update<PBRecord>(id, body);
    return { id: record.id };
  },
  notifyDeleteChannel: async (id: string) => {
    await pb.collection("notification_channels").delete(id);
    return { ok: true };
  },
  notifyTestChannel: (id: string) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: string; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", q.channelId);
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: string) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const token = getToken();
    const r = await fetch(`/api/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`Upload failed: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: string,
    streaming = true,
    session_header_key = "",
  ) =>
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
    }),
  llmProfiles: async (): Promise<LLMProfile[]> => {
    const records = await pb.collection("llm_profiles").getFullList<PBRecord>();
    return records.map(mapLLMProfile);
  },
  saveLLMProfile: async (profile: {
    id?: string;
    name?: string;
    format?: string;
    model?: string;
    base_url?: string;
    proxy?: string;
    api_key?: string;
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string;
    reasoning_effort?: string;
    priority?: number;
    pool_exclude?: boolean;
    streaming?: boolean;
    max_tokens?: number;
    max_tokens_field?: string;
    session_header_key?: string;
    custom_headers?: Record<string, string>;
    user_agent?: string;
    input_price_per_1m?: number;
    output_price_per_1m?: number;
    cache_read_price_per_1m?: number;
    cache_write_price_per_1m?: number;
    retry?: LLMRetryOverride;
  }) => {
    const body: Record<string, unknown> = {};
    for (const key of [
      "name",
      "format",
      "model",
      "base_url",
      "proxy",
      "rate_per_second",
      "rate_per_minute",
      "context_window_k",
      "thinking_type",
      "reasoning_effort",
      "priority",
      "pool_exclude",
      "streaming",
      "max_tokens",
      "max_tokens_field",
      "session_header_key",
      "user_agent",
      "input_price_per_1m",
      "output_price_per_1m",
      "cache_read_price_per_1m",
      "cache_write_price_per_1m",
    ] as const) {
      if (profile[key] !== undefined) body[key] = profile[key];
    }
    if (profile.api_key !== undefined && (profile.api_key !== "" || !profile.id)) body.api_key = profile.api_key;
    if (profile.custom_headers !== undefined) body.custom_headers_enc = profile.custom_headers;
    if (profile.retry) {
      body.retry_connect_attempts = profile.retry.connect.attempts;
      body.retry_connect_interval_ms = profile.retry.connect.interval_ms;
      body.retry_empty_attempts = profile.retry.empty.attempts;
      body.retry_empty_interval_ms = profile.retry.empty.interval_ms;
      body.retry_stream_attempts = profile.retry.stream.attempts;
      body.retry_stream_interval_ms = profile.retry.stream.interval_ms;
    }
    const record = profile.id
      ? await pb.collection("llm_profiles").update<PBRecord>(profile.id, body)
      : await pb.collection("llm_profiles").create<PBRecord>(body);
    return { id: record.id };
  },
  deleteLLMProfile: async (id: string) => {
    const profiles = await pb.collection("task_llm_profiles").getFullList<PBRecord>({
      filter: pb.filter("profile_id = {:profile}", { profile: id }),
      fields: "id",
    });
    for (const row of profiles) {
      await pb.collection("task_llm_profiles").delete(row.id);
    }
    for (const collection of ["agents", "conversations", "tasks"] as const) {
      const rows = await pb.collection(collection).getFullList<PBRecord>({
        filter: pb.filter("llm_profile_id = {:profile}", { profile: id }),
        fields: "id",
      });
      for (const row of rows) await pb.collection(collection).update(row.id, { llm_profile_id: "" });
    }
    const activeTasks = await pb.collection("tasks").getFullList<PBRecord>({
      filter: pb.filter("active_llm_profile_id = {:profile}", { profile: id }),
      fields: "id",
    });
    for (const row of activeTasks) await pb.collection("tasks").update(row.id, { active_llm_profile_id: "" });
    await pb.collection("llm_profiles").delete(id);
    return { deleted: 1 };
  },
  activateLLMProfile: async (id: string) => {
    const current = await pb.collection("llm_profiles").getFullList<PBRecord>({
      filter: "is_default = true",
      fields: "id",
    });
    for (const record of current) {
      if (record.id !== id) await pb.collection("llm_profiles").update(record.id, { is_default: false });
    }
    await pb.collection("llm_profiles").update(id, { is_default: true });
    return { ok: true };
  },
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ?? "" }),
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: string) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: async (): Promise<Agent[]> => {
    const [records, visibility, skills, tools] = await Promise.all([
      pb.collection("agents").getFullList<PBRecord>(),
      pb
        .collection("agent_visibility")
        .getFullList<PBRecord>({ filter: "enabled = true", fields: "agent_id,resource_kind" }),
      pb.collection("agent_skill_visibility").getFullList<PBRecord>({ filter: "enabled = true", fields: "agent_id" }),
      pb.collection("tools").getFullList<PBRecord>({ fields: "agents" }),
    ]);
    const mcpCounts: Record<string, number> = {};
    const skillCounts: Record<string, number> = {};
    const toolCounts: Record<string, number> = {};
    for (const row of visibility) {
      if (row.resource_kind !== "mcp") continue;
      mcpCounts[row.agent_id] = (mcpCounts[row.agent_id] ?? 0) + 1;
    }
    for (const row of skills) {
      skillCounts[row.agent_id] = (skillCounts[row.agent_id] ?? 0) + 1;
    }
    for (const tool of tools) {
      for (const key of asArray(tool.agents)) {
        toolCounts[String(key)] = (toolCounts[String(key)] ?? 0) + 1;
      }
    }
    return records.map((record) => mapAgent(record, { mcp: mcpCounts, skill: skillCounts, tools: toolCounts }));
  },
  getAgent: async (key: string): Promise<AgentDetail> => {
    const agentRecord = await findAgentByKey(key);
    const [prompts, variables, visibility, skills, profiles] = await Promise.all([
      pb.collection("agent_prompts").getFullList<PBRecord>({
        filter: pb.filter("agent_id = {:agent}", { agent: agentRecord.id }),
        sort: "-version",
      }),
      pb.collection("agent_prompt_vars").getFullList<PBRecord>({
        filter: pb.filter("agent_id = {:agent}", { agent: agentRecord.id }),
        sort: "var_name",
      }),
      pb.collection("agent_visibility").getFullList<PBRecord>({
        filter: pb.filter("agent_id = {:agent} && resource_kind = 'mcp' && enabled = true", { agent: agentRecord.id }),
      }),
      pb.collection("agent_skill_visibility").getFullList<PBRecord>({
        filter: pb.filter("agent_id = {:agent} && enabled = true", { agent: agentRecord.id }),
      }),
      pb.collection("llm_profiles").getFullList<PBRecord>(),
    ]);
    const current = prompts.find((record) => record.id === agentRecord.current_prompt_id);
    const versions = prompts.map<PromptVersion>((record) => ({
      version: asNumber(record.version),
      ts: isoDate(record.created),
      note: String(record.note ?? ""),
      template_text: String(record.template_text ?? ""),
    }));
    const variablesOut = variables.map<PromptVar>((record) => ({
      name: String(record.var_name ?? ""),
      description: String(record.description ?? ""),
      example: String(record.example ?? ""),
      source: String(record.source ?? "") as PromptVar["source"],
    }));
    const agent = mapAgent(agentRecord);
    const supportedTimeout = key === "worker" || key === "planner";
    return {
      agent,
      prompt: String(current?.template_text ?? prompts[0]?.template_text ?? ""),
      variables: variablesOut,
      versions,
      visibility: {
        mcp: visibility.map((record) => recordID(record.resource_id)).filter(Boolean),
        skill: skills.map((record) => String(record.skill_name ?? "")).filter(Boolean),
      },
      llm_profiles: profiles.map((profile) => ({
        id: profile.id,
        name: String(profile.name ?? ""),
        model: String(profile.model ?? ""),
        is_default: Boolean(profile.is_default),
      })),
      wrapup_prompt: String(agentRecord.wrapup_prompt ?? ""),
      wrapup_default: "",
      wrapup_max_turns: asNumber(agentRecord.wrapup_max_turns),
      wrapup_max_turns_default: 10,
      task_timeout_wrapup_supported: supportedTimeout,
      task_timeout_wrapup_prompt: String(agentRecord.task_timeout_wrapup_prompt ?? ""),
      task_timeout_wrapup_default: "",
      task_timeout_wrapup_max_turns: asNumber(agentRecord.task_timeout_wrapup_max_turns),
      task_timeout_wrapup_max_turns_default: 10,
    };
  },
  createAgent: async (key: string, name: string, description = ""): Promise<Agent> => {
    if (!/^[a-z][a-z0-9_]*$/.test(key)) {
      throw new Error("key must start with a lowercase letter and contain only lowercase letters/digits/underscores");
    }
    if (!name.trim()) throw new Error("the name must not be empty");
    if (await findByField("agents", "key", key)) throw new Error("that key already exists");
    const record = await pb.collection("agents").create<PBRecord>({
      key,
      name: name.trim(),
      description,
      role: "assistant",
      builtin: false,
      enabled: true,
      trigger_run_mode: "serial",
      trigger_merge_mode: "all",
      trigger_max_parallel: 5,
    });
    const prompt = await pb.collection("agent_prompts").create<PBRecord>({
      agent_id: record.id,
      version: 1,
      template_text:
        "You are a helpful AI assistant. Answer the user's questions concisely and accurately; use the available tools when a task requires them. Do only what the user asked and invent nothing.",
      note: "builtin default",
      updated_by: "system",
    });
    await pb.collection("agents").update(record.id, { current_prompt_id: prompt.id });
    return mapAgent({ ...record, current_prompt_id: prompt.id });
  },
  updateAgent: async (key: string, name: string, description = "") => {
    const agent = await findAgentByKey(key);
    if (agent.builtin) throw new Error("a builtin agent's name/description cannot be changed");
    if (!name.trim()) throw new Error("the name must not be empty");
    await pb.collection("agents").update(agent.id, { name: name.trim(), description });
    return { ok: true };
  },
  deleteAgent: async (key: string) => {
    const agent = await findAgentByKey(key);
    if (agent.builtin) throw new Error("a builtin agent cannot be deleted");
    await pb.collection("agents").delete(agent.id);
    return { deleted: key };
  },
  agentPromptVersions: async (key: string): Promise<PromptVersion[]> => {
    const agent = await findAgentByKey(key);
    const records = await pb.collection("agent_prompts").getFullList<PBRecord>({
      filter: pb.filter("agent_id = {:agent}", { agent: agent.id }),
      sort: "-version",
    });
    return records.map((record) => ({
      version: asNumber(record.version),
      ts: isoDate(record.created),
      note: String(record.note ?? ""),
      template_text: String(record.template_text ?? ""),
    }));
  },
  agentVariables: async (key: string): Promise<PromptVar[]> => {
    const agent = await findAgentByKey(key);
    const records = await pb.collection("agent_prompt_vars").getFullList<PBRecord>({
      filter: pb.filter("agent_id = {:agent}", { agent: agent.id }),
      sort: "var_name",
    });
    return records.map((record) => ({
      name: String(record.var_name ?? ""),
      description: String(record.description ?? ""),
      example: String(record.example ?? ""),
      source: String(record.source ?? "") as PromptVar["source"],
    }));
  },
  saveAgentPrompt: async (key: string, template: string, note = "") => {
    const agent = await findAgentByKey(key);
    const existing = await pb.collection("agent_prompts").getFullList<PBRecord>({
      filter: pb.filter("agent_id = {:agent}", { agent: agent.id }),
      fields: "version",
    });
    const version = Math.max(0, ...existing.map((record) => asNumber(record.version))) + 1;
    const prompt = await pb.collection("agent_prompts").create<PBRecord>({
      agent_id: agent.id,
      version,
      template_text: template,
      note,
      updated_by: "ui",
    });
    await pb.collection("agents").update(agent.id, { current_prompt_id: prompt.id });
    return { version };
  },
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  saveAgentWrapup: async (key: string, prompt: string, maxTurns?: number) => {
    const agent = await findAgentByKey(key);
    await pb.collection("agents").update(
      agent.id,
      compactFields({
        wrapup_prompt: prompt,
        wrapup_max_turns: maxTurns === undefined ? undefined : Math.max(0, maxTurns),
      }),
    );
    return { ok: true };
  },
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  saveAgentTaskTimeoutWrapup: async (key: string, prompt: string, maxTurns?: number) => {
    const agent = await findAgentByKey(key);
    await pb.collection("agents").update(
      agent.id,
      compactFields({
        task_timeout_wrapup_prompt: prompt,
        task_timeout_wrapup_max_turns: maxTurns === undefined ? undefined : Math.max(0, maxTurns),
      }),
    );
    return { ok: true };
  },
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  agentTriggers: async (key: string): Promise<AgentTrigger[]> => {
    const records = await pb.collection("agent_triggers").getFullList<PBRecord>({
      filter: pb.filter("agent_key = {:key}", { key }),
      sort: "created",
    });
    return records.map(mapTrigger);
  },
  createTrigger: async (
    key: string,
    trigger: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">,
  ): Promise<AgentTrigger> => {
    const record = await pb.collection("agent_triggers").create<PBRecord>({
      agent_key: key,
      ...trigger,
      tool_names: JSON.stringify(trigger.tool_names ?? []),
    });
    return mapTrigger(record);
  },
  updateTrigger: async (id: string, trigger: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) => {
    await pb
      .collection("agent_triggers")
      .update(id, compactFields({ ...trigger, tool_names: JSON.stringify(trigger.tool_names ?? []) }));
    return { ok: true };
  },
  deleteTrigger: async (id: string) => {
    await pb.collection("agent_triggers").delete(id);
    return { deleted: id };
  },
  saveAgentConfig: async (
    key: string,
    patch: {
      llm_profile_id?: string | null;
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => {
    const agent = await findAgentByKey(key);
    const body = compactFields(patch as Record<string, unknown>);
    if (patch.llm_profile_id !== undefined) {
      body.llm_profile_id = patch.llm_profile_id ?? "";
    }
    await pb.collection("agents").update(agent.id, body);
    return { ok: true };
  },
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: async (key: string) => {
    const agent = await findAgentByKey(key);
    const [visibility, skills] = await Promise.all([
      pb.collection("agent_visibility").getFullList<PBRecord>({
        filter: pb.filter("agent_id = {:agent} && resource_kind = 'mcp' && enabled = true", { agent: agent.id }),
      }),
      pb.collection("agent_skill_visibility").getFullList<PBRecord>({
        filter: pb.filter("agent_id = {:agent} && enabled = true", { agent: agent.id }),
      }),
    ]);
    return {
      mcp: visibility.map((record) => recordID(record.resource_id)).filter(Boolean),
      skill: skills.map((record) => String(record.skill_name ?? "")).filter(Boolean),
    };
  },
  setAgentVisibility: async (key: string, mcp: string[], skill: string[]) => {
    const agent = await findAgentByKey(key);
    const [oldMcp, oldSkill] = await Promise.all([
      pb.collection("agent_visibility").getFullList<PBRecord>({
        filter: pb.filter("agent_id = {:agent} && resource_kind = 'mcp'", { agent: agent.id }),
      }),
      pb.collection("agent_skill_visibility").getFullList<PBRecord>({
        filter: pb.filter("agent_id = {:agent}", { agent: agent.id }),
      }),
    ]);
    const wantedMcp = new Set(mcp);
    for (const record of oldMcp) {
      if (!wantedMcp.has(record.resource_id)) await pb.collection("agent_visibility").delete(record.id);
      else wantedMcp.delete(record.resource_id);
    }
    for (const resourceID of wantedMcp) {
      await pb.collection("agent_visibility").create({
        agent_id: agent.id,
        resource_kind: "mcp",
        resource_id: resourceID,
        mcp_tool_name: "",
        enabled: true,
      });
    }
    const wantedSkill = new Set(skill);
    for (const record of oldSkill) {
      if (!wantedSkill.has(record.skill_name)) await pb.collection("agent_skill_visibility").delete(record.id);
      else {
        wantedSkill.delete(record.skill_name);
        if (!record.enabled) await pb.collection("agent_skill_visibility").update(record.id, { enabled: true });
      }
    }
    for (const skillName of wantedSkill) {
      await pb.collection("agent_skill_visibility").create({
        agent_id: agent.id,
        skill_name: skillName,
        enabled: true,
      });
    }
    return { ok: true };
  },

  // ---- tools (built-in tool catalog) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: async (): Promise<MCPServer[]> => {
    const [records, cache] = await Promise.all([
      pb.collection("mcp_servers").getFullList<PBRecord>(),
      pb.collection("mcp_tools_cache").getFullList<PBRecord>({ fields: "server_id,tool_name" }),
    ]);
    const toolsByServer = new Map<string, string[]>();
    for (const tool of cache) {
      const serverID = recordID(tool.server_id);
      toolsByServer.set(serverID, [...(toolsByServer.get(serverID) ?? []), String(tool.tool_name ?? "")]);
    }
    return records.map((record) => mapMCPServer(record, toolsByServer.get(record.id) ?? []));
  },
  saveMcpServer: async (server: Partial<MCPServer>) => {
    const body: Record<string, unknown> = {};
    for (const key of ["name", "transport", "command", "args", "url", "enabled", "insecure"] as const) {
      if (server[key] !== undefined) body[key] = server[key];
    }
    if (server.env !== undefined) body.env = server.env;
    if (server.id) {
      const record = await pb.collection("mcp_servers").update<PBRecord>(server.id, body);
      return { id: record.id };
    }
    const record = await pb.collection("mcp_servers").create<PBRecord>({
      name: server.name ?? "",
      transport: server.transport ?? "stdio",
      command: server.command ?? "",
      args: server.args ?? [],
      env: server.env ?? {},
      url: server.url ?? "",
      enabled: server.enabled ?? true,
      insecure: server.insecure ?? false,
      ...body,
    });
    return { id: record.id };
  },
  deleteMcpServer: async (id: string) => {
    const visibility = await pb.collection("agent_visibility").getFullList<PBRecord>({
      filter: pb.filter("resource_kind = 'mcp' && resource_id = {:id}", { id }),
      fields: "id",
    });
    for (const row of visibility) await pb.collection("agent_visibility").delete(row.id);
    await pb.collection("mcp_servers").delete(id);
    return { deleted: id };
  },
  mcpTools: async (id: string): Promise<MCPTool[]> => {
    const records = await pb.collection("mcp_tools_cache").getFullList<PBRecord>({
      filter: pb.filter("server_id = {:id}", { id }),
      sort: "tool_name",
    });
    return records.map((record) => ({
      name: String(record.tool_name ?? ""),
      description: String(record.description ?? ""),
    }));
  },
  refreshMcpServer: (id: string) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- Asset sync (ScopeSentry data source) ----
  ssStatus: () =>
    get<{ exists: boolean; configured: boolean; enabled: boolean; reachable: boolean; url?: string; tools: string[] }>(
      "/sync/scopesentry/status",
    ),
  ssDatasource: (body: { url?: string; api_key?: string }) =>
    post<{ id: string; enabled: boolean }>("/sync/scopesentry/datasource", body),
  ssProjects: (page = 1, size = 50, search = "") =>
    get<{ projects: SSProject[]; tag: Record<string, number> }>(
      `/sync/scopesentry/projects?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ projects: arr(r.projects), tag: r.tag ?? {} })),
  ssTasks: (page = 1, size = 50, search = "") =>
    get<{ tasks: SSTask[] }>(
      `/sync/scopesentry/tasks?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => arr(r.tasks)),
  ssSync: (body: {
    dimension: "project" | "task";
    targets: string[];
    asset_types: string[];
    create_company?: boolean;
    page_size?: number;
  }) =>
    post<{
      synced: Record<string, number>;
      companies: string[] | null;
      warnings: string[] | null;
      errors: string[] | null;
    }>("/sync/scopesentry/sync", body),

  // ---- skills (file system) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `Upload failed (${r.status})`);
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ----
  resourceVisibility: async (kind: string, id: string) => {
    const records = await pb.collection("agent_visibility").getFullList<PBRecord>({
      filter: pb.filter("resource_kind = {:kind} && resource_id = {:id} && enabled = true", { kind, id }),
    });
    return records.map((record) => recordID(record.agent_id)).filter(Boolean);
  },
  toggleVisibility: async (agentId: string, kind: string, resourceId: string, visible: boolean) => {
    const existing = await findVisibilityRow("agent_visibility", {
      agent_id: agentId,
      resource_kind: kind,
      resource_id: resourceId,
    });
    if (!visible) {
      if (existing) await pb.collection("agent_visibility").delete(existing.id);
    } else if (existing) {
      await pb.collection("agent_visibility").update(existing.id, { enabled: true });
    } else {
      await pb.collection("agent_visibility").create({
        agent_id: agentId,
        resource_kind: kind,
        resource_id: resourceId,
        mcp_tool_name: "",
        enabled: true,
      });
    }
    return { ok: true };
  },
  skillVisibility: async (name: string) => {
    const records = await pb.collection("agent_skill_visibility").getFullList<PBRecord>({
      filter: pb.filter("skill_name = {:name} && enabled = true", { name }),
    });
    return records.map((record) => recordID(record.agent_id)).filter(Boolean);
  },
  toggleSkillVisibility: async (agentId: string, skillName: string, visible: boolean) => {
    const existing = await findVisibilityRow("agent_skill_visibility", {
      agent_id: agentId,
      skill_name: skillName,
    });
    if (existing) await pb.collection("agent_skill_visibility").update(existing.id, { enabled: visible });
    else {
      await pb.collection("agent_skill_visibility").create({
        agent_id: agentId,
        skill_name: skillName,
        enabled: visible,
      });
    }
    return { ok: true };
  },

  // ---- intercept rules ----
  interceptRules: async (): Promise<InterceptRule[]> => {
    const records = await pb.collection("intercept_rules").getFullList<PBRecord>({ sort: "-priority" });
    return records.map(mapInterceptRule);
  },
  createInterceptRule: async (
    rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">,
  ): Promise<InterceptRule> => {
    const record = await pb.collection("intercept_rules").create<PBRecord>(rule);
    return mapInterceptRule(record);
  },
  updateInterceptRule: async (
    id: string,
    rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">,
  ): Promise<InterceptRule> => {
    const record = await pb.collection("intercept_rules").update<PBRecord>(id, rule);
    return mapInterceptRule(record);
  },
  deleteInterceptRule: async (id: string) => {
    await pb.collection("intercept_rules").delete(id);
    return { deleted: 1 };
  },
  toggleInterceptRule: async (id: string, enabled: boolean) => {
    await pb.collection("intercept_rules").update(id, { enabled });
    return { ok: true, enabled };
  },

  // ---- asset intercept rules ----
  assetInterceptRules: async (): Promise<AssetInterceptRule[]> => {
    const records = await pb.collection("asset_intercept_rules").getFullList<PBRecord>({ sort: "created" });
    return records.map(mapAssetInterceptRule);
  },
  createAssetInterceptRule: async (
    rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">,
  ): Promise<AssetInterceptRule> => {
    const record = await pb.collection("asset_intercept_rules").create<PBRecord>(rule);
    return mapAssetInterceptRule(record);
  },
  updateAssetInterceptRule: async (
    id: string,
    rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">,
  ): Promise<AssetInterceptRule> => {
    const record = await pb.collection("asset_intercept_rules").update<PBRecord>(id, rule);
    return mapAssetInterceptRule(record);
  },
  deleteAssetInterceptRule: async (id: string) => {
    await pb.collection("asset_intercept_rules").delete(id);
    return { deleted: 1 };
  },
  toggleAssetInterceptRule: async (id: string, enabled: boolean) => {
    await pb.collection("asset_intercept_rules").update(id, { enabled });
    return { ok: true, enabled };
  },

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: string) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: string, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: string, conversationId?: string) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: string) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: string) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: string | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: string, input: { title?: string; pinned?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: string, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: string, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: string, llm_profile_id: string | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: string) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: string[]) =>
    post<{ items: { id: string; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  conversationMessages: (id: string, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  conversationHistory: (id: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: string, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: string, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: string) => post<{ status: string }>(`/conversations/${id}/stop`, {}),

  // ---- chat bridges (Telegram, PocketBase collection) ----
  chatBridges: async (): Promise<ChatBridge[]> => {
    const records = await pb.collection("chat_bridges").getFullList<PBRecord>({ sort: "created" });
    return records.map(mapChatBridge);
  },
  createChatBridge: async (payload: {
    name: string;
    enabled: boolean;
    botToken: string;
    allowed_chat_ids: string[];
    allowed_user_ids: string[];
    share_text: boolean;
  }) => {
    const record = await pb.collection("chat_bridges").create<PBRecord>({
      kind: "telegram",
      name: payload.name,
      enabled: payload.enabled,
      bot_token_enc: payload.botToken,
      allowed_chat_ids: payload.allowed_chat_ids,
      allowed_user_ids: payload.allowed_user_ids,
      share_text: payload.share_text,
    });
    return mapChatBridge(record);
  },
  updateChatBridge: async (
    id: string,
    payload: Partial<{
      name: string;
      enabled: boolean;
      botToken: string;
      allowed_chat_ids: string[];
      allowed_user_ids: string[];
      share_text: boolean;
    }>,
  ) => {
    const body: Record<string, unknown> = {};
    if (payload.name !== undefined) body.name = payload.name;
    if (payload.enabled !== undefined) body.enabled = payload.enabled;
    if (payload.botToken?.trim()) body.bot_token_enc = payload.botToken.trim();
    if (payload.allowed_chat_ids !== undefined) body.allowed_chat_ids = payload.allowed_chat_ids;
    if (payload.allowed_user_ids !== undefined) body.allowed_user_ids = payload.allowed_user_ids;
    if (payload.share_text !== undefined) body.share_text = payload.share_text;
    const record = await pb.collection("chat_bridges").update<PBRecord>(id, body);
    return mapChatBridge(record);
  },
  deleteChatBridge: async (id: string) => {
    await pb.collection("chat_bridges").delete(id);
    return { ok: true };
  },

  // ---- One-click update ----
  checkUpdate: (force = false) => get<UpdateCheck>(`/update/check${force ? "?force=1" : ""}`),
  applyUpdate: () => post<{ ok: boolean; target: string }>(`/update/apply`),
  rollbackUpdate: () => post<{ ok: boolean }>(`/update/rollback`),
};

async function findVisibilityRow(collection: string, fields: Record<string, string>): Promise<PBRecord | null> {
  const clauses = Object.entries(fields).map(([key, value]) => `${key} = "${value.replaceAll('"', '\\"')}"`);
  const rows = await pb
    .collection(collection)
    .getFullList<PBRecord>({ filter: clauses.join(" && "), fields: "id,enabled" });
  return rows[0] ?? null;
}

export type TaskRealtimeKind = "task" | "findings" | "nodes";

export async function watchTaskRecords(
  taskId: string,
  onChange: (kind: TaskRealtimeKind) => void,
): Promise<() => void> {
  const task = await pb.collection("tasks").getOne<PBRecord>(taskId);
  const explorationID = recordID(task.exploration_id);
  const cleanup: Array<() => void | Promise<void>> = [];
  let connected = false;
  const safeSubscribe = async (
    collection: string,
    topic: string,
    callback: (data: unknown) => void,
    filter?: string,
  ) => {
    try {
      const unsubscribe = await pb.collection(collection).subscribe(topic, callback, filter ? { filter } : undefined);
      cleanup.push(unsubscribe);
    } catch {
      // Realtime is best-effort; polling/reload keeps the page usable without it.
    }
  };
  await safeSubscribe("tasks", taskId, () => onChange("task"));
  if (explorationID) {
    const filter = pb.filter("exploration_id = {:exp}", { exp: explorationID });
    await safeSubscribe("exploration_nodes", "*", () => onChange("nodes"), filter);
    await safeSubscribe("exploration_edges", "*", () => onChange("nodes"), filter);
  }
  await safeSubscribe("findings", "*", () => onChange("findings"), pb.filter("task_id = {:task}", { task: taskId }));
  try {
    const unsubscribe = await pb.realtime.subscribe("PB_CONNECT", () => {
      if (!connected) {
        connected = true;
        return;
      }
      onChange("task");
      onChange("nodes");
      onChange("findings");
    });
    cleanup.push(unsubscribe);
  } catch {
    // Ignore connect-listener failures.
  }
  return () => {
    for (const stop of cleanup) void stop();
  };
}

export async function watchTaskActivity(
  taskId: string,
  initialSeq: number,
  onRecords: (records: Activity[]) => void,
  onStatus?: (live: boolean) => void,
): Promise<() => void> {
  const task = await pb.collection("tasks").getOne<PBRecord>(taskId);
  const explorationID = recordID(task.exploration_id);
  let lastSeq = initialSeq;
  let connected = false;
  const emit = (records: PBRecord[]) => {
    const mapped = records
      .map(mapActivityRecord)
      .filter((activity) => activity.seq > 0)
      .sort((left, right) => left.seq - right.seq);
    if (mapped.length === 0) return;
    lastSeq = Math.max(lastSeq, mapped[mapped.length - 1].seq);
    onRecords(mapped);
  };
  const fetchSince = async () => {
    if (!explorationID) return;
    const rows = await pb.collection("activity").getFullList<PBRecord>({
      filter: pb.filter("exploration_id = {:exp} && seq > {:seq}", { exp: explorationID, seq: lastSeq }),
      sort: "seq",
      batch: 500,
    });
    emit(rows);
  };
  let unsubscribeActivity: (() => void) | undefined;
  if (explorationID) {
    unsubscribeActivity = await pb.collection("activity").subscribe(
      "*",
      (event: unknown) => {
        const record = (event as { record?: PBRecord })?.record;
        if (record) emit([record]);
      },
      { filter: pb.filter("exploration_id = {:exp}", { exp: explorationID }) },
    );
  }
  const unsubscribeConnect = await pb.realtime
    .subscribe("PB_CONNECT", () => {
      if (!connected) {
        connected = true;
        return;
      }
      void fetchSince().catch(() => undefined);
    })
    .catch(() => () => undefined);
  onStatus?.(true);
  try {
    await fetchSince();
  } catch {
    // History reload remains the fallback when the catch-up query fails.
  }
  return () => {
    void unsubscribeActivity?.();
    void unsubscribeConnect();
    onStatus?.(false);
  };
}
