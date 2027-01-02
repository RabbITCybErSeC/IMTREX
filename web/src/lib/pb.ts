import PocketBase, { type RecordModel } from "pocketbase";

import * as mockData from "@/lib/mock/data";
import { MOCK } from "@/lib/mock/enabled";

export const PB_URL = process.env.NEXT_PUBLIC_PB_URL || "/pb";

export const pb = new PocketBase(PB_URL);
pb.autoCancellation(false);

type MockRecord = { id: string; [key: string]: unknown };
type MockRealtimeListener = (data: { action: string; record: MockRecord }) => void;

const mockStore = new Map<string, MockRecord[]>();
const mockRealtimeListeners = new Map<string, Set<MockRealtimeListener>>();
let mockIDCounter = 0;

function mockID(): string {
  mockIDCounter += 1;
  return `mock${mockIDCounter.toString(36).padStart(11, "0")}`.slice(0, 15).padEnd(15, "0");
}

function mockTimestamp(): string {
  return new Date().toISOString().replace("T", " ");
}

function mockRecord(record: Record<string, unknown>): MockRecord {
  const id = typeof record.id === "string" && record.id ? record.id : mockID();
  const now = mockTimestamp();
  return { created: now, updated: now, ...record, id } as MockRecord;
}

function base64Url(value: string): string {
  return btoa(value).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function mockAuthPayload(username: string): { token: string; record: Record<string, unknown> } {
  const record = {
    id: "mockuser00000001",
    collectionId: "pbc_3142635823",
    collectionName: "users",
    username,
    email: "",
    verified: true,
  };
  const header = base64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64Url(
    JSON.stringify({
      id: record.id,
      sub: username,
      type: "auth",
      collectionId: record.collectionId,
      exp: Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60,
    }),
  );
  return { token: `${header}.${payload}.mock`, record };
}

function seedMockStore(): void {
  if (mockStore.size > 0) return;
  const data = mockData;
  mockStore.set(
    "task_categories",
    data.taskCategories.map((category) =>
      mockRecord({
        id: category.id,
        name: category.name,
        nkey: category.name.trim().toLowerCase(),
        created: category.created_at,
        updated: category.updated_at,
      }),
    ),
  );
  mockStore.set(
    "task_templates",
    data.taskTemplates.map((template) =>
      mockRecord({
        id: template.id,
        name: template.name,
        nkey: template.name.trim().toLowerCase(),
        description: template.description,
        goal: template.goal,
        category_id: template.category_id ?? "",
        intercept_rules: template.intercept_rules ?? [],
        created: template.created_at,
        updated: template.updated_at,
      }),
    ),
  );
  mockStore.set(
    "companies",
    data.companies.map((company) =>
      mockRecord({
        id: company.id,
        name: company.name,
        nkey: company.name.trim().toLowerCase(),
        logo: company.logo ?? "",
      }),
    ),
  );
  const scopes: MockRecord[] = [];
  for (const company of data.companies) {
    for (const rule of company.scope ?? []) {
      scopes.push(
        mockRecord({
          id: rule.id,
          company_id: company.id,
          kind: rule.kind,
          domain: rule.domain ?? "",
          net: rule.net ?? "",
          value: rule.value ?? "",
          raw: rule.raw,
          reason: rule.reason ?? "",
        }),
      );
    }
  }
  mockStore.set("company_scope", scopes);
  mockStore.set(
    "assets",
    data.assets.map((asset) =>
      mockRecord({
        id: asset.id,
        type: asset.type,
        company_id: asset.company_id ?? "",
        task_ids: asset.task_ids,
      }),
    ),
  );
  mockStore.set(
    "llm_profiles",
    data.llmProfiles.map((profile) =>
      mockRecord({
        id: profile.id,
        name: profile.name,
        format: profile.format,
        base_url: profile.base_url ?? "",
        model: profile.model,
        proxy_masked: profile.proxy ?? "",
        api_key_hint: profile.api_key_hint ?? "",
        api_key_set: Boolean(profile.api_key_hint),
        rate_per_second: profile.rate_per_second,
        rate_per_minute: profile.rate_per_minute,
        context_window_k: profile.context_window_k ?? 0,
        thinking_type: profile.thinking_type ?? "",
        reasoning_effort: profile.reasoning_effort ?? "",
        is_default: profile.is_default,
        priority: profile.priority ?? 0,
        pool_exclude: profile.pool_exclude ?? false,
        streaming: profile.streaming ?? true,
        max_tokens: profile.max_tokens ?? 0,
        max_tokens_field: profile.max_tokens_field ?? "",
        session_header_key: profile.session_header_key ?? "",
        retry_connect_attempts: profile.retry?.connect.attempts ?? 0,
        retry_connect_interval_ms: profile.retry?.connect.interval_ms ?? 0,
        retry_empty_attempts: profile.retry?.empty.attempts ?? 0,
        retry_empty_interval_ms: profile.retry?.empty.interval_ms ?? 0,
        retry_stream_attempts: profile.retry?.stream.attempts ?? 0,
        retry_stream_interval_ms: profile.retry?.stream.interval_ms ?? 0,
      }),
    ),
  );
  mockStore.set(
    "agents",
    data.agents.map((agent) =>
      mockRecord({
        id: agent.id,
        key: agent.key,
        name: agent.name,
        description: agent.description ?? "",
        role: agent.role,
        builtin: agent.builtin,
        enabled: agent.enabled,
        llm_profile_id: agent.llm_profile_id == null ? "" : String(agent.llm_profile_id),
        max_turns: agent.max_turns ?? 0,
        run_seconds: agent.run_seconds ?? 0,
        web_search: agent.web_search ?? false,
        interactive_shell: agent.interactive_shell ?? false,
        trigger_run_mode: agent.trigger_run_mode ?? "serial",
        trigger_merge_mode: agent.trigger_merge_mode ?? "all",
        trigger_max_parallel: agent.trigger_max_parallel ?? 5,
      }),
    ),
  );
  mockStore.set(
    "agent_prompts",
    data.agents.map((agent) => {
      const detail = data.agentDetail(agent.key);
      return mockRecord({
        agent_id: agent.id,
        version: 1,
        template_text: detail.prompt ?? "",
        note: "mock",
        updated_by: "system",
      });
    }),
  );
  mockStore.set(
    "agent_prompt_vars",
    data.agents.flatMap((agent) =>
      (data.agentDetail(agent.key).variables ?? []).map((variable) =>
        mockRecord({
          agent_id: agent.id,
          var_name: variable.name,
          description: variable.description,
          example: variable.example,
          source: variable.source,
        }),
      ),
    ),
  );
  mockStore.set(
    "mcp_servers",
    data.mcpServers.map((server) =>
      mockRecord({
        id: server.id,
        name: server.name,
        transport: server.transport,
        command: server.command ?? "",
        args: server.args ?? [],
        env: server.env ?? {},
        env_masked: server.env ?? {},
        url: server.url ?? "",
        enabled: server.enabled,
        insecure: server.insecure ?? false,
      }),
    ),
  );
  mockStore.set(
    "mcp_tools_cache",
    Object.entries(data.mcpToolsById).flatMap(([serverID, tools]) =>
      tools.map((tool) =>
        mockRecord({
          server_id: serverID,
          tool_name: tool.name,
          description: tool.description,
        }),
      ),
    ),
  );
  mockStore.set(
    "intercept_rules",
    data.interceptRules.map((rule) =>
      mockRecord({
        id: rule.id,
        name: rule.name,
        enabled: rule.enabled,
        priority: rule.priority,
        match_target: rule.match_target,
        match_type: rule.match_type,
        pattern: rule.pattern,
        action: rule.action,
        message: rule.message,
        timeout_enabled: rule.timeout_enabled,
        timeout_seconds: rule.timeout_seconds,
        timeout_action: rule.timeout_action,
        created: rule.created_at,
        updated: rule.updated_at,
      }),
    ),
  );
  mockStore.set("asset_intercept_rules", []);
  mockStore.set("task_intercept_rules", []);
  mockStore.set("task_constraints", []);
  mockStore.set("task_credentials", []);
  mockStore.set("notification_channels", []);
  mockStore.set("chat_bridges", []);
  mockStore.set("agent_visibility", []);
  mockStore.set("agent_skill_visibility", []);
  mockStore.set("agent_triggers", []);
  mockStore.set(
    "tasks",
    data.tasks.map((task) =>
      mockRecord({
        id: task.id,
        name: task.name ?? "",
        description: task.description,
        goal: task.goal,
        status: task.status,
        category_id: task.category_id ?? "",
        exploration_id: `exp${task.id}`.slice(0, 15),
      }),
    ),
  );
}

function recordsFor(collection: string): MockRecord[] {
  seedMockStore();
  let records = mockStore.get(collection);
  if (!records) {
    records = [];
    mockStore.set(collection, records);
  }
  return records;
}

function parseFilterValue(raw: string): string | number | boolean {
  if (raw === "true") return true;
  if (raw === "false") return false;
  if (raw.startsWith('"')) return JSON.parse(raw) as string;
  if (raw.startsWith("'")) return raw.slice(1, -1);
  return Number(raw);
}

function matchesFilter(record: MockRecord, filter: string): boolean {
  if (!filter.trim()) return true;
  return filter.split("&&").every((clause) => {
    const match = clause.trim().match(/^([a-zA-Z0-9_]+)\s*(>=|<=|!=|=|>|<)\s*(.+)$/);
    if (!match) return true;
    const [, field, operator, raw] = match;
    const expected = parseFilterValue(raw.trim());
    const actual = record[field];
    if (operator === "=") return String(actual ?? "") === String(expected);
    if (operator === "!=") return String(actual ?? "") !== String(expected);
    const left = Number(actual ?? 0);
    const right = Number(expected);
    if (operator === ">") return left > right;
    if (operator === "<") return left < right;
    if (operator === ">=") return left >= right;
    return left <= right;
  });
}

function emitMockRealtime(collection: string, action: string, record: MockRecord): void {
  for (const [topic, listeners] of mockRealtimeListeners) {
    if (!topic.startsWith(`${collection}/`)) continue;
    for (const listener of listeners) listener({ action, record });
  }
}

function mockJSONResponse(status: number, body: unknown): Response {
  return new Response(body === undefined ? "" : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function mockFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, "http://mock");
  const path = url.pathname.replace(/^\/pb(?=\/)/, "");
  const method = (init?.method ?? "GET").toUpperCase();
  const body = typeof init?.body === "string" && init.body ? (JSON.parse(init.body) as Record<string, unknown>) : {};
  const authMatch = path.match(/^\/api\/collections\/users\/(auth-with-password|auth-refresh)$/);
  if (authMatch && method === "POST") {
    const identity = typeof body.identity === "string" && body.identity ? body.identity : "IMTREX";
    return mockJSONResponse(200, mockAuthPayload(identity));
  }
  const match = path.match(/^\/api\/collections\/([^/]+)\/records(?:\/([^/]+))?$/);
  if (!match) return mockJSONResponse(404, { status: 404, message: "Not found", data: {} });
  const collection = decodeURIComponent(match[1]);
  const recordID = match[2] ? decodeURIComponent(match[2]) : "";
  const records = recordsFor(collection);
  if (method === "GET" && !recordID) {
    const filter = url.searchParams.get("filter") ?? "";
    const sort = url.searchParams.get("sort") ?? "";
    const page = Math.max(1, Number(url.searchParams.get("page") ?? 1));
    const perPage = Math.max(1, Number(url.searchParams.get("perPage") ?? 50));
    let items = records.filter((record) => matchesFilter(record, filter));
    if (sort) {
      const descending = sort.startsWith("-");
      const field = descending ? sort.slice(1) : sort;
      items = [...items].sort((left, right) => {
        const a = String(left[field] ?? "");
        const b = String(right[field] ?? "");
        return descending ? b.localeCompare(a) : a.localeCompare(b);
      });
    }
    const totalItems = items.length;
    const totalPages = Math.max(1, Math.ceil(totalItems / perPage));
    return mockJSONResponse(200, {
      page,
      perPage,
      totalItems,
      totalPages,
      items: items.slice((page - 1) * perPage, page * perPage),
    });
  }
  if (method === "GET") {
    const record = records.find((item) => item.id === recordID);
    if (!record) return mockJSONResponse(404, { status: 404, message: "Not found", data: {} });
    return mockJSONResponse(200, record);
  }
  if (method === "POST") {
    const record = mockRecord(body);
    records.push(record);
    emitMockRealtime(collection, "create", record);
    return mockJSONResponse(200, record);
  }
  if (method === "PATCH") {
    const index = records.findIndex((item) => item.id === recordID);
    if (index < 0) return mockJSONResponse(404, { status: 404, message: "Not found", data: {} });
    const updated = { ...records[index], ...body, updated: mockTimestamp() };
    records[index] = updated;
    emitMockRealtime(collection, "update", updated);
    return mockJSONResponse(200, updated);
  }
  if (method === "DELETE") {
    const index = records.findIndex((item) => item.id === recordID);
    if (index >= 0) {
      const [removed] = records.splice(index, 1);
      emitMockRealtime(collection, "delete", removed);
    }
    return new Response(null, { status: 204 });
  }
  return mockJSONResponse(405, { status: 405, message: "Method not allowed", data: {} });
}

if (MOCK) {
  pb.beforeSend = (url, options) => ({
    url,
    options: { ...options, fetch: mockFetch },
  });
  pb.realtime.subscribe = async (topic, callback) => {
    const listener = callback as unknown as MockRealtimeListener;
    const listeners = mockRealtimeListeners.get(topic) ?? new Set<MockRealtimeListener>();
    listeners.add(listener);
    mockRealtimeListeners.set(topic, listeners);
    if (topic === "PB_CONNECT") {
      queueMicrotask(() => callback({ clientId: "mock-client" }));
    }
    return async () => {
      listeners.delete(listener);
      if (listeners.size === 0) mockRealtimeListeners.delete(topic);
    };
  };
  pb.realtime.unsubscribe = async (topic) => {
    if (!topic) {
      mockRealtimeListeners.clear();
      return;
    }
    for (const key of [...mockRealtimeListeners.keys()]) {
      if (key.startsWith(topic)) mockRealtimeListeners.delete(key);
    }
  };
  pb.realtime.unsubscribeByPrefix = async (prefix) => {
    for (const key of [...mockRealtimeListeners.keys()]) {
      if (key.startsWith(prefix)) mockRealtimeListeners.delete(key);
    }
  };
}

export function recordDate(value: unknown): string {
  if (typeof value !== "string" || !value) return "";
  return value.includes(" ") ? value.replace(" ", "T") : value;
}

export function recordID(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number") return String(value);
  return "";
}

export function isPBRecord(value: unknown): value is RecordModel {
  return typeof value === "object" && value !== null && "id" in value;
}
