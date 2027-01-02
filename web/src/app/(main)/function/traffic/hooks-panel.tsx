"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  Code2Icon,
  HistoryIcon,
  Loader2Icon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { http } from "@/lib/api";

type HookPhase = "request" | "response";

interface TrafficHook {
  id: string;
  name: string;
  description?: string;
  phase: HookPhase;
  enabled: boolean;
  source: string;
  version: number;
  created_at: string;
  updated_at: string;
}

interface TrafficHookVersion {
  id: string;
  hook_id: string;
  version: number;
  source: string;
  note?: string;
  created_at: string;
}

interface TrafficHookChange {
  path: string;
  before: unknown;
  after: unknown;
}

interface TrafficHookTraceLine {
  line: number;
  statement: string;
  steps?: number;
  detail?: string;
}

interface TrafficHookDryRunResult {
  hook_id: string;
  hook_version: number;
  phase: string;
  feature_enabled: boolean;
  input: unknown;
  output: unknown;
  mutated_output: unknown;
  changed_fields?: TrafficHookChange[];
  trace?: TrafficHookTraceLine[];
  steps: number;
  memory_bytes: number;
  duration_ms: number;
  error?: string;
  failed_open?: boolean;
  skipped_reason?: string;
}

interface TrafficHookListResponse {
  hooks?: TrafficHook[];
  total?: number;
  enabled?: number;
  feature_enabled?: boolean;
  max_hooks?: number;
  max_enabled?: number;
}

interface TrafficHookVersionsResponse {
  hook_id?: number;
  versions?: TrafficHookVersion[];
  total?: number;
}

const HOOK_TEMPLATE = `package hooks

import "strings"

func apply(ctx HookContext) HookContext {
\tif strings.Contains(ctx.Response.Body, "old") {
\t\tctx.Response.Body = strings.ReplaceAll(ctx.Response.Body, "old", "new")
\t\tctx.Response.Headers["X-Hook"] = "applied"
\t}
\treturn ctx
}
`;

function hookDateLabel(value?: string) {
  if (!value) return "";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString("en-US", {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function textValue(value: unknown) {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function parseHeaders(raw: string): Record<string, string> {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  const parsed: unknown = JSON.parse(trimmed);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Headers must be a JSON object");
  }
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(parsed as Record<string, unknown>)) {
    headers[name] = typeof value === "string" ? value : String(value);
  }
  return headers;
}

interface HookEditorState {
  id: string | null;
  name: string;
  description: string;
  phase: HookPhase;
  source: string;
}

function emptyEditor(): HookEditorState {
  return { id: null, name: "", description: "", phase: "response", source: HOOK_TEMPLATE };
}

export function TrafficHooksPanel() {
  const [hooks, setHooks] = React.useState<TrafficHook[]>([]);
  const [featureEnabled, setFeatureEnabled] = React.useState(false);
  const [maxEnabled, setMaxEnabled] = React.useState<number | undefined>(undefined);
  const [loading, setLoading] = React.useState(true);
  const [_reloadTick, setReloadTick] = React.useState(0);

  const [editorOpen, setEditorOpen] = React.useState(false);
  const [editor, setEditor] = React.useState<HookEditorState>(emptyEditor);
  const [saving, setSaving] = React.useState(false);

  const [deleteTarget, setDeleteTarget] = React.useState<TrafficHook | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [togglingId, setTogglingId] = React.useState<string | null>(null);

  const [historyHook, setHistoryHook] = React.useState<TrafficHook | null>(null);
  const [versions, setVersions] = React.useState<TrafficHookVersion[]>([]);
  const [historyLoading, setHistoryLoading] = React.useState(false);
  const [rollingBackVersion, setRollingBackVersion] = React.useState<number | null>(null);

  const [dryRunHook, setDryRunHook] = React.useState<TrafficHook | null>(null);
  const [exchangeId, setExchangeId] = React.useState("");
  const [requestMethod, setRequestMethod] = React.useState("GET");
  const [requestURL, setRequestURL] = React.useState("https://example.com/");
  const [requestHeaders, setRequestHeaders] = React.useState('{"Accept":"text/plain"}');
  const [requestBody, setRequestBody] = React.useState("");
  const [responseStatus, setResponseStatus] = React.useState("200");
  const [responseHeaders, setResponseHeaders] = React.useState('{"Content-Type":"text/plain"}');
  const [responseBody, setResponseBody] = React.useState("old-body");
  const [runningDryRun, setRunningDryRun] = React.useState(false);
  const [dryRunResult, setDryRunResult] = React.useState<TrafficHookDryRunResult | null>(null);
  const [dryRunError, setDryRunError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    http<TrafficHookListResponse>("/traffic/hooks")
      .then((response) => {
        if (!alive) return;
        setHooks(response.hooks ?? []);
        setFeatureEnabled(Boolean(response.feature_enabled));
        setMaxEnabled(response.max_enabled);
      })
      .catch((error) => {
        if (alive) toast.error(`Could not load hooks: ${(error as Error).message}`);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, []);

  const reloadHooks = () => setReloadTick((tick) => tick + 1);

  const openCreate = () => {
    setEditor(emptyEditor());
    setEditorOpen(true);
  };

  const openEdit = (hook: TrafficHook) => {
    setEditor({
      id: hook.id,
      name: hook.name,
      description: hook.description ?? "",
      phase: hook.phase,
      source: hook.source,
    });
    setEditorOpen(true);
  };

  const saveHook = () => {
    if (saving) return;
    setSaving(true);
    const payload = {
      name: editor.name,
      description: editor.description,
      phase: editor.phase,
      source: editor.source,
    };
    const request = editor.id
      ? http<TrafficHook>(`/traffic/hooks/${editor.id}`, { method: "PUT", body: JSON.stringify(payload) })
      : http<TrafficHook>("/traffic/hooks", { method: "POST", body: JSON.stringify(payload) });
    request
      .then((saved) => {
        toast.success(
          editor.id
            ? `Hook "${saved.name}" saved as version ${saved.version}`
            : `Hook "${saved.name}" created disabled`,
        );
        setEditorOpen(false);
        reloadHooks();
      })
      .catch((error) => toast.error(`Save failed: ${(error as Error).message}`))
      .finally(() => setSaving(false));
  };

  const toggleHook = (hook: TrafficHook, enabled: boolean) => {
    setTogglingId(hook.id);
    http<TrafficHook>(`/traffic/hooks/${hook.id}/toggle`, {
      method: "POST",
      body: JSON.stringify({ enabled }),
    })
      .then((saved) => {
        toast.success(`Hook "${saved.name}" ${saved.enabled ? "enabled" : "disabled"}`);
        reloadHooks();
      })
      .catch((error) => toast.error(`Toggle failed: ${(error as Error).message}`))
      .finally(() => setTogglingId(null));
  };

  const confirmDelete = () => {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    http<{ ok: boolean; deleted: number }>(`/traffic/hooks/${deleteTarget.id}`, { method: "DELETE" })
      .then(() => {
        toast.success(`Hook "${deleteTarget.name}" deleted`);
        setDeleteTarget(null);
        reloadHooks();
      })
      .catch((error) => toast.error(`Delete failed: ${(error as Error).message}`))
      .finally(() => setDeleting(false));
  };

  const loadVersions = React.useCallback((hook: TrafficHook) => {
    setHistoryHook(hook);
    setVersions([]);
    setHistoryLoading(true);
    http<TrafficHookVersionsResponse>(`/traffic/hooks/${hook.id}/versions`)
      .then((response) => setVersions(response.versions ?? []))
      .catch((error) => toast.error(`Could not load versions: ${(error as Error).message}`))
      .finally(() => setHistoryLoading(false));
  }, []);

  const rollbackVersion = (hook: TrafficHook, version: number) => {
    setRollingBackVersion(version);
    http<TrafficHook>(`/traffic/hooks/${hook.id}/rollback`, {
      method: "POST",
      body: JSON.stringify({ version }),
    })
      .then((restored) => {
        toast.success(`Restored version ${version} as version ${restored.version}`);
        reloadHooks();
        setHistoryHook(restored);
        setHistoryLoading(true);
        return http<TrafficHookVersionsResponse>(`/traffic/hooks/${hook.id}/versions`).then((response) => {
          setVersions(response.versions ?? []);
        });
      })
      .catch((error) => toast.error(`Rollback failed: ${(error as Error).message}`))
      .finally(() => {
        setRollingBackVersion(null);
        setHistoryLoading(false);
      });
  };

  const openDryRun = (hook: TrafficHook) => {
    setDryRunHook(hook);
    setDryRunResult(null);
    setDryRunError("");
  };

  const runDryRun = () => {
    if (!dryRunHook || runningDryRun) return;
    let payload: Record<string, unknown>;
    try {
      if (exchangeId.trim()) {
        payload = { exchange_id: exchangeId.trim() };
      } else {
        payload = {
          request: {
            method: requestMethod.trim() || "GET",
            url: requestURL.trim() || "https://example.com/",
            headers: parseHeaders(requestHeaders),
            body: requestBody,
          },
          response: {
            status: Number(responseStatus) || 200,
            headers: parseHeaders(responseHeaders),
            body: responseBody,
          },
        };
      }
    } catch (error) {
      toast.error(`Invalid synthetic request: ${(error as Error).message}`);
      return;
    }
    setRunningDryRun(true);
    setDryRunError("");
    http<TrafficHookDryRunResult>(`/traffic/hooks/${dryRunHook.id}/dry-run`, {
      method: "POST",
      body: JSON.stringify(payload),
    })
      .then((result) => {
        setDryRunResult(result);
        if (result.error) {
          toast.warning(`Dry-run failed open: ${result.error}`);
        } else if (result.skipped_reason) {
          toast.info(`Dry-run skipped: ${result.skipped_reason}`);
        } else {
          toast.success(`Dry-run finished with ${result.changed_fields?.length ?? 0} changed field(s)`);
        }
      })
      .catch((error) => {
        const message = (error as Error).message;
        setDryRunError(message);
        toast.error(`Dry-run failed: ${message}`);
      })
      .finally(() => setRunningDryRun(false));
  };

  const changedFields = dryRunResult?.changed_fields ?? [];
  const traceLines = dryRunResult?.trace ?? [];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="font-semibold text-lg tracking-tight">Tampering hooks</h2>
          <p className="text-muted-foreground text-sm">
            Constrained Go-subset hooks with hard step, time, and memory bounds. Hooks are stored encrypted and
            versioned; every newly created hook starts disabled.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={reloadHooks} disabled={loading}>
            <RefreshCwIcon className="size-3.5" />
            Refresh
          </Button>
          <Button size="sm" onClick={openCreate}>
            <PlusIcon className="size-3.5" />
            New hook
          </Button>
        </div>
      </div>

      {!featureEnabled ? (
        <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-700 text-xs dark:text-amber-300">
          <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
          <span>
            Live hook execution is off. Set <span className="font-mono">IMTREX_TRAFFIC_HOOKS=1</span> on the backend to
            enable hooks for captured traffic. Admin CRUD and dry-run remain available for testing.
          </span>
        </div>
      ) : null}

      <Card className="overflow-hidden py-0">
        <div className="overflow-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead className="w-28">Phase</TableHead>
                <TableHead className="w-24">Enabled</TableHead>
                <TableHead className="w-24">Version</TableHead>
                <TableHead className="w-40">Updated</TableHead>
                <TableHead className="w-[19rem] text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {hooks.map((hook) => (
                <TableRow key={hook.id}>
                  <TableCell>
                    <div className="font-medium">{hook.name}</div>
                    {hook.description ? (
                      <div className="max-w-96 truncate text-muted-foreground text-xs">{hook.description}</div>
                    ) : null}
                  </TableCell>
                  <TableCell>
                    <Badge variant="secondary" className="font-mono text-[10px]">
                      {hook.phase}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <Switch
                      aria-label={`Enable hook ${hook.name}`}
                      checked={hook.enabled}
                      disabled={togglingId === hook.id}
                      onCheckedChange={(checked) => toggleHook(hook, checked === true)}
                    />
                  </TableCell>
                  <TableCell className="font-mono text-xs">v{hook.version}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">{hookDateLabel(hook.updated_at)}</TableCell>
                  <TableCell>
                    <div className="flex flex-wrap justify-end gap-1">
                      <Button variant="ghost" size="sm" className="h-7 px-2" onClick={() => openEdit(hook)}>
                        <Code2Icon className="size-3.5" />
                        Edit
                      </Button>
                      <Button variant="ghost" size="sm" className="h-7 px-2" onClick={() => loadVersions(hook)}>
                        <HistoryIcon className="size-3.5" />
                        Versions
                      </Button>
                      <Button variant="ghost" size="sm" className="h-7 px-2" onClick={() => openDryRun(hook)}>
                        <PlayIcon className="size-3.5" />
                        Dry-run
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 px-2 text-destructive"
                        onClick={() => setDeleteTarget(hook)}
                      >
                        <Trash2Icon className="size-3.5" />
                        Delete
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
              {!loading && hooks.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground text-sm">
                    No tampering hooks configured yet. Create one to get started.
                  </TableCell>
                </TableRow>
              ) : null}
              {loading && hooks.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground text-sm">
                    <Loader2Icon className="mr-2 inline size-3.5 animate-spin" />
                    Loading hooks...
                  </TableCell>
                </TableRow>
              ) : null}
            </TableBody>
          </Table>
        </div>
      </Card>

      <div className="text-muted-foreground text-xs">
        {hooks.length} hook(s) configured, {hooks.filter((hook) => hook.enabled).length} enabled
        {maxEnabled ? ` (limit ${maxEnabled} enabled)` : ""}.
      </div>

      <Sheet open={editorOpen} onOpenChange={setEditorOpen}>
        <SheetContent className="w-full! gap-0 overflow-y-auto sm:w-[46rem]! sm:max-w-[46rem]!">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>{editor.id ? `Edit hook ${editor.id}` : "New tampering hook"}</SheetTitle>
            <SheetDescription>
              Write a constrained Go-subset package with an apply(ctx HookContext) HookContext function. Unsafe, os,
              net, exec, syscall, reflect, plugin, goroutines, channels, pointers, defer, closures, and global variables
              are rejected at compile time.
            </SheetDescription>
          </SheetHeader>
          <div className="space-y-4 p-5">
            <div className="grid gap-2">
              <Label htmlFor="hook-name">Name</Label>
              <Input
                id="hook-name"
                value={editor.name}
                onChange={(event) => setEditor((current) => ({ ...current, name: event.target.value }))}
                placeholder="Rewrite response token"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="hook-description">Description</Label>
              <Input
                id="hook-description"
                value={editor.description}
                onChange={(event) => setEditor((current) => ({ ...current, description: event.target.value }))}
                placeholder="Optional operator note"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="hook-phase">Phase</Label>
              <Select
                value={editor.phase}
                onValueChange={(value) =>
                  setEditor((current) => ({ ...current, phase: value === "request" ? "request" : "response" }))
                }
              >
                <SelectTrigger id="hook-phase" className="w-48">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="request">request</SelectItem>
                  <SelectItem value="response">response</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="hook-source">Source</Label>
              <Textarea
                id="hook-source"
                className="min-h-80 font-mono text-xs"
                spellCheck={false}
                value={editor.source}
                onChange={(event) => setEditor((current) => ({ ...current, source: event.target.value }))}
              />
            </div>
            {!editor.id ? (
              <p className="text-muted-foreground text-xs">
                New hooks are saved disabled; enable them explicitly after review.
              </p>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => setEditorOpen(false)} disabled={saving}>
                Cancel
              </Button>
              <Button onClick={saveHook} disabled={saving}>
                {saving ? <Loader2Icon className="size-3.5 animate-spin" /> : null}
                {editor.id ? "Save hook" : "Create hook"}
              </Button>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      <Sheet open={historyHook !== null} onOpenChange={(open) => !open && setHistoryHook(null)}>
        <SheetContent className="w-full! gap-0 overflow-y-auto sm:w-[42rem]! sm:max-w-[42rem]!">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>Version history{historyHook ? ` - ${historyHook.name}` : ""}</SheetTitle>
            <SheetDescription>
              Rollback copies the chosen source into a new version; older versions stay intact.
            </SheetDescription>
          </SheetHeader>
          <div className="space-y-3 p-5">
            {historyLoading ? (
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <Loader2Icon className="size-3.5 animate-spin" />
                Loading versions...
              </div>
            ) : null}
            {!historyLoading && versions.length === 0 ? (
              <p className="text-muted-foreground text-xs">No versions recorded.</p>
            ) : null}
            {versions.map((version) => (
              <div key={version.id} className="rounded-md border p-3">
                <div className="mb-2 flex flex-wrap items-center gap-2">
                  <Badge variant="secondary" className="font-mono">
                    v{version.version}
                  </Badge>
                  {historyHook && version.version === historyHook.version ? (
                    <Badge variant="outline" className="font-mono text-[10px]">
                      current
                    </Badge>
                  ) : null}
                  {version.note ? <span className="text-muted-foreground text-xs">{version.note}</span> : null}
                  <span className="ml-auto text-muted-foreground text-xs">{hookDateLabel(version.created_at)}</span>
                  {historyHook && version.version !== historyHook.version ? (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 px-2"
                      disabled={rollingBackVersion !== null}
                      onClick={() => rollbackVersion(historyHook, version.version)}
                    >
                      {rollingBackVersion === version.version ? (
                        <Loader2Icon className="size-3.5 animate-spin" />
                      ) : (
                        <HistoryIcon className="size-3.5" />
                      )}
                      Rollback
                    </Button>
                  ) : null}
                </div>
                <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 font-mono text-[11px]">
                  {version.source}
                </pre>
              </div>
            ))}
          </div>
        </SheetContent>
      </Sheet>

      <Sheet
        open={dryRunHook !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDryRunHook(null);
            setDryRunResult(null);
            setDryRunError("");
          }
        }}
      >
        <SheetContent className="w-full! gap-0 overflow-y-auto sm:w-[52rem]! sm:max-w-[52rem]!">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle>Dry-run{dryRunHook ? ` - ${dryRunHook.name}` : ""}</SheetTitle>
            <SheetDescription>
              Run this hook against a captured exchange ID or a synthetic request/response. Output, changed fields, and
              per-line trace are shown as plain text with sensitive fields HMAC-masked.
            </SheetDescription>
          </SheetHeader>
          <div className="space-y-4 p-5">
            <div className="grid gap-2">
              <Label htmlFor="dry-run-exchange">Captured exchange ID</Label>
              <Input
                id="dry-run-exchange"
                value={exchangeId}
                onChange={(event) => setExchangeId(event.target.value)}
                placeholder="Leave empty to use synthetic request/response"
                className="font-mono text-xs"
              />
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-3 rounded-md border p-3">
                <div className="font-medium text-sm">Synthetic request</div>
                <div className="grid gap-1">
                  <Label htmlFor="dry-run-method">Method</Label>
                  <Input
                    id="dry-run-method"
                    value={requestMethod}
                    onChange={(event) => setRequestMethod(event.target.value)}
                  />
                </div>
                <div className="grid gap-1">
                  <Label htmlFor="dry-run-url">URL</Label>
                  <Input id="dry-run-url" value={requestURL} onChange={(event) => setRequestURL(event.target.value)} />
                </div>
                <div className="grid gap-1">
                  <Label htmlFor="dry-run-req-headers">Headers JSON</Label>
                  <Textarea
                    id="dry-run-req-headers"
                    className="font-mono text-xs"
                    rows={3}
                    value={requestHeaders}
                    onChange={(event) => setRequestHeaders(event.target.value)}
                  />
                </div>
                <div className="grid gap-1">
                  <Label htmlFor="dry-run-req-body">Body</Label>
                  <Textarea
                    id="dry-run-req-body"
                    className="font-mono text-xs"
                    rows={4}
                    value={requestBody}
                    onChange={(event) => setRequestBody(event.target.value)}
                  />
                </div>
              </div>
              <div className="space-y-3 rounded-md border p-3">
                <div className="font-medium text-sm">Synthetic response</div>
                <div className="grid gap-1">
                  <Label htmlFor="dry-run-status">Status</Label>
                  <Input
                    id="dry-run-status"
                    value={responseStatus}
                    onChange={(event) => setResponseStatus(event.target.value)}
                  />
                </div>
                <div className="grid gap-1">
                  <Label htmlFor="dry-run-resp-headers">Headers JSON</Label>
                  <Textarea
                    id="dry-run-resp-headers"
                    className="font-mono text-xs"
                    rows={3}
                    value={responseHeaders}
                    onChange={(event) => setResponseHeaders(event.target.value)}
                  />
                </div>
                <div className="grid gap-1">
                  <Label htmlFor="dry-run-resp-body">Body</Label>
                  <Textarea
                    id="dry-run-resp-body"
                    className="font-mono text-xs"
                    rows={7}
                    value={responseBody}
                    onChange={(event) => setResponseBody(event.target.value)}
                  />
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button onClick={runDryRun} disabled={runningDryRun || !dryRunHook}>
                {runningDryRun ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
                {runningDryRun ? "Running..." : "Run dry-run"}
              </Button>
              {dryRunHook ? (
                <span className="text-muted-foreground text-xs">
                  {dryRunHook.name} v{dryRunHook.version} ({dryRunHook.phase})
                </span>
              ) : null}
            </div>
            {dryRunError ? <p className="text-destructive text-xs">{dryRunError}</p> : null}
            {dryRunResult ? (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant="secondary" className="font-mono">
                    v{dryRunResult.hook_version}
                  </Badge>
                  <span className="text-muted-foreground">
                    {dryRunResult.steps} steps, {dryRunResult.memory_bytes} bytes charged,{" "}
                    {dryRunResult.duration_ms.toFixed(2)} ms
                  </span>
                  {dryRunResult.failed_open ? <Badge variant="destructive">failed open</Badge> : null}
                  {dryRunResult.skipped_reason ? <Badge variant="outline">{dryRunResult.skipped_reason}</Badge> : null}
                </div>
                {dryRunResult.error ? <p className="text-destructive text-xs">{dryRunResult.error}</p> : null}
                {!dryRunResult.feature_enabled ? (
                  <p className="text-amber-600 text-xs dark:text-amber-400">
                    Live execution is disabled; this result came from the dry-run evaluator only.
                  </p>
                ) : null}
                <div className="space-y-2">
                  <div className="font-medium text-sm">Changed fields ({changedFields.length})</div>
                  {changedFields.length === 0 ? (
                    <p className="text-muted-foreground text-xs">No fields changed.</p>
                  ) : (
                    <div className="divide-y rounded-md border">
                      {changedFields.map((change) => (
                        <div key={change.path} className="space-y-1 p-2">
                          <div className="font-medium font-mono text-xs">{change.path}</div>
                          <div className="grid gap-2 md:grid-cols-2">
                            <div>
                              <div className="text-[11px] text-muted-foreground">Before</div>
                              <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 font-mono text-[11px]">
                                {textValue(change.before)}
                              </pre>
                            </div>
                            <div>
                              <div className="text-[11px] text-muted-foreground">After</div>
                              <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 font-mono text-[11px]">
                                {textValue(change.after)}
                              </pre>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                <div className="space-y-2">
                  <div className="font-medium text-sm">Per-line trace ({traceLines.length})</div>
                  {traceLines.length === 0 ? (
                    <p className="text-muted-foreground text-xs">No statements executed.</p>
                  ) : (
                    <div className="divide-y rounded-md border">
                      {traceLines.map((line, index) => (
                        <div key={`${line.line}-${line.steps ?? index}-${index}`} className="flex gap-3 p-2 text-xs">
                          <span className="w-10 shrink-0 font-mono text-muted-foreground">L{line.line}</span>
                          <div className="min-w-0 flex-1">
                            <pre className="overflow-auto whitespace-pre-wrap font-mono text-[11px]">
                              {line.statement}
                            </pre>
                            {line.detail ? (
                              <div className="mt-1 font-mono text-[11px] text-muted-foreground">{line.detail}</div>
                            ) : null}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                <div className="space-y-2">
                  <div className="font-medium text-sm">Mutated output</div>
                  <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-md border bg-muted p-3 font-mono text-[11px]">
                    {textValue(dryRunResult.output ?? dryRunResult.mutated_output)}
                  </pre>
                </div>
              </div>
            ) : null}
          </div>
        </SheetContent>
      </Sheet>

      <AlertDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete this tampering hook?</AlertDialogTitle>
            <AlertDialogDescription>
              Deleting <span className="font-mono font-semibold">{deleteTarget?.name}</span> removes its current source
              and all stored versions. This cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={(event) => {
                event.preventDefault();
                confirmDelete();
              }}
            >
              {deleting ? "Deleting..." : "Delete hook"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
