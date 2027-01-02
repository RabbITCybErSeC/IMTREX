"use client";

import * as React from "react";

import {
  ActivityIcon,
  AlertTriangleIcon,
  BugIcon,
  CheckIcon,
  ClockIcon,
  CoinsIcon,
  ListChecksIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TargetIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, http } from "@/lib/api";
import type {
  AssetInterceptKind,
  AssetInterceptRule,
  Finding,
  ModelTokenStat,
  Stats,
  TargetGateMode,
  TargetPin,
  Task,
  TaskConstraint,
  TaskCredential,
  TaskGoal,
  TaskNode,
  TaskScopeRow,
} from "@/lib/types";

// Format a token count compactly (12345 -> 12.3k, 2000000 -> 2M).
function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k`;
  return String(n);
}

// Cache hit rate = cache reads / input (InputTokens already includes the cache_read subset, so the ratio is between 0 and 100%).
function cacheHitRate(cacheRead: number, input: number): string {
  if (input <= 0) return "—";
  return `${Math.round((cacheRead / input) * 100)}%`;
}

type ScopeDisplayRow = TaskScopeRow & {
  approved_by_operator?: boolean;
  expanded?: boolean;
};

type TaskScopeResponse = {
  scope?: ScopeDisplayRow[];
  approval?: { pending?: ScopeDisplayRow[]; pending_count?: number };
  pending?: ScopeDisplayRow[];
  pending_count?: number;
};

type TaskEgressDecision = {
  ts: string;
  host: string;
  port: number;
  proto: string;
  decision: string;
  resolved_ip?: string;
  reason?: string;
};

type TaskEgressResponse = {
  task_id: string;
  domains: string[];
  cidrs: string[];
  allow_rule_count: number;
  audit: {
    path: string;
    exists: boolean;
    size_bytes?: number;
    modified_at?: string;
    error?: string;
  };
  decisions: TaskEgressDecision[];
};

// The display value of one test scope entry: a domain / a network range / a company.
function scopeValue(row: TaskScopeRow): string {
  if (row.value) return row.value;
  if (row.domain) return row.domain;
  if (row.net) return row.net;
  if (row.company_id) return row.company_name?.trim() ? row.company_name : `Company #${row.company_id}`;
  return "—";
}

const SCOPE_KIND_LABELS: Record<TaskScopeRow["kind"], string> = {
  company: "Company",
  root_domain: "Root domain",
  subdomain: "Subdomain",
  ip: "IP",
  cidr: "Network range",
  icp: "ICP",
  keyword: "Keyword",
};

const SCOPE_SOURCE_LABELS: Record<TaskScopeRow["source"], string> = {
  auto: "Automatic",
  agent: "Agent",
  manual: "Manual",
};

function StatCard({
  label,
  value,
  sub,
  icon: Icon,
}: {
  label: string;
  value: React.ReactNode;
  sub?: string;
  icon: React.ElementType;
}) {
  return (
    <Card className="gap-1.5">
      <CardHeader className="pb-0">
        <CardDescription className="flex items-center gap-1.5">
          <Icon className="size-3.5" /> {label}
        </CardDescription>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      {sub && <CardContent className="text-muted-foreground text-xs">{sub}</CardContent>}
    </Card>
  );
}

export function OverviewTab({ taskId }: { taskId: string }) {
  const [task, setTask] = React.useState<Task | null>(null);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [intents, setIntents] = React.useState<TaskNode[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [coverage, setCoverage] = React.useState<{
    enabled: boolean;
    scope_rows: number;
    denominator: number;
    tested: number;
    pct: number | null;
    by_type: { type: string; total: number; tested: number }[];
  } | null>(null);
  // The ids of the intents being rerun ("__all__" means the bulk rerun), used to disable the button and show a spinner.
  const [rerunning, setRerunning] = React.useState<Set<string>>(new Set());
  // The test scope list plus the add-form state.
  const [scope, setScope] = React.useState<ScopeDisplayRow[]>([]);
  const [scopePendingCount, setScopePendingCount] = React.useState(0);
  const [scopeKind, setScopeKind] = React.useState<TaskScopeRow["kind"]>("root_domain");
  const [scopeValueInput, setScopeValueInput] = React.useState("");
  const [scopeBusy, setScopeBusy] = React.useState(false);
  const [scopeErr, setScopeErr] = React.useState("");
  // Token usage by model (from the always-on llm_usage metering ledger, exact per call).
  const [modelTokens, setModelTokens] = React.useState<ModelTokenStat[]>([]);
  // Goal management: the goal list plus the add form and the inline edit state.
  const [goals, setGoals] = React.useState<TaskGoal[]>([]);
  const [goalText, setGoalText] = React.useState("");
  const [goalVuln, setGoalVuln] = React.useState("");
  const [goalBusy, setGoalBusy] = React.useState(false);
  const [goalErr, setGoalErr] = React.useState("");
  const [editingGoalId, setEditingGoalId] = React.useState<string | null>(null);
  const [editText, setEditText] = React.useState("");
  const [editVuln, setEditVuln] = React.useState("");
  // Constraint management: the constraint list plus the add form and the inline edit state.
  const [constraints, setConstraints] = React.useState<TaskConstraint[]>([]);
  const [conText, setConText] = React.useState("");
  const [conKind, setConKind] = React.useState<TaskConstraint["kind"]>("deny");
  const [conBusy, setConBusy] = React.useState(false);
  const [conErr, setConErr] = React.useState("");
  const [editingConId, setEditingConId] = React.useState<string | null>(null);
  const [editConText, setEditConText] = React.useState("");
  const [editConKind, setEditConKind] = React.useState<TaskConstraint["kind"]>("deny");
  const [credentials, setCredentials] = React.useState<TaskCredential[]>([]);
  const [credLabel, setCredLabel] = React.useState("");
  const [credUsername, setCredUsername] = React.useState("");
  const [credPassword, setCredPassword] = React.useState("");
  const [credRole, setCredRole] = React.useState("");
  const [credNotes, setCredNotes] = React.useState("");
  const [credBusy, setCredBusy] = React.useState(false);
  const [credErr, setCredErr] = React.useState("");
  const [showPasswords, setShowPasswords] = React.useState(false);

  const loadTokens = React.useCallback(async () => {
    try {
      const resp = await api.tokensByModel(taskId);
      setModelTokens(resp.models);
    } catch {
      // Ignored: without PG the endpoint errors and the card is simply empty
    }
  }, [taskId]);

  const loadScope = React.useCallback(async () => {
    try {
      const resp = (await api.taskScope(taskId)) as unknown as TaskScopeResponse;
      const rows = resp.scope ?? [];
      setScope(rows);
      const pending =
        resp.approval?.pending ?? resp.pending ?? rows.filter((row) => row.approved_by_operator === false);
      setScopePendingCount(resp.approval?.pending_count ?? resp.pending_count ?? pending.length);
    } catch {
      // Ignored: without an asset store the endpoint returns 503 and the scope card is simply empty
    }
  }, [taskId]);

  const loadGoals = React.useCallback(async () => {
    try {
      const resp = await api.taskGoals(taskId);
      setGoals(resp.goals);
    } catch {
      // Ignored: a transient error, retried on the next poll
    }
  }, [taskId]);

  const addGoal = async () => {
    const text = goalText.trim();
    if (!text) return;
    setGoalBusy(true);
    setGoalErr("");
    try {
      await api.addGoal(taskId, text, goalVuln.trim() || undefined);
      setGoalText("");
      setGoalVuln("");
      await loadGoals();
    } catch (e) {
      setGoalErr(e instanceof Error ? e.message : "Add failed");
    } finally {
      setGoalBusy(false);
    }
  };

  const startEditGoal = (g: TaskGoal) => {
    setEditingGoalId(g.id);
    setEditText(g.text);
    setEditVuln(g.vulnclass ?? "");
  };

  const cancelEditGoal = () => {
    setEditingGoalId(null);
    setEditText("");
    setEditVuln("");
  };

  const saveEditGoal = async (g: TaskGoal) => {
    const text = editText.trim();
    if (!text) return;
    setGoalBusy(true);
    setGoalErr("");
    try {
      await api.updateGoal(taskId, g.id, text, editVuln.trim() || undefined);
      cancelEditGoal();
      await loadGoals();
    } catch (e) {
      setGoalErr(e instanceof Error ? e.message : "Save failed");
    } finally {
      setGoalBusy(false);
    }
  };

  const removeGoal = async (g: TaskGoal) => {
    setGoals((prev) => prev.filter((x) => x.id !== g.id));
    try {
      await api.deleteGoal(taskId, g.id);
    } catch {
      await loadGoals(); // the delete failed: refetch to restore
    }
  };

  const loadConstraints = React.useCallback(async () => {
    try {
      const resp = await api.taskConstraints(taskId);
      setConstraints(resp.constraints);
    } catch {
      // Ignored: a transient error, retried on the next poll
    }
  }, [taskId]);

  const addConstraint = async () => {
    const text = conText.trim();
    if (!text) return;
    setConBusy(true);
    setConErr("");
    try {
      await api.addConstraint(taskId, text, conKind);
      setConText("");
      await loadConstraints();
    } catch (e) {
      setConErr(e instanceof Error ? e.message : "Add failed");
    } finally {
      setConBusy(false);
    }
  };

  const startEditConstraint = (c: TaskConstraint) => {
    setEditingConId(c.id);
    setEditConText(c.text);
    setEditConKind(c.kind);
  };

  const cancelEditConstraint = () => {
    setEditingConId(null);
    setEditConText("");
    setEditConKind("deny");
  };

  const saveEditConstraint = async (c: TaskConstraint) => {
    const text = editConText.trim();
    if (!text) return;
    setConBusy(true);
    setConErr("");
    try {
      await api.updateConstraint(taskId, c.id, text, editConKind);
      cancelEditConstraint();
      await loadConstraints();
    } catch (e) {
      setConErr(e instanceof Error ? e.message : "Save failed");
    } finally {
      setConBusy(false);
    }
  };

  const removeConstraint = async (c: TaskConstraint) => {
    setConstraints((prev) => prev.filter((x) => x.id !== c.id));
    try {
      await api.deleteConstraint(taskId, c.id);
    } catch {
      await loadConstraints(); // the delete failed: refetch to restore
    }
  };

  const loadCredentials = React.useCallback(async () => {
    try {
      const resp = await api.taskCredentials(taskId);
      setCredentials(resp.credentials);
    } catch {
      // Ignored: a transient error is retried on the next poll
    }
  }, [taskId]);

  const addCredential = async () => {
    const label = credLabel.trim();
    const username = credUsername.trim();
    if (!label || !username || !credPassword.trim()) return;
    setCredBusy(true);
    setCredErr("");
    try {
      await api.addTaskCredential(taskId, {
        label,
        username,
        password: credPassword,
        role: credRole.trim(),
        notes: credNotes.trim(),
      });
      setCredLabel("");
      setCredUsername("");
      setCredPassword("");
      setCredRole("");
      setCredNotes("");
      await loadCredentials();
    } catch (e) {
      setCredErr(e instanceof Error ? e.message : "Add failed");
    } finally {
      setCredBusy(false);
    }
  };

  const removeCredential = async (credential: TaskCredential) => {
    setCredentials((prev) => prev.filter((item) => item.id !== credential.id));
    try {
      await api.deleteTaskCredential(taskId, credential.id);
    } catch {
      await loadCredentials();
    }
  };

  const addScope = async () => {
    const value = scopeValueInput.trim();
    if (!value) return;
    setScopeBusy(true);
    setScopeErr("");
    try {
      await api.addTaskScope(taskId, scopeKind, value);
      setScopeValueInput("");
      await loadScope();
    } catch (e) {
      setScopeErr(e instanceof Error ? e.message : "Add failed");
    } finally {
      setScopeBusy(false);
    }
  };

  const removeScope = async (row: TaskScopeRow) => {
    setScope((prev) => prev.filter((s) => s.id !== row.id));
    try {
      await api.deleteTaskScope(taskId, row.id);
    } catch {
      await loadScope(); // the delete failed: refetch to restore
    }
  };

  const markRerun = (key: string, on: boolean) =>
    setRerunning((prev) => {
      const next = new Set(prev);
      if (on) next.add(key);
      else next.delete(key);
      return next;
    });

  // Rerun one: set it back to open (optimistically updating local state, with the 3s poll as a backstop), and a worker reclaims it and runs it from the start.
  const rerunOne = async (id: string) => {
    markRerun(id, true);
    try {
      await api.rerunIntent(taskId, id);
      setIntents((prev) => prev.map((i) => (i.id === id ? { ...i, state: "open" } : i)));
    } catch {
      // A failure is ignored: the next poll still shows blocked and the user can click again
    } finally {
      markRerun(id, false);
    }
  };

  // Bulk-rerun every blocked intent of this task.
  const rerunAll = async () => {
    markRerun("__all__", true);
    try {
      await api.rerunBlocked(taskId);
      setIntents((prev) => prev.map((i) => (i.state === "blocked" ? { ...i, state: "open" } : i)));
    } catch {
      // ignore
    } finally {
      markRerun("__all__", false);
    }
  };

  React.useEffect(() => {
    let cancelled = false;
    let loading = false;

    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [taskResp, statsResp, intentsResp, findingsResp] = await Promise.all([
          api.task(taskId),
          api.stats(taskId),
          api.intents(taskId),
          api.findings(taskId),
        ]);
        if (cancelled) return;
        const activeTask = statsResp.active_task;
        setTask(
          activeTask
            ? {
                ...taskResp,
                in_flight: activeTask.in_flight,
                goals_total: activeTask.goals_total,
                goals_met: activeTask.goals_met,
                engine_mode: statsResp.engine_mode ?? activeTask.engine_mode,
                paused: activeTask.paused,
              }
            : taskResp,
        );
        setStats(statsResp);
        setIntents(intentsResp);
        setFindings(findingsResp);
        // coverage is independent + may 503 when no asset store — fetch separately so
        // its failure never blocks the others.
        api
          .taskCoverage(taskId)
          .then((c) => {
            if (!cancelled) setCoverage(c);
          })
          .catch(() => {
            // A transient coverage failure is retried by the next poll.
          });
      } catch {
        // transient errors are ignored; the next poll will retry
      } finally {
        loading = false;
      }
    };

    void load();
    void loadScope();
    void loadTokens();
    void loadGoals();
    void loadConstraints();
    void loadCredentials();
    const timer = setInterval(() => {
      void load();
      void loadTokens();
      void loadGoals();
      void loadConstraints();
      void loadCredentials();
    }, 3000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [taskId, loadScope, loadTokens, loadGoals, loadConstraints, loadCredentials]);

  const running = intents.filter((i) => i.state === "running");
  const open = intents.filter((i) => i.state === "open");
  const blocked = intents.filter((i) => i.state === "blocked");
  const taskFindings = findings.filter((f) => f.task_id === taskId);
  const goalsPct = task?.goals_total ? Math.round(((task.goals_met ?? 0) / task.goals_total) * 100) : 0;
  // The token total (across every model), for the card header overview.
  const tokenTotals = modelTokens.reduce(
    (acc, m) => {
      acc.input += m.input_tokens;
      acc.output += m.output_tokens;
      acc.cacheRead += m.cache_read_tokens;
      acc.cacheWrite += m.cache_write_tokens;
      acc.calls += m.calls;
      return acc;
    },
    { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, calls: 0 },
  );

  return (
    <div className="flex flex-col gap-4">
      {/* The original task description and goal (filled in at creation), pinned to the top so they can be reread at any time. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <TargetIcon className="size-4 text-primary" /> Task description and goal
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <div className="font-medium text-muted-foreground text-xs">Description</div>
            <p className="whitespace-pre-wrap break-words text-sm">{task?.description?.trim() || "—"}</p>
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="font-medium text-muted-foreground text-xs">Goal</div>
            <p className="whitespace-pre-wrap break-words text-sm">{task?.goal?.trim() || "—"}</p>
          </div>
        </CardContent>
      </Card>
      {/* Goal management: view/add/edit/delete this task's exploration goals. Adding and editing notifies the planner and revives the task,
          while deleting only notifies the planner (without reviving it). A goal is a final deliverable or verifiable result, not an attack step or a recon action. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ListChecksIcon className="size-4 text-primary" /> Goal management
            <span className="font-normal text-muted-foreground text-xs">
              ({goals.length} final, verifiable goals; adding or editing one notifies the planner and revives the task)
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* The add form */}
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-7 min-w-56 flex-1 text-sm"
              placeholder="Add a goal, such as 'obtain unauthorized access to an administrator account'"
              value={goalText}
              onChange={(e) => setGoalText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addGoal();
              }}
              disabled={goalBusy}
            />
            <Input
              className="h-7 w-32 text-sm"
              placeholder="Finding class (optional)"
              value={goalVuln}
              onChange={(e) => setGoalVuln(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addGoal();
              }}
              disabled={goalBusy}
            />
            <Button size="sm" variant="outline" disabled={goalBusy || !goalText.trim()} onClick={() => void addGoal()}>
              <PlusIcon className="size-3.5" /> Add
            </Button>
            {goalErr && <span className="text-red-500 text-xs">{goalErr}</span>}
          </div>
          {/* The goal list */}
          {goals.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {goals.map((g) =>
                editingGoalId === g.id ? (
                  <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <Input
                      className="h-7 min-w-56 flex-1 text-sm"
                      value={editText}
                      onChange={(e) => setEditText(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditGoal(g);
                        if (e.key === "Escape") cancelEditGoal();
                      }}
                      disabled={goalBusy}
                      autoFocus
                    />
                    <Input
                      className="h-7 w-32 text-sm"
                      placeholder="Finding class (optional)"
                      value={editVuln}
                      onChange={(e) => setEditVuln(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditGoal(g);
                        if (e.key === "Escape") cancelEditGoal();
                      }}
                      disabled={goalBusy}
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy || !editText.trim()}
                      onClick={() => void saveEditGoal(g)}
                    >
                      <CheckIcon className="size-3.5 text-emerald-500" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={cancelEditGoal}
                    >
                      <XIcon className="size-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div key={g.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                    <StatusBadge domain="goal" value={g.state} />
                    <span className="min-w-0 flex-1 break-words">{g.text}</span>
                    {g.vulnclass && (
                      <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-muted-foreground text-xs">
                        {g.vulnclass}
                      </span>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={() => startEditGoal(g)}
                    >
                      <PencilIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={() => void removeGoal(g)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  </div>
                ),
              )}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">
              No goal yet; once one is added the planner dispatches exploration intents for it and judges whether it is
              met.
            </p>
          )}
        </CardContent>
      </Card>
      {/* Operation constraint management: allow = permitted / deny = forbidden. A constraint is injected into the planner's/worker's system
          prompt on the next planning round to frame the exploration boundary (the injection scope can be switched per planner/worker in the system settings). A change does not interrupt anything immediately;
          the next planning round reads it naturally. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlertIcon className="size-4 text-amber-500" /> Operation constraints
            <span className="font-normal text-muted-foreground text-xs">
              ({constraints.length} constraints framing the planner's/worker's exploration boundary; a change applies on
              the next planning round)
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* The add form */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              value={conKind}
              onChange={(e) => setConKind(e.target.value as TaskConstraint["kind"])}
            >
              <NativeSelectOption value="deny">Forbid</NativeSelectOption>
              <NativeSelectOption value="allow">Allow</NativeSelectOption>
            </NativeSelect>
            <Input
              className="h-7 min-w-56 flex-1 text-sm"
              placeholder="One operation constraint, such as 'test only the current port, do not scan the others'"
              value={conText}
              onChange={(e) => setConText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addConstraint();
              }}
              disabled={conBusy}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={conBusy || !conText.trim()}
              onClick={() => void addConstraint()}
            >
              <PlusIcon className="size-3.5" /> Add
            </Button>
            {conErr && <span className="text-red-500 text-xs">{conErr}</span>}
          </div>
          {/* The constraint list */}
          {constraints.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {constraints.map((c) =>
                editingConId === c.id ? (
                  <div key={c.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <NativeSelect
                      size="sm"
                      value={editConKind}
                      onChange={(e) => setEditConKind(e.target.value as TaskConstraint["kind"])}
                    >
                      <NativeSelectOption value="deny">Forbid</NativeSelectOption>
                      <NativeSelectOption value="allow">Allow</NativeSelectOption>
                    </NativeSelect>
                    <Input
                      className="h-7 min-w-56 flex-1 text-sm"
                      value={editConText}
                      onChange={(e) => setEditConText(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditConstraint(c);
                        if (e.key === "Escape") cancelEditConstraint();
                      }}
                      disabled={conBusy}
                      autoFocus
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy || !editConText.trim()}
                      onClick={() => void saveEditConstraint(c)}
                    >
                      <CheckIcon className="size-3.5 text-emerald-500" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={cancelEditConstraint}
                    >
                      <XIcon className="size-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div key={c.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${
                        c.kind === "allow"
                          ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                          : "bg-red-500/15 text-red-600 dark:text-red-400"
                      }`}
                    >
                      {c.kind === "allow" ? "Allow" : "Forbid"}
                    </span>
                    <span className="min-w-0 flex-1 break-words">{c.text}</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={() => startEditConstraint(c)}
                    >
                      <PencilIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={() => void removeConstraint(c)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  </div>
                ),
              )}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">
              No operation constraint yet. They are extracted from the description/goal automatically when the task is
              created; they can also be added, edited and removed here to frame "which operations are allowed or
              forbidden".
            </p>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-primary" /> Task credentials
            <span className="font-normal text-muted-foreground text-xs">
              ({credentials.length} accounts stored encrypted; passwords stay masked until revealed)
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-7 min-w-36 flex-1 text-sm"
              placeholder="Label (for example: admin account)"
              value={credLabel}
              onChange={(e) => setCredLabel(e.target.value)}
              disabled={credBusy}
            />
            <Input
              className="h-7 w-36 text-sm"
              placeholder="Username"
              value={credUsername}
              onChange={(e) => setCredUsername(e.target.value)}
              disabled={credBusy}
            />
            <Input
              className="h-7 w-36 text-sm"
              type="password"
              autoComplete="new-password"
              placeholder="Password"
              value={credPassword}
              onChange={(e) => setCredPassword(e.target.value)}
              disabled={credBusy}
            />
            <Input
              className="h-7 w-32 text-sm"
              placeholder="Role (optional)"
              value={credRole}
              onChange={(e) => setCredRole(e.target.value)}
              disabled={credBusy}
            />
            <Input
              className="h-7 min-w-40 flex-1 text-sm"
              placeholder="Notes (optional)"
              value={credNotes}
              onChange={(e) => setCredNotes(e.target.value)}
              disabled={credBusy}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={credBusy || !credLabel.trim() || !credUsername.trim() || !credPassword.trim()}
              onClick={() => void addCredential()}
            >
              <PlusIcon className="size-3.5" /> Add
            </Button>
            {credErr && <span className="text-red-500 text-xs">{credErr}</span>}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => setShowPasswords((value) => !value)}>
              {showPasswords ? "Hide passwords" : "Show passwords"}
            </Button>
            <span className="text-muted-foreground text-xs">
              Passwords are masked by default; revealing them is an explicit operator action.
            </span>
          </div>
          {credentials.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {credentials.map((credential) => (
                <div
                  key={credential.id}
                  className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm"
                >
                  <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-muted-foreground text-xs">
                    {credential.source === "agent" ? "Agent" : "Operator"}
                  </span>
                  <span className="font-medium">{credential.label}</span>
                  <span className="font-mono text-xs">{credential.username}</span>
                  <span className="font-mono text-xs">{showPasswords ? credential.password : "••••••••"}</span>
                  {credential.role && (
                    <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-muted-foreground text-xs">
                      {credential.role}
                    </span>
                  )}
                  {credential.notes && (
                    <span className="min-w-0 flex-1 truncate text-muted-foreground text-xs" title={credential.notes}>
                      {credential.notes}
                    </span>
                  )}
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    onClick={() => void removeCredential(credential)}
                  >
                    <Trash2Icon className="size-3.5 text-red-500" />
                  </Button>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">
              No credentials yet. Add a test account here or let an agent save one with save_task_credential;
              list_task_credentials exposes them to agents.
            </p>
          )}
        </CardContent>
      </Card>
      <TaskInterceptRulesCard taskId={taskId} />
      {coverage?.enabled && coverage.scope_rows > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TargetIcon className="size-4 text-emerald-500" /> Asset test coverage
              <span className="font-normal text-muted-foreground text-xs">(a rough estimate, for reference only)</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-baseline gap-3">
              <span className="font-semibold text-2xl tabular-nums">
                {coverage.pct != null ? `${Math.round(coverage.pct * 100)}%` : "—"}
              </span>
              <span className="text-muted-foreground text-sm">
                {coverage.tested} tested / {coverage.denominator} in scope
              </span>
            </div>
            {coverage.pct != null && <Progress value={Math.round(coverage.pct * 100)} />}
            {coverage.by_type.length > 0 && (
              <div className="flex flex-wrap gap-1.5 text-xs">
                {coverage.by_type.map((b) => (
                  <span key={b.type} className="rounded bg-muted px-1.5 py-0.5">
                    <span className="text-muted-foreground">{b.type}</span>{" "}
                    <span className="font-medium tabular-nums">
                      {b.tested}/{b.total}
                    </span>
                  </span>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}
      {/* LLM token usage: grouped by model, from llm_records (LLM recording must be on). */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <CoinsIcon className="size-4 text-amber-500" /> LLM token usage
            <span className="font-normal text-muted-foreground text-xs">
              (by model{tokenTotals.calls > 0 ? `, ${tokenTotals.calls} calls in total` : ""})
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {modelTokens.length > 0 ? (
            <>
              {/* The overall totals */}
              <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm">
                <span className="tabular-nums">
                  <span className="text-muted-foreground">Input </span>
                  <span className="font-semibold">{fmtTokens(tokenTotals.input)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">Output </span>
                  <span className="font-semibold">{fmtTokens(tokenTotals.output)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">Cache reads </span>
                  <span className="font-semibold">{fmtTokens(tokenTotals.cacheRead)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">Cache hit rate </span>
                  <span className="font-semibold text-emerald-500">
                    {cacheHitRate(tokenTotals.cacheRead, tokenTotals.input)}
                  </span>
                </span>
              </div>
              {/* The per-model breakdown */}
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b text-left text-muted-foreground text-xs">
                      <th className="py-1.5 pr-3 font-medium">Model</th>
                      <th className="py-1.5 pr-3 text-right font-medium">Calls</th>
                      <th className="py-1.5 pr-3 text-right font-medium">Input</th>
                      <th className="py-1.5 pr-3 text-right font-medium">Output</th>
                      <th className="py-1.5 pr-3 text-right font-medium">Cache reads</th>
                      <th className="py-1.5 text-right font-medium">Hit rate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {modelTokens.map((m) => (
                      <tr key={m.model} className="border-b last:border-0">
                        <td className="max-w-[16rem] truncate py-1.5 pr-3 font-mono text-xs" title={m.model}>
                          {m.model}
                        </td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{m.calls}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.input_tokens)}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.output_tokens)}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{fmtTokens(m.cache_read_tokens)}</td>
                        <td className="py-1.5 text-right text-emerald-500 tabular-nums">
                          {cacheHitRate(m.cache_read_tokens, m.input_tokens)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <p className="text-muted-foreground text-sm">
              No LLM usage yet (the task has made no call, or the records are still being written).
            </p>
          )}
        </CardContent>
      </Card>
      {/* The test scope: the coverage denominator plus the authorization boundary, editable by hand. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-emerald-500" /> Test scope
            <span className="font-normal text-muted-foreground text-xs">
              ({scope.length} entries: the coverage denominator plus the authorization boundary
              {scopePendingCount > 0 ? `; ${scopePendingCount} awaiting operator approval` : ""})
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* The add form */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              value={scopeKind}
              onChange={(e) => setScopeKind(e.target.value as TaskScopeRow["kind"])}
            >
              <NativeSelectOption value="root_domain">Root domain</NativeSelectOption>
              <NativeSelectOption value="subdomain">Subdomain</NativeSelectOption>
              <NativeSelectOption value="ip">IP</NativeSelectOption>
              <NativeSelectOption value="cidr">Network range</NativeSelectOption>
              <NativeSelectOption value="icp">ICP</NativeSelectOption>
              <NativeSelectOption value="keyword">Keyword</NativeSelectOption>
              <NativeSelectOption value="company">Company</NativeSelectOption>
            </NativeSelect>
            <Input
              className="h-7 w-56 text-sm"
              placeholder={
                scopeKind === "company"
                  ? "A company name or id"
                  : scopeKind === "ip" || scopeKind === "cidr"
                    ? "such as 10.0.0.1 or 10.0.0.0/24"
                    : scopeKind === "icp"
                      ? "such as 京ICP备12345678号-1"
                      : scopeKind === "keyword"
                        ? "such as a company name keyword"
                        : "such as example.com"
              }
              value={scopeValueInput}
              onChange={(e) => setScopeValueInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addScope();
              }}
              disabled={scopeBusy}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={scopeBusy || !scopeValueInput.trim()}
              onClick={() => void addScope()}
            >
              <PlusIcon className="size-3.5" /> Add
            </Button>
            {scopeErr && <span className="text-red-500 text-xs">{scopeErr}</span>}
          </div>
          {/* The scope list */}
          {scope.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {scope.map((row) => (
                <div key={row.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-muted-foreground text-xs">
                    {SCOPE_KIND_LABELS[row.kind]}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs">{scopeValue(row)}</span>
                  <span className="shrink-0 text-muted-foreground text-xs">{SCOPE_SOURCE_LABELS[row.source]}</span>
                  {row.approved_by_operator === true && (
                    <span className="shrink-0 rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-600 text-xs dark:text-emerald-400">
                      Approved
                    </span>
                  )}
                  {row.approved_by_operator === false && (
                    <span className="shrink-0 rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-700 text-xs dark:text-amber-400">
                      Pending approval
                    </span>
                  )}
                  {row.expanded && <span className="shrink-0 text-muted-foreground text-xs">Expanded</span>}
                  {row.task_id.toString() === taskId ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      onClick={() => void removeScope(row)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  ) : (
                    <span className="shrink-0 text-muted-foreground text-xs">Inherited</span>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">
              No test scope yet; once one is added it serves as the denominator of the asset coverage.
            </p>
          )}
        </CardContent>
      </Card>
      {/* Task egress: operator-approved allowlist, audit file status, and recent proxy decisions. */}
      <TaskEgressCard taskId={taskId} />
      {/* Heartbeat */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ActivityIcon className="size-4 text-blue-500" /> Heartbeat
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div>
            <div className="text-muted-foreground text-xs">Engine state</div>
            <StatusBadge
              domain="engine"
              value={stats?.engine_mode ?? task?.engine_mode ?? "idle"}
              dot
              className="mt-1"
            />
          </div>
          <div>
            <div className="text-muted-foreground text-xs">Running workers</div>
            <div className="mt-1 font-semibold text-lg tabular-nums">{running.length}</div>
          </div>
          <div>
            <div className="text-muted-foreground text-xs">Last activity</div>
            <div className="mt-1 inline-flex items-center gap-1 text-sm">
              <ClockIcon className="size-3.5" />
              {task?.last_activity ? new Date(task.last_activity).toLocaleTimeString("zh-CN") : "—"}
            </div>
          </div>
          <div>
            <div className="text-muted-foreground text-xs">
              Goals {task?.goals_met ?? 0}/{task?.goals_total ?? 0}
            </div>
            <Progress value={goalsPct} className="mt-2" />
          </div>
          {task?.completed_unix && task.completed_unix > 0 ? (
            <div>
              <div className="text-muted-foreground text-xs">Finished at</div>
              <div className="mt-1 inline-flex items-center gap-1 text-sm">
                <ClockIcon className="size-3.5" />
                {new Date(task.completed_unix * 1000).toLocaleString("zh-CN")}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Work set */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <TargetIcon className="size-4" /> Intents in progress
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {running.slice(0, 6).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
              </div>
            ))}
            {running.length === 0 && <p className="text-muted-foreground text-sm">No intent in progress</p>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-amber-500" /> Needs attention
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 text-sm">
            <div>
              <div className="font-semibold text-2xl text-red-600 tabular-nums">{taskFindings.length}</div>
              <div className="text-muted-foreground text-xs">Confirmed findings</div>
            </div>
            <div>
              <div className="font-semibold text-2xl text-blue-600 tabular-nums">{running.length}</div>
              <div className="text-muted-foreground text-xs">Executing</div>
            </div>
            <div>
              <div className="font-semibold text-2xl tabular-nums">{open.length}</div>
              <div className="text-muted-foreground text-xs">frontier unclaimed</div>
            </div>
            <div>
              <div className="font-semibold text-2xl text-red-600 tabular-nums">{blocked.length}</div>
              <div className="text-muted-foreground text-xs">Blocked intents</div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <BugIcon className="size-4 text-red-500" /> Recent findings
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {taskFindings.slice(0, 6).map((f) => (
              <div key={f.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="severity" value={f.severity} dot />
                <span className="min-w-0 flex-1 truncate">{f.summary}</span>
              </div>
            ))}
            {taskFindings.length === 0 && <p className="text-muted-foreground text-sm">No finding yet</p>}
          </CardContent>
        </Card>
      </div>

      {/* Blocked intents -- intents that errored or were blocked (by an LLM network problem, say); one click reruns them: they are set back to open,
          a worker reclaims them and runs them from the start (whatever was already written back to the graph is kept), and a terminal or paused task is revived automatically. */}
      {blocked.length > 0 && (
        <Card className="border-red-500/30">
          <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-red-500" /> Blocked / errored intents
              <span className="font-normal text-muted-foreground text-xs">
                ({blocked.length} in total, all rerunnable)
              </span>
            </CardTitle>
            <Button size="sm" variant="outline" disabled={rerunning.has("__all__")} onClick={() => void rerunAll()}>
              <RefreshCwIcon className={`size-3.5 ${rerunning.has("__all__") ? "animate-spin" : ""}`} />
              Rerun all
            </Button>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {blocked.slice(0, 20).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 shrink-0 px-2 text-xs"
                  disabled={rerunning.has(i.id)}
                  onClick={() => void rerunOne(i.id)}
                >
                  <RefreshCwIcon className={`size-3 ${rerunning.has(i.id) ? "animate-spin" : ""}`} />
                  Rerun
                </Button>
              </div>
            ))}
            {blocked.length > 20 && (
              <p className="text-muted-foreground text-xs">
                Only the first 20 are shown; click "Rerun all" to handle the remaining {blocked.length - 20}.
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {/* Stat cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-3">
        <StatCard label="Unclaimed intents" value={open.length} icon={ShieldCheckIcon} sub="open in the frontier" />
        <StatCard label="Confirmed findings" value={taskFindings.length} icon={BugIcon} sub="this task" />
        <StatCard
          label="Total intents"
          value={intents.length}
          icon={AlertTriangleIcon}
          sub="every intent of this task"
        />
      </div>
    </div>
  );
}

// TaskEgressCard shows the operator-approved egress allowlist, the egress.jsonl
// audit file metadata, and the last 10 proxy decisions (newest first).
function TaskEgressCard({ taskId }: { taskId: string }) {
  const [egress, setEgress] = React.useState<TaskEgressResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [err, setErr] = React.useState("");

  const load = React.useCallback(
    async (manual = false) => {
      if (manual) setRefreshing(true);
      setErr("");
      try {
        const response = await http<TaskEgressResponse>(`/tasks/${encodeURIComponent(taskId)}/egress`);
        setEgress({
          ...response,
          domains: response.domains ?? [],
          cidrs: response.cidrs ?? [],
          decisions: response.decisions ?? [],
        });
      } catch (error) {
        setErr(error instanceof Error ? error.message : "Failed to load task egress");
      } finally {
        setLoading(false);
        if (manual) setRefreshing(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    void load();
  }, [load]);

  const domains = egress?.domains ?? [];
  const cidrs = egress?.cidrs ?? [];
  const emptyAllowlist = egress !== null && domains.length === 0 && cidrs.length === 0;
  const audit = egress?.audit;

  return (
    <Card className={emptyAllowlist ? "border-amber-500/50" : undefined}>
      <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldAlertIcon className="size-4 text-sky-500" /> Task egress
          <span className="font-normal text-muted-foreground text-xs">
            ({egress?.allow_rule_count ?? 0} operator-approved allow rules)
          </span>
        </CardTitle>
        <Button size="sm" variant="outline" disabled={loading || refreshing} onClick={() => void load(true)}>
          <RefreshCwIcon className={`size-3.5 ${refreshing ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {loading && !egress ? (
          <p className="text-muted-foreground text-sm">Loading task egress...</p>
        ) : err && !egress ? (
          <p className="text-red-500 text-sm">{err}</p>
        ) : egress ? (
          <>
            {err && <p className="text-red-500 text-xs">{err}</p>}
            {emptyAllowlist && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-700 text-sm dark:text-amber-400">
                <span className="font-medium">Empty allowlist:</span> no operator-approved domains or CIDRs are
                enforced. The sandbox egress proxy denies all network egress by default.
              </div>
            )}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <div className="font-medium text-muted-foreground text-xs">Approved domains ({domains.length})</div>
                {domains.length > 0 ? (
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {domains.map((domain) => (
                      <code key={domain} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                        {domain}
                      </code>
                    ))}
                  </div>
                ) : (
                  <p className="mt-1 text-muted-foreground text-xs">None</p>
                )}
              </div>
              <div>
                <div className="font-medium text-muted-foreground text-xs">Approved CIDRs ({cidrs.length})</div>
                {cidrs.length > 0 ? (
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {cidrs.map((cidr) => (
                      <code key={cidr} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                        {cidr}
                      </code>
                    ))}
                  </div>
                ) : (
                  <p className="mt-1 text-muted-foreground text-xs">None</p>
                )}
              </div>
            </div>
            {audit && (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-muted-foreground text-xs">
                <span>
                  Audit file: <code className="font-mono">{audit.path}</code>
                </span>
                <span>{audit.exists ? `${audit.size_bytes ?? 0} bytes` : "not created yet"}</span>
                {audit.modified_at && <span>updated {new Date(audit.modified_at).toLocaleString()}</span>}
                {audit.error && <span className="text-red-500">{audit.error}</span>}
              </div>
            )}
            <div>
              <div className="font-medium text-muted-foreground text-xs">
                Recent proxy decisions (newest first, up to 10)
              </div>
              {egress.decisions.length > 0 ? (
                <div className="mt-1.5 flex flex-col gap-1">
                  {egress.decisions.map((decision, index) => (
                    <div
                      key={`${decision.ts}-${decision.host}-${decision.port}-${decision.proto}-${index}`}
                      className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs"
                    >
                      <span
                        className={`shrink-0 rounded px-1.5 py-0.5 font-medium ${
                          decision.decision === "allow"
                            ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                            : decision.decision === "resolve_failed"
                              ? "bg-amber-500/15 text-amber-700 dark:text-amber-400"
                              : "bg-red-500/15 text-red-600 dark:text-red-400"
                        }`}
                      >
                        {decision.decision}
                      </span>
                      <span className="min-w-0 flex-1 truncate font-mono">
                        {decision.proto}://{decision.host}:{decision.port}
                      </span>
                      {decision.resolved_ip && (
                        <span className="shrink-0 font-mono text-muted-foreground">{decision.resolved_ip}</span>
                      )}
                      {decision.reason && <span className="shrink-0 text-muted-foreground">{decision.reason}</span>}
                      <span className="shrink-0 text-muted-foreground tabular-nums">
                        {decision.ts ? new Date(decision.ts).toLocaleTimeString() : "-"}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="mt-1 text-muted-foreground text-sm">No egress proxy decisions recorded yet.</p>
              )}
            </div>
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

const TASK_RULE_KIND_OPTIONS: { value: AssetInterceptKind; label: string; placeholder: string }[] = [
  { value: "exact_domain", label: "Domain (exact)", placeholder: "example.gov.cn" },
  { value: "exact_ip", label: "IP (exact)", placeholder: "203.0.113.10" },
  { value: "exact_url", label: "URL (exact)", placeholder: "https://example.com/login" },
  { value: "fuzzy_domain", label: "Domain (fuzzy)", placeholder: ".gov.cn" },
  { value: "fuzzy_ip", label: "IP (fuzzy)", placeholder: "203.0.113." },
  { value: "fuzzy_url", label: "URL (fuzzy)", placeholder: "/admin" },
  { value: "cidr", label: "CIDR range", placeholder: "192.168.0.0/16" },
];

const TASK_RULE_KIND_LABEL: Record<AssetInterceptKind, string> = Object.fromEntries(
  TASK_RULE_KIND_OPTIONS.map((o) => [o.value, o.label]),
) as Record<AssetInterceptKind, string>;

// TaskInterceptRulesCard manages the "task-level asset intercept / allow rules" in the task detail overview:
// the list plus adding, inline editing, deleting and an enable switch. The rules apply to this task only and never reach the global table.
function TaskInterceptRulesCard({ taskId }: { taskId: string }) {
  const [rules, setRules] = React.useState<AssetInterceptRule[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [newAction, setNewAction] = React.useState<"block" | "allow">("block");
  const [newKind, setNewKind] = React.useState<AssetInterceptKind>("fuzzy_domain");
  const [newPattern, setNewPattern] = React.useState("");
  const [newNote, setNewNote] = React.useState("");
  const [editId, setEditId] = React.useState<string | null>(null);
  const [editAction, setEditAction] = React.useState<"block" | "allow">("block");
  const [editKind, setEditKind] = React.useState<AssetInterceptKind>("fuzzy_domain");
  const [editPattern, setEditPattern] = React.useState("");
  const [editNote, setEditNote] = React.useState("");
  const [enabledGlobalBlockRules, setEnabledGlobalBlockRules] = React.useState(0);

  const load = React.useCallback(async () => {
    try {
      setRules(await api.taskInterceptRules(taskId));
    } catch {
      // Transient errors are ignored
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    let cancelled = false;
    api
      .assetInterceptRules()
      .then((globalRules) => {
        if (cancelled) return;
        setEnabledGlobalBlockRules(globalRules.filter((rule) => rule.enabled).length);
      })
      .catch(() => {
        // Without PG the global rule count stays zero; the task-local rules still warn.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function add() {
    if (!newPattern.trim()) return;
    setBusy(true);
    setErr("");
    try {
      await api.createTaskInterceptRule(taskId, {
        action: newAction,
        kind: newKind,
        pattern: newPattern.trim(),
        note: newNote.trim(),
        enabled: true,
      });
      setNewPattern("");
      setNewNote("");
      await load();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function startEdit(r: AssetInterceptRule) {
    setEditId(r.id);
    setEditAction(r.action ?? "block");
    setEditKind(r.kind);
    setEditPattern(r.pattern);
    setEditNote(r.note);
    setErr("");
  }

  async function saveEdit(r: AssetInterceptRule) {
    if (!editPattern.trim()) return;
    setBusy(true);
    setErr("");
    try {
      await api.updateTaskInterceptRule(taskId, r.id, {
        action: editAction,
        kind: editKind,
        pattern: editPattern.trim(),
        note: editNote.trim(),
        enabled: r.enabled,
      });
      setEditId(null);
      await load();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(r: AssetInterceptRule) {
    setRules((prev) => prev.filter((x) => x.id !== r.id));
    try {
      await api.deleteTaskInterceptRule(taskId, r.id);
    } catch {
      await load();
    }
  }

  async function toggle(r: AssetInterceptRule) {
    setRules((prev) => prev.map((x) => (x.id === r.id ? { ...x, enabled: !x.enabled } : x)));
    try {
      await api.toggleTaskInterceptRule(taskId, r.id, !r.enabled);
    } catch {
      await load();
    }
  }

  const placeholder = TASK_RULE_KIND_OPTIONS.find((o) => o.value === newKind)?.placeholder ?? "";
  const enabledBlockRuleCount =
    enabledGlobalBlockRules + rules.filter((rule) => rule.enabled && (rule.action ?? "block") === "block").length;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-sky-500" /> Task-level asset intercept / allow
          <span className="font-normal text-muted-foreground text-xs">
            ({rules.length} rules that apply to this task only, never globally; intercept is evaluated before allow)
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <TargetGatePanel taskId={taskId} enabledBlockRuleCount={enabledBlockRuleCount} />
        {/* The add form */}
        <div className="flex flex-wrap items-center gap-2">
          <NativeSelect size="sm" value={newAction} onChange={(e) => setNewAction(e.target.value as "block" | "allow")}>
            <NativeSelectOption value="block">Intercept</NativeSelectOption>
            <NativeSelectOption value="allow">Allow</NativeSelectOption>
          </NativeSelect>
          <NativeSelect size="sm" value={newKind} onChange={(e) => setNewKind(e.target.value as AssetInterceptKind)}>
            {TASK_RULE_KIND_OPTIONS.map((o) => (
              <NativeSelectOption key={o.value} value={o.value}>
                {o.label}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <Input
            className="h-7 min-w-56 flex-1 text-sm"
            placeholder={placeholder}
            value={newPattern}
            onChange={(e) => setNewPattern(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void add();
            }}
            disabled={busy}
          />
          <Input
            className="h-7 w-36 text-sm"
            placeholder="Note (optional)"
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
            disabled={busy}
          />
          <Button size="sm" variant="outline" disabled={busy || !newPattern.trim()} onClick={() => void add()}>
            <PlusIcon className="size-3.5" /> Add
          </Button>
          {err && <span className="text-red-500 text-xs">{err}</span>}
        </div>
        {/* The rule list */}
        {rules.length > 0 ? (
          <div className="flex flex-col gap-1.5">
            {rules.map((r) =>
              editId === r.id ? (
                <div key={r.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                  <NativeSelect
                    size="sm"
                    value={editAction}
                    onChange={(e) => setEditAction(e.target.value as "block" | "allow")}
                  >
                    <NativeSelectOption value="block">Intercept</NativeSelectOption>
                    <NativeSelectOption value="allow">Allow</NativeSelectOption>
                  </NativeSelect>
                  <NativeSelect
                    size="sm"
                    value={editKind}
                    onChange={(e) => setEditKind(e.target.value as AssetInterceptKind)}
                  >
                    {TASK_RULE_KIND_OPTIONS.map((o) => (
                      <NativeSelectOption key={o.value} value={o.value}>
                        {o.label}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  <Input
                    className="h-7 min-w-56 flex-1 text-sm"
                    value={editPattern}
                    onChange={(e) => setEditPattern(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void saveEdit(r);
                      if (e.key === "Escape") setEditId(null);
                    }}
                    disabled={busy}
                    autoFocus
                  />
                  <Input
                    className="h-7 w-36 text-sm"
                    placeholder="Note (optional)"
                    value={editNote}
                    onChange={(e) => setEditNote(e.target.value)}
                    disabled={busy}
                  />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy || !editPattern.trim()}
                    onClick={() => void saveEdit(r)}
                  >
                    <CheckIcon className="size-3.5 text-emerald-500" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => setEditId(null)}
                  >
                    <XIcon className="size-3.5" />
                  </Button>
                </div>
              ) : (
                <div key={r.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${
                      r.action === "allow"
                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                        : "bg-red-500/15 text-red-600 dark:text-red-400"
                    }`}
                  >
                    {r.action === "allow" ? "Allow" : "Intercept"}
                  </span>
                  <span className="shrink-0 text-muted-foreground text-xs">{TASK_RULE_KIND_LABEL[r.kind]}</span>
                  <code className="min-w-0 flex-1 truncate rounded bg-muted px-1.5 py-0.5 text-xs">{r.pattern}</code>
                  {r.note && (
                    <span className="max-w-[120px] shrink-0 truncate text-muted-foreground text-xs">{r.note}</span>
                  )}
                  <Switch checked={r.enabled} onCheckedChange={() => void toggle(r)} />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => startEdit(r)}
                  >
                    <PencilIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => void remove(r)}
                  >
                    <Trash2Icon className="size-3.5 text-red-500" />
                  </Button>
                </div>
              ),
            )}
          </div>
        ) : (
          <p className="text-muted-foreground text-sm">
            No task-level rule yet. An "intercept" match forbids testing; "allow" is an allowlist -- once configured,
            this task only permits assets that match an allow rule (with none configured the allowlist is not enabled).
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function targetPinDate(value?: string): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

// TargetGatePanel shows the live task target-gate switch, the block-rule
// warning when the gate is off, and the task's active/revoked target pins.
function TargetGatePanel({ taskId, enabledBlockRuleCount }: { taskId: string; enabledBlockRuleCount: number }) {
  const [pins, setPins] = React.useState<TargetPin[]>([]);
  const [mode, setMode] = React.useState<TargetGateMode>("auto");
  const [effective, setEffective] = React.useState(false);
  const [turbo, setTurbo] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const response = await api.targetPins(taskId);
      setPins(response.pins);
      setMode(response.mode);
      setEffective(response.effective);
      setTurbo(response.turbo ?? false);
    } catch {
      // Transient errors are ignored; the next refresh retries.
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function saveMode(next: TargetGateMode) {
    if (busy || next === mode) return;
    setBusy(true);
    setErr("");
    try {
      const response = await api.setTaskTargetGate(taskId, next);
      setMode(response.mode ?? next);
      setEffective(response.effective);
      await load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Updating the target gate failed");
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function saveTurbo(next: boolean) {
    if (busy || next === turbo) return;
    setBusy(true);
    setErr("");
    try {
      const response = await api.setTaskTurbo(taskId, next);
      setTurbo(response.turbo);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Updating Turbo mode failed");
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function revoke(pin: TargetPin) {
    if (busy) return;
    setBusy(true);
    setErr("");
    try {
      await api.revokeTargetPin(taskId, pin.id);
      await load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Revoking the target pin failed");
      await load();
    } finally {
      setBusy(false);
    }
  }

  const warning = !effective && enabledBlockRuleCount > 0;

  return (
    <div className="flex flex-col gap-3 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2">
          <ShieldCheckIcon className="size-4 text-emerald-500" />
          <span className="font-medium text-sm">Network target gate</span>
        </div>
        <Switch
          checked={effective}
          onCheckedChange={(checked) => void saveMode(checked ? "on" : "off")}
          disabled={busy || loading}
          aria-label="Toggle the network target gate"
        />
        <NativeSelect
          size="sm"
          value={mode}
          onChange={(e) => void saveMode(e.target.value as TargetGateMode)}
          disabled={busy || loading}
          aria-label="Network target gate mode"
        >
          <NativeSelectOption value="auto">Auto</NativeSelectOption>
          <NativeSelectOption value="on">On</NativeSelectOption>
          <NativeSelectOption value="off">Off</NativeSelectOption>
        </NativeSelect>
        <span className="text-muted-foreground text-xs">
          {effective ? "On" : "Off"} ({mode})
        </span>
        {err && <span className="text-red-500 text-xs">{err}</span>}
      </div>
      <p className="text-muted-foreground text-xs">
        Auto turns the gate on for tasks with a declared scope; On always enforces target approval and pinned IPs; Off
        disables target approval and pinning for this task.
      </p>
      <div className="flex flex-wrap items-center gap-3 rounded-md border border-border/60 p-2">
        <span className="font-medium text-sm">Turbo mode</span>
        <Switch
          checked={turbo}
          onCheckedChange={(checked) => void saveTurbo(checked)}
          disabled={busy || loading}
          aria-label="Toggle Turbo mode"
        />
        <span className="text-muted-foreground text-xs">{turbo ? "On" : "Off"}</span>
        {turbo && (
          <span className="text-amber-700 text-xs dark:text-amber-400">
            Routine approvals are recorded as decided_by=turbo
          </span>
        )}
      </div>
      <p className="text-muted-foreground text-xs">
        Turbo automatically approves routine target-gate requests and ask approvals with decided_by=turbo. It never
        overrides deny rules, possible-match asks, blocked target IPs/domains, or persistent changes to custom tools,
        MCP servers, or skills; those still wait for a human operator.
      </p>
      {warning && (
        <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-700 text-xs dark:text-amber-400">
          <AlertTriangleIcon className="mt-0.5 size-4 shrink-0" />
          <span>
            Target gate is off while {enabledBlockRuleCount} enabled block rule{enabledBlockRuleCount === 1 ? "" : "s"}{" "}
            exist. Those block rules will not be enforced for this task.
          </span>
        </div>
      )}
      <div className="flex flex-col gap-2">
        <div className="font-medium text-muted-foreground text-xs">Target pins</div>
        {pins.length === 0 ? (
          <p className="text-muted-foreground text-xs">
            No target pins yet. Approved hosts appear here with their pinned IP addresses.
          </p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Host</TableHead>
                <TableHead>Port</TableHead>
                <TableHead>Pinned IPs</TableHead>
                <TableHead>Created by</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pins.map((pin) => (
                <TableRow key={pin.id}>
                  <TableCell className="font-mono text-xs">{pin.host || pin.target_key}</TableCell>
                  <TableCell className="text-xs tabular-nums">{pin.port > 0 ? pin.port : "—"}</TableCell>
                  <TableCell className="font-mono text-xs">
                    {pin.pinned_ips.length > 0 ? pin.pinned_ips.join(", ") : "—"}
                  </TableCell>
                  <TableCell className="text-xs">{pin.created_by || "—"}</TableCell>
                  <TableCell>
                    {pin.revoked_at ? (
                      <span
                        className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-muted-foreground text-xs"
                        title={targetPinDate(pin.revoked_at)}
                      >
                        Revoked
                      </span>
                    ) : (
                      <span className="shrink-0 rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-600 text-xs dark:text-emerald-400">
                        Active
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                    {targetPinDate(pin.created_at)}
                  </TableCell>
                  <TableCell className="text-right">
                    {!pin.revoked_at && (
                      <Button size="sm" variant="outline" disabled={busy} onClick={() => void revoke(pin)}>
                        Revoke
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </div>
    </div>
  );
}
