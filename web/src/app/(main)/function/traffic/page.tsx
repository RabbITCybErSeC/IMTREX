"use client";

import * as React from "react";

import {
  ArrowDownWideNarrowIcon,
  ArrowUpNarrowWideIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  DownloadIcon,
  EraserIcon,
  FilterXIcon,
  ListChecksIcon,
  Loader2Icon,
  PlayIcon,
  RadioTowerIcon,
  SearchIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { LinkTrafficDialog } from "@/components/link-traffic-dialog";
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
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api, http } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import type { TrafficDetail, TrafficExchange, TrafficHost, TrafficResp } from "@/lib/types";
import { cn } from "@/lib/utils";

import { TrafficHooksPanel } from "./hooks-panel";

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function fmtBytes(n: number) {
  if (n <= 0) return "0 B";
  // GB matters for the reclaimed-space figure a full purge reports; a capture-heavy
  // instance can hand back several.
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  const v = n / 1024 ** i;
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

function statusTone(status: number) {
  if (status >= 500) return "text-red-500";
  if (status >= 400) return "text-amber-500";
  if (status >= 300) return "text-blue-500";
  if (status >= 200) return "text-emerald-500";
  return "text-muted-foreground";
}

function MethodBadge({ method }: { method: string }) {
  return <Badge className="shrink-0 font-mono">{method}</Badge>;
}

// Older captures may predate Host persistence because net/http keeps Host
// outside Request.Header. Fill it for display while newly recorded traffic is
// fixed at the recorder layer as well.
function requestWithHost(raw: string, exchange: TrafficExchange): string {
  if (!raw.trim() || /^host\s*:/im.test(raw)) return raw;
  let host = exchange.host;
  try {
    host = new URL(exchange.url).host || host;
  } catch {
    // Relative or legacy URLs fall back to the indexed host.
  }
  const newline = raw.includes("\r\n") ? "\r\n" : "\n";
  const firstLineEnd = raw.indexOf(newline);
  if (firstLineEnd < 0) return `${raw}${newline}Host: ${host}`;
  return `${raw.slice(0, firstLineEnd + newline.length)}Host: ${host}${newline}${raw.slice(firstLineEnd + newline.length)}`;
}

// Fixed method set (server filters exact-match); avoids deriving options from a
// single page, which would only ever list the methods on that page.
const METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
const PAGE_SIZES = [25, 50, 100, 200];
type HostCountSortDirection = "asc" | "desc";

// Server-sortable columns. The list is sent to the backend verbatim as `sort`,
// which whitelists these same names, so keep them in sync with traffic.Page.
const SORT_FIELDS = ["ts", "status", "resp_len"] as const;
type SortField = (typeof SORT_FIELDS)[number];
const SORT_STORAGE_KEY = "traffic-sort";

type StreamDirectionFilter = "all" | "c2s" | "s2c";
type RewrittenFilter = "all" | "rewritten" | "original";

type TrafficExchangeRow = TrafficExchange & {
  rewritten?: boolean;
  rewrite_rule_ids?: string[];
};

type TrafficRespWithRewrite = Omit<TrafficResp, "exchanges"> & {
  exchanges?: TrafficExchangeRow[];
};

interface TrafficStreamMessage {
  seq: number;
  type?: string;
  direction?: string;
  exchange_id?: string;
  task_id?: string;
  ts?: number;
  host?: string;
  method?: string;
  url?: string;
  status?: number;
  req_len?: number;
  resp_len?: number;
  dropped?: number;
}

interface TrafficStreamResp {
  messages?: TrafficStreamMessage[];
  cursor?: number;
}

interface TrafficReplayResponse {
  status?: number;
  status_text?: string;
  headers?: Record<string, string | string[]>;
  body?: string;
  duration_ms?: number;
  method?: string;
  url?: string;
}

interface TrafficHARImportResult {
  imported: number;
  skipped: number;
  failed: number;
  errors?: string[];
}

interface TrafficHARDocument {
  log?: {
    entries?: unknown[];
    _truncated?: boolean;
    _truncatedReason?: string;
    _totalMatched?: number;
  };
}

function hasTruncatedPreview(raw?: string) {
  return Boolean(raw?.includes("@blob sha256:"));
}

function formatReplayResponse(result: TrafficReplayResponse) {
  const statusLine = result.status_text ? `HTTP ${result.status_text}` : `HTTP ${result.status ?? 0}`;
  const headerLines = Object.entries(result.headers ?? {})
    .map(([name, value]) => `${name}: ${Array.isArray(value) ? value.join(", ") : value}`)
    .join("\n");
  return `${statusLine}\n${headerLines}${headerLines ? "\n" : ""}\n${result.body ?? ""}`;
}

// Status-class buckets for the filter dropdown; the value is sent as `status`,
// which the backend reads as either an exact code or an "Nxx" class band.
const STATUS_BUCKETS = ["2xx", "3xx", "4xx", "5xx"];

export default function TrafficPage() {
  const [selectedFlows, setSelectedFlows] = React.useState<Set<string>>(() => new Set());
  const [linking, setLinking] = React.useState(false);
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);
  const [host, setHost] = React.useState(""); // raw host input
  const [hostQ, setHostQ] = React.useState(""); // debounced → server
  const [query, setQuery] = React.useState(""); // raw free-text input
  const [queryQ, setQueryQ] = React.useState(""); // debounced → server
  const [method, setMethod] = React.useState("all");

  // Advanced filters (issue #177): response-body content, path, status class and
  // response-size range. Text inputs are debounced like host/query; the status
  // select applies immediately.
  const [body, setBody] = React.useState("");
  const [bodyQ, setBodyQ] = React.useState("");
  const [path, setPath] = React.useState("");
  const [pathQ, setPathQ] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [rewrittenFilter, setRewrittenFilter] = React.useState<RewrittenFilter>("all");
  const [respMin, setRespMin] = React.useState("");
  const [respMinQ, setRespMinQ] = React.useState("");
  const [respMax, setRespMax] = React.useState("");
  const [respMaxQ, setRespMaxQ] = React.useState("");
  const [sort, setSort] = useStoredSortPreference<SortField>(SORT_STORAGE_KEY, SORT_FIELDS, "ts", "desc");

  const [traffic, setTraffic] = React.useState<TrafficRespWithRewrite | null>(null);
  const [selected, setSelected] = React.useState<TrafficExchange | null>(null);
  const [detail, setDetail] = React.useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [streamDirection, setStreamDirection] = React.useState<StreamDirectionFilter>("all");
  const [streamMessages, setStreamMessages] = React.useState<TrafficStreamMessage[]>([]);
  const [streamLoading, setStreamLoading] = React.useState(false);
  const [applyRules, setApplyRules] = React.useState(false);
  const [replaying, setReplaying] = React.useState(false);
  const [replayResult, setReplayResult] = React.useState<TrafficReplayResponse | null>(null);
  const [replayError, setReplayError] = React.useState("");
  const [importingHar, setImportingHar] = React.useState(false);
  const [exportingHar, setExportingHar] = React.useState(false);
  const harInputRef = React.useRef<HTMLInputElement | null>(null);

  const [hosts, setHosts] = React.useState<TrafficHost[]>([]); // target picker
  const [selectedHosts, setSelectedHosts] = React.useState<string[]>([]); // checked in picker
  const [pickerOpen, setPickerOpen] = React.useState(false);
  const [hostCountSortDirection, setHostCountSortDirection] = React.useState<HostCountSortDirection>("desc");

  const [deleteMode, setDeleteMode] = React.useState<"filter" | "selected" | "all" | null>(null); // null = dialog closed
  const [deleting, setDeleting] = React.useState(false);
  const [reloadTick, setReloadTick] = React.useState(0); // manual refetch trigger

  // Debounce both filters so we don't refetch on every keystroke.
  React.useEffect(() => {
    const t = setTimeout(() => setHostQ(host.trim()), 300);
    return () => clearTimeout(t);
  }, [host]);
  React.useEffect(() => {
    const t = setTimeout(() => setQueryQ(query.trim()), 300);
    return () => clearTimeout(t);
  }, [query]);
  React.useEffect(() => {
    const t = setTimeout(() => setBodyQ(body.trim()), 300);
    return () => clearTimeout(t);
  }, [body]);
  React.useEffect(() => {
    const t = setTimeout(() => setPathQ(path.trim()), 300);
    return () => clearTimeout(t);
  }, [path]);
  React.useEffect(() => {
    const t = setTimeout(() => setRespMinQ(respMin.trim()), 300);
    return () => clearTimeout(t);
  }, [respMin]);
  React.useEffect(() => {
    const t = setTimeout(() => setRespMaxQ(respMax.trim()), 300);
    return () => clearTimeout(t);
  }, [respMax]);

  const hasAdvancedFilter =
    Boolean(bodyQ || pathQ || respMinQ || respMaxQ) || statusFilter !== "all" || rewrittenFilter !== "all";
  const resetAdvancedFilters = () => {
    setBody("");
    setBodyQ("");
    setPath("");
    setPathQ("");
    setStatusFilter("all");
    setRewrittenFilter("all");
    setRespMin("");
    setRespMinQ("");
    setRespMax("");
    setRespMaxQ("");
  };

  // Any filter/size/sort change resets to the first page.
  // biome-ignore lint/correctness/useExhaustiveDependencies: these values intentionally trigger a page reset.
  React.useEffect(() => {
    setPage(0);
  }, [hostQ, queryQ, method, size, bodyQ, pathQ, statusFilter, rewrittenFilter, respMinQ, respMaxQ, sort]);

  // Load the current page. Auto-refresh only on page 0 (newest) so paging back
  // through history isn't yanked out from under the user.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadTick is an explicit manual-refetch trigger.
  React.useEffect(() => {
    let alive = true;
    const load = () => {
      const params = new URLSearchParams({ page: String(page), size: String(size) });
      if (hostQ) params.set("host", hostQ);
      if (method && method !== "all") params.set("method", method);
      if (queryQ) params.set("q", queryQ);
      if (bodyQ) params.set("body", bodyQ);
      if (pathQ) params.set("path", pathQ);
      if (statusFilter && statusFilter !== "all") params.set("status", statusFilter);
      if (rewrittenFilter !== "all") params.set("rewritten", rewrittenFilter);
      if (respMinQ) params.set("resp_min", respMinQ);
      if (respMaxQ) params.set("resp_max", respMaxQ);
      if (sort.field) params.set("sort", sort.field);
      if (sort.direction) params.set("order", sort.direction);
      http<TrafficRespWithRewrite>(`/traffic?${params.toString()}`)
        .then((r) => {
          if (alive) setTraffic(r);
        })
        .catch(() => {
          // Keep the last successful snapshot during transient refresh failures.
        });
      api
        .trafficHosts()
        .then((r) => {
          if (alive) setHosts(r.hosts ?? []);
        })
        .catch(() => {
          // Keep the last successful host list during transient refresh failures.
        });
    };
    load();
    const t = setInterval(() => {
      if (page !== 0) return; // only auto-refresh the newest page
      load();
    }, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [
    page,
    size,
    hostQ,
    method,
    queryQ,
    bodyQ,
    pathQ,
    statusFilter,
    rewrittenFilter,
    respMinQ,
    respMaxQ,
    sort,
    reloadTick,
  ]);

  // Delete traffic for the current host filter (substring) or the checked
  // hosts (exact batch), then refetch.
  const allSelected = hosts.length > 0 && hosts.every((h) => selectedHosts.includes(h.host));
  const sortedHosts = React.useMemo(
    () =>
      [...hosts].sort((a, b) => {
        const countOrder = hostCountSortDirection === "asc" ? a.count - b.count : b.count - a.count;
        return countOrder || a.host.localeCompare(b.host);
      }),
    [hosts, hostCountSortDirection],
  );

  // "Clear" for the unfiltered purge, "Delete" for the host-scoped ones — the dialog's
  // title and its confirm button both follow from which is in play.
  const deleteVerb = deleteMode === "all" ? "Clear" : "Delete";
  const deleteTitle = deleteMode
    ? {
        all: "Clear every traffic record?",
        selected: `Delete all traffic of the ${selectedHosts.length} selected targets?`,
        filter: "Delete all traffic of this target?",
      }[deleteMode]
    : "";

  // `reclaimed` only comes back from the full purge; the host-scoped deletions
  // report the row count alone.
  const requestDelete = (mode: "filter" | "selected" | "all"): Promise<{ deleted: number; reclaimed?: number }> => {
    if (mode === "all") return api.trafficDeleteAll();
    if (mode === "selected") return api.trafficDeleteHosts(selectedHosts);
    return api.trafficDeleteHost(hostQ);
  };

  const confirmDelete = () => {
    if (!deleteMode) return;
    setDeleting(true);
    const mode = deleteMode;
    requestDelete(mode)
      .then((r) => {
        setDeleteMode(null);
        setSelected(null);
        setDetail(null);
        if (mode !== "filter") {
          setSelectedHosts([]);
          setPickerOpen(false);
        }
        if (mode === "all") {
          // Reclaimed space is the whole point of compacting an emptied index, so say so.
          const reclaimed = r.reclaimed ?? 0;
          const freed = reclaimed > 0 ? `, freeing ${fmtBytes(reclaimed)} of storage` : "";
          toast.success(`${r.deleted} traffic records were cleared${freed}`);
        }
        setPage(0);
        setReloadTick((t) => t + 1);
      })
      .catch((e) => {
        // Keep the confirmation open so the user can retry a failed deletion.
        if (mode === "all") toast.error(`Clearing failed: ${(e as Error).message}`);
      })
      .finally(() => setDeleting(false));
  };

  // Lazy-load the raw request/response for the selected exchange.
  React.useEffect(() => {
    if (!selected) {
      setDetail(null);
      return;
    }
    let alive = true;
    setDetailLoading(true);
    setDetail(null);
    api
      .trafficExchange(selected.id)
      .then((d) => {
        if (alive) setDetail(d);
      })
      .catch(() => {
        if (alive) setDetail({ req: "(the message could not be loaded)", resp: "" });
      })
      .finally(() => {
        if (alive) setDetailLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [selected]);

  // Load the live traffic stream snapshot for the Stream tab, refreshing while
  // the detail sheet is open and respecting the Client->Server / Server->Client
  // direction filter.
  React.useEffect(() => {
    if (!selected) {
      setStreamMessages([]);
      setStreamLoading(false);
      return;
    }
    let alive = true;
    const directionQuery = streamDirection === "all" ? "" : `&direction=${streamDirection}`;
    const load = (showLoading: boolean) => {
      if (showLoading) setStreamLoading(true);
      http<TrafficStreamResp>(`/traffic/stream?limit=100${directionQuery}`)
        .then((response) => {
          if (alive) setStreamMessages(response.messages ?? []);
        })
        .catch(() => {
          // Keep the last snapshot on transient stream failures.
        })
        .finally(() => {
          if (alive && showLoading) setStreamLoading(false);
        });
    };
    load(true);
    const timer = setInterval(() => load(false), 3000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [selected, streamDirection]);

  // Toggle direction when re-clicking the active column, else sort the new column
  // newest/largest-first.
  const toggleSort = (field: SortField) =>
    setSort((prev) =>
      prev.field === field
        ? { field, direction: prev.direction === "asc" ? "desc" : "asc" }
        : { field, direction: "desc" },
    );

  const exchanges = React.useMemo<TrafficExchangeRow[]>(() => traffic?.exchanges ?? [], [traffic]);
  const total = traffic?.total ?? exchanges.length;
  const pageCount = Math.max(1, Math.ceil(total / size));
  const rangeStart = total === 0 ? 0 : page * size + 1;
  const rangeEnd = page * size + exchanges.length;
  const replayTruncated = hasTruncatedPreview(detail?.req) || hasTruncatedPreview(detail?.resp);

  // Reset the replay panel whenever a different exchange is opened.
  React.useEffect(() => {
    setApplyRules(false);
    setReplayResult(null);
    setReplayError("");
  }, []);

  const replaySelected = () => {
    if (!selected || replaying || replayTruncated) return;
    setReplaying(true);
    setReplayError("");
    setReplayResult(null);
    http<TrafficReplayResponse>("/traffic/replay", {
      method: "POST",
      body: JSON.stringify({ id: selected.id, apply_rules: applyRules }),
    })
      .then((result) => {
        setReplayResult(result);
        toast.success(`Replayed ${result.method ?? selected.method}: HTTP ${result.status ?? 0}`);
      })
      .catch((error) => {
        const message = (error as Error).message;
        setReplayError(message);
        toast.error(`Replay failed: ${message}`);
      })
      .finally(() => setReplaying(false));
  };

  const importHarFile = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (file.size > 32 * 1024 * 1024) {
      toast.error("The HAR file is larger than 32 MiB");
      return;
    }
    setImportingHar(true);
    file
      .text()
      .then((text) => http<TrafficHARImportResult>("/traffic/import/har", { method: "POST", body: text }))
      .then((result) => {
        const errors = result.errors ?? [];
        if (errors.length > 0) {
          toast.warning(
            `HAR import: ${result.imported} imported, ${result.skipped} skipped, ${result.failed} failed. First error: ${errors[0]}`,
          );
        } else {
          toast.success(`HAR import: ${result.imported} imported, ${result.skipped} skipped, ${result.failed} failed`);
        }
        setReloadTick((tick) => tick + 1);
      })
      .catch((error) => toast.error(`HAR import failed: ${(error as Error).message}`))
      .finally(() => setImportingHar(false));
  };

  const exportHar = () => {
    if (exportingHar) return;
    setExportingHar(true);
    const params = new URLSearchParams();
    if (hostQ) params.set("host", hostQ);
    if (method !== "all") params.set("method", method);
    if (queryQ) params.set("q", queryQ);
    if (bodyQ) params.set("body", bodyQ);
    if (pathQ) params.set("path", pathQ);
    if (statusFilter !== "all") params.set("status", statusFilter);
    if (respMinQ) params.set("resp_min", respMinQ);
    if (respMaxQ) params.set("resp_max", respMaxQ);
    if (sort.field) params.set("sort", sort.field);
    if (sort.direction) params.set("order", sort.direction);
    const queryString = params.toString();
    http<TrafficHARDocument>(`/traffic/export/har${queryString ? `?${queryString}` : ""}`)
      .then((harDocument) => {
        const log = harDocument.log ?? {};
        const entries = log.entries ?? [];
        const blob = new Blob([JSON.stringify(harDocument)], { type: "application/json" });
        const downloadURL = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = downloadURL;
        link.download = `imtrex-traffic-${new Date().toISOString().replace(/[:.]/g, "-")}.har`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(downloadURL);
        if (log._truncated) {
          toast.warning(
            `Exported ${entries.length} of ${log._totalMatched ?? entries.length} exchanges (${log._truncatedReason ?? "capped"})`,
          );
        } else {
          toast.success(`Exported ${entries.length} exchanges as HAR`);
        }
      })
      .catch((error) => toast.error(`HAR export failed: ${(error as Error).message}`))
      .finally(() => setExportingHar(false));
  };

  return (
    <Tabs defaultValue="traffic" className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">Traffic</h1>
          <p className="text-muted-foreground text-sm">The global recording proxy - every HTTP exchange</p>
        </div>
        <div className="flex items-center gap-4 text-sm">
          <span
            className={cn(
              "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-medium text-xs",
              traffic?.enabled
                ? "border-emerald-500/20 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                : "border-transparent bg-muted text-muted-foreground",
            )}
          >
            <RadioTowerIcon className="size-3.5" />
            {traffic?.enabled ? "Recording" : "Disabled"}
          </span>
          {traffic?.proxy && <span className="font-mono text-muted-foreground text-xs">{traffic.proxy}</span>}
          <span className="text-muted-foreground text-xs">
            <span className="tabular-nums">{traffic?.count ?? 0}</span> in total
          </span>
          <TabsList>
            <TabsTrigger value="traffic">Traffic</TabsTrigger>
            <TabsTrigger value="hooks">Hooks</TabsTrigger>
          </TabsList>
        </div>
      </div>

      <TabsContent value="traffic" className="flex min-h-0 flex-1 flex-col gap-4">
        {/* Toolbar */}
        <div className="flex flex-wrap items-center gap-2">
          <Popover open={pickerOpen} onOpenChange={setPickerOpen}>
            <PopoverTrigger asChild>
              <Button variant="outline" size="sm" className="h-8">
                <ListChecksIcon className="size-3.5" />
                {selectedHosts.length > 0 ? `Selected targets (${selectedHosts.length})` : "Pick targets..."}
              </Button>
            </PopoverTrigger>
            <PopoverContent
              className="w-[calc(100vw-2rem)] p-0 data-closed:animate-none data-open:animate-none sm:w-80"
              align="start"
              collisionPadding={16}
            >
              <div className="flex items-center justify-between border-b px-3 py-2">
                <span className="font-medium text-muted-foreground text-xs">Bulk delete by target</span>
                <div className="flex items-center gap-1">
                  {hosts.length > 0 && (
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => setHostCountSortDirection((current) => (current === "desc" ? "asc" : "desc"))}
                          aria-label={
                            hostCountSortDirection === "desc"
                              ? "The packet count is descending; click for ascending"
                              : "The packet count is ascending; click for descending"
                          }
                        >
                          {hostCountSortDirection === "desc" ? <ArrowDownWideNarrowIcon /> : <ArrowUpNarrowWideIcon />}
                        </Button>
                      </TooltipTrigger>
                      <TooltipContent>
                        {hostCountSortDirection === "desc" ? "Descending" : "Ascending"} by packet count
                      </TooltipContent>
                    </Tooltip>
                  )}
                  {hosts.length > 0 && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-6 px-2 text-xs"
                      onClick={() => setSelectedHosts(allSelected ? [] : hosts.map((h) => h.host))}
                    >
                      {allSelected ? "Clear the selection" : "Select all"}
                    </Button>
                  )}
                </div>
              </div>
              <div className="max-h-64 overflow-y-auto">
                {hosts.length === 0 ? (
                  <div className="px-3 py-6 text-center text-muted-foreground text-xs">No traffic record yet</div>
                ) : (
                  sortedHosts.map((h, index) => (
                    <label
                      key={h.host}
                      htmlFor={`traffic-host-${index}`}
                      className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-xs hover:bg-accent"
                    >
                      <Checkbox
                        id={`traffic-host-${index}`}
                        checked={selectedHosts.includes(h.host)}
                        onCheckedChange={() =>
                          setSelectedHosts((prev) =>
                            prev.includes(h.host) ? prev.filter((x) => x !== h.host) : [...prev, h.host],
                          )
                        }
                      />
                      <span className="truncate font-mono">{h.host}</span>
                      <span className="ml-auto shrink-0 text-muted-foreground tabular-nums">{h.count}</span>
                    </label>
                  ))
                )}
              </div>
              <div className="border-t p-2">
                <Button
                  variant="destructive"
                  size="sm"
                  className="w-full"
                  disabled={selectedHosts.length === 0}
                  onClick={() => {
                    setDeleteMode("selected");
                    setPickerOpen(false);
                  }}
                >
                  Delete the selected ({selectedHosts.length})
                </Button>
              </div>
            </PopoverContent>
          </Popover>
          <div className="relative w-48">
            <Input placeholder="host…" value={host} onChange={(e) => setHost(e.target.value)} className="h-8" />
          </div>
          <Button
            variant="destructive"
            size="sm"
            className="h-8"
            disabled={!hostQ || deleting}
            title={hostQ ? undefined : "Pick a target on the left or type a host first"}
            onClick={() => setDeleteMode("filter")}
          >
            <Trash2Icon className="size-3.5" />
            Delete this target
          </Button>
          {/* Outline rather than a second destructive button: this one ignores every
            filter, so it must not look one mis-click away from "Delete this target". */}
          <Button
            variant="outline"
            size="sm"
            className="h-8 text-destructive hover:bg-destructive/10 hover:text-destructive"
            disabled={!traffic?.count || deleting}
            title={
              traffic?.count
                ? "Delete every traffic record and compact the storage"
                : "There is no traffic record right now"
            }
            onClick={() => setDeleteMode("all")}
          >
            <EraserIcon className="size-3.5" />
            Clear everything
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="h-8"
            disabled={importingHar}
            title="Import a HAR 1.2 file"
            onClick={() => harInputRef.current?.click()}
          >
            {importingHar ? <Loader2Icon className="size-3.5 animate-spin" /> : <UploadIcon className="size-3.5" />}
            Import HAR
          </Button>
          <input
            ref={harInputRef}
            type="file"
            accept=".har,.json,application/json"
            className="hidden"
            onChange={importHarFile}
          />
          <Button
            variant="outline"
            size="sm"
            className="h-8"
            disabled={exportingHar}
            title="Export the filtered traffic as a HAR 1.2 file"
            onClick={exportHar}
          >
            {exportingHar ? <Loader2Icon className="size-3.5 animate-spin" /> : <DownloadIcon className="size-3.5" />}
            Export HAR
          </Button>
          <div className="relative max-w-sm flex-1">
            <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Search everything (URL / method / type / status code...)"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="h-8 pl-8"
            />
          </div>
          <Select value={method} onValueChange={setMethod}>
            <SelectTrigger size="sm" className="w-32">
              <SelectValue placeholder="Method" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All methods</SelectItem>
              {METHODS.map((m) => (
                <SelectItem key={m} value={m}>
                  {m}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={String(size)} onValueChange={(v) => setSize(Number(v))}>
            <SelectTrigger size="sm" className="w-28">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PAGE_SIZES.map((n) => (
                <SelectItem key={n} value={String(n)}>
                  {n} / page
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <div className="ml-auto flex items-center gap-2 text-muted-foreground text-xs">
            <span className="tabular-nums">
              {rangeStart}–{rangeEnd} / {total}
            </span>
            <Button
              variant="outline"
              size="icon"
              className="size-8"
              disabled={page <= 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
            >
              <ChevronLeftIcon />
            </Button>
            <span className="tabular-nums">
              {page + 1} / {pageCount}
            </span>
            <Button
              variant="outline"
              size="icon"
              className="size-8"
              disabled={page + 1 >= pageCount}
              onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}
            >
              <ChevronRightIcon />
            </Button>
          </div>
        </div>

        {/* Advanced filters (issue #177): narrow 660k+ exchanges down to the one packet. */}
        <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/30 px-2 py-1.5">
          <span className="pl-1 font-medium text-muted-foreground text-xs">Advanced filters</span>
          <div className="relative w-56">
            <Input
              placeholder="Response content (a body keyword, 3 characters or more)"
              value={body}
              onChange={(e) => setBody(e.target.value)}
              className="h-8"
            />
          </div>
          <div className="relative w-52">
            <Input
              placeholder="Path (such as /api/user/...)"
              value={path}
              onChange={(e) => setPath(e.target.value)}
              className="h-8"
            />
          </div>
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger size="sm" className="w-28">
              <SelectValue placeholder="Status code" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All status codes</SelectItem>
              {STATUS_BUCKETS.map((s) => (
                <SelectItem key={s} value={s}>
                  {s}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={rewrittenFilter} onValueChange={(value) => setRewrittenFilter(value as RewrittenFilter)}>
            <SelectTrigger size="sm" className="w-36">
              <SelectValue placeholder="Rewrite state" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All traffic</SelectItem>
              <SelectItem value="rewritten">Rewritten only</SelectItem>
              <SelectItem value="original">Original only</SelectItem>
            </SelectContent>
          </Select>
          <div className="flex items-center gap-1 text-muted-foreground text-xs">
            <span>Response length</span>
            <Input
              type="number"
              min={0}
              placeholder="min (B)"
              value={respMin}
              onChange={(e) => setRespMin(e.target.value)}
              className="h-8 w-24"
            />
            <span>–</span>
            <Input
              type="number"
              min={0}
              placeholder="max (B)"
              value={respMax}
              onChange={(e) => setRespMax(e.target.value)}
              className="h-8 w-24"
            />
          </div>
          {hasAdvancedFilter ? (
            <Button variant="ghost" size="sm" className="h-8" onClick={resetAdvancedFilters}>
              <FilterXIcon className="size-3.5" />
              Clear the filters
            </Button>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground text-sm">{selectedFlows.size} traffic entries selected</span>
          <Button variant="outline" size="sm" disabled={selectedFlows.size === 0} onClick={() => setLinking(true)}>
            Link to a finding
          </Button>
          {selectedFlows.size > 0 ? (
            <Button variant="ghost" size="sm" onClick={() => setSelectedFlows(new Set())}>
              Clear the selection
            </Button>
          ) : null}
        </div>
        {/* History table */}
        <div className="flex h-[calc(100vh-15rem)] min-h-0 flex-col">
          <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
            <div className="min-h-0 flex-1 overflow-auto">
              <Table>
                <TableHeader className="sticky top-0 z-10 bg-card">
                  <TableRow>
                    <TableHead className="w-10">
                      <Checkbox
                        aria-label="Select the traffic on this page"
                        checked={exchanges.length > 0 && exchanges.every((e) => selectedFlows.has(e.id))}
                        onCheckedChange={(checked) =>
                          setSelectedFlows((previous) => {
                            const next = new Set(previous);
                            for (const e of exchanges) {
                              if (checked === true) next.add(e.id);
                              else next.delete(e.id);
                            }
                            return next;
                          })
                        }
                      />
                    </TableHead>
                    <SortableHead
                      field="ts"
                      label="Time"
                      activeField={sort.field}
                      direction={sort.direction}
                      onSort={toggleSort}
                      className="w-36"
                    />
                    <TableHead className="w-44">host</TableHead>
                    <TableHead className="w-20">Method</TableHead>
                    <TableHead>URL</TableHead>
                    <SortableHead
                      field="status"
                      label="Status code"
                      activeField={sort.field}
                      direction={sort.direction}
                      onSort={toggleSort}
                      className="w-20"
                    />
                    <TableHead className="w-36">content-type</TableHead>
                    <SortableHead
                      field="resp_len"
                      label="Response length"
                      activeField={sort.field}
                      direction={sort.direction}
                      onSort={toggleSort}
                      align="right"
                      className="w-24 text-right"
                    />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {exchanges.map((e) => (
                    <TableRow
                      key={e.id}
                      className={cn("cursor-pointer", selected?.id === e.id && "bg-accent hover:bg-accent")}
                      onClick={() => setSelected(e)}
                    >
                      <TableCell>
                        <Checkbox
                          aria-label={`Select the traffic ${e.id}`}
                          checked={selectedFlows.has(e.id)}
                          onClick={(event) => event.stopPropagation()}
                          onCheckedChange={(checked) =>
                            setSelectedFlows((previous) => {
                              const next = new Set(previous);
                              if (checked === true) next.add(e.id);
                              else next.delete(e.id);
                              return next;
                            })
                          }
                        />
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs tabular-nums">{fmtTime(e.ts)}</TableCell>
                      <TableCell className="font-mono text-xs">{e.host}</TableCell>
                      <TableCell>
                        <MethodBadge method={e.method} />
                      </TableCell>
                      <TableCell className="max-w-0">
                        <div className="flex items-center gap-1.5">
                          {e.rewritten ? (
                            <Badge
                              variant="secondary"
                              className="shrink-0 font-mono text-[10px]"
                              title={
                                e.rewrite_rule_ids && e.rewrite_rule_ids.length > 0
                                  ? `Rewritten by rules ${e.rewrite_rule_ids.join(", ")}`
                                  : "Rewritten by a capture rule"
                              }
                            >
                              REWRITTEN
                            </Badge>
                          ) : null}
                          <span className="block truncate font-mono text-xs">{e.url}</span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <span className={cn("font-mono font-semibold text-xs tabular-nums", statusTone(e.status))}>
                          {e.status}
                        </span>
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">{e.content_type}</TableCell>
                      <TableCell className="text-right text-xs tabular-nums">{fmtBytes(e.resp_len)}</TableCell>
                    </TableRow>
                  ))}
                  {exchanges.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={8} className="py-12 text-center text-muted-foreground text-sm">
                        {traffic === null ? "Loading..." : "No traffic matches."}
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </div>
          </Card>
        </div>

        {linking ? (
          <LinkTrafficDialog
            trafficIds={[...selectedFlows]}
            onClose={() => setLinking(false)}
            onBound={() => setSelectedFlows(new Set())}
          />
        ) : null}
        <Sheet open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}>
          <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
            {selected && (
              <>
                <SheetHeader className="border-b px-5 py-4">
                  <div className="flex items-center gap-2 pr-8">
                    <MethodBadge method={selected.method} />
                    <Badge variant="secondary" className={cn("font-mono tabular-nums", statusTone(selected.status))}>
                      {selected.status}
                    </Badge>
                    <span className="ml-auto text-muted-foreground text-xs tabular-nums">{fmtTime(selected.ts)}</span>
                  </div>
                  <SheetTitle className="break-all font-mono">{selected.host}</SheetTitle>
                  <SheetDescription className="break-all font-mono">{selected.url}</SheetDescription>
                </SheetHeader>
                <Tabs defaultValue="request" className="min-h-0 flex-1 gap-0">
                  <TabsList className="mx-5 mt-4 grid w-auto grid-cols-4">
                    <TabsTrigger value="request">Request</TabsTrigger>
                    <TabsTrigger value="response">Response</TabsTrigger>
                    <TabsTrigger value="stream">Stream</TabsTrigger>
                    <TabsTrigger value="replay">Replay</TabsTrigger>
                  </TabsList>
                  <TabsContent value="request" className="min-h-0 overflow-auto">
                    {detailLoading ? (
                      <div className="flex items-center gap-2 p-5 text-muted-foreground text-xs">
                        <Loader2Icon className="size-3.5 animate-spin" />
                        Loading the message...
                      </div>
                    ) : (
                      <HttpCodeBlock raw={requestWithHost(detail?.req ?? "", selected)} />
                    )}
                  </TabsContent>
                  <TabsContent value="response" className="min-h-0 overflow-auto">
                    {detailLoading ? (
                      <div className="flex items-center gap-2 p-5 text-muted-foreground text-xs">
                        <Loader2Icon className="size-3.5 animate-spin" />
                        Loading the message...
                      </div>
                    ) : (
                      <HttpCodeBlock raw={detail?.resp ?? ""} />
                    )}
                  </TabsContent>
                  <TabsContent value="stream" className="min-h-0 overflow-auto">
                    <div className="flex flex-wrap items-center gap-2 border-b px-5 py-3">
                      <span className="font-medium text-muted-foreground text-xs">Direction</span>
                      {(
                        [
                          ["all", "All"],
                          ["c2s", "Client->Server"],
                          ["s2c", "Server->Client"],
                        ] as const
                      ).map(([value, label]) => (
                        <Button
                          key={value}
                          type="button"
                          size="sm"
                          variant={streamDirection === value ? "default" : "outline"}
                          className="h-7 px-2 text-xs"
                          onClick={() => setStreamDirection(value)}
                        >
                          {label}
                        </Button>
                      ))}
                    </div>
                    {streamLoading && streamMessages.length === 0 ? (
                      <div className="flex items-center gap-2 p-5 text-muted-foreground text-xs">
                        <Loader2Icon className="size-3.5 animate-spin" />
                        Loading the stream...
                      </div>
                    ) : streamMessages.length === 0 ? (
                      <div className="p-5 text-muted-foreground text-xs">No stream messages recorded yet.</div>
                    ) : (
                      <div className="divide-y">
                        {streamMessages.map((message, index) => (
                          <div
                            key={`${message.seq}-${message.type ?? "message"}-${index}`}
                            className="flex items-center gap-2 px-5 py-2 text-xs"
                          >
                            <span className="w-12 shrink-0 font-mono text-muted-foreground tabular-nums">
                              #{message.seq}
                            </span>
                            {message.type === "meta" || (message.dropped ?? 0) > 0 ? (
                              <span className="text-amber-600 dark:text-amber-400">
                                {message.dropped ?? 0} stream messages dropped (original sequence numbers preserved)
                              </span>
                            ) : (
                              <>
                                <Badge variant="secondary" className="font-mono">
                                  {message.direction === "c2s" ? "C->S" : "S->C"}
                                </Badge>
                                <span className="font-medium font-mono">{message.method}</span>
                                <span className="truncate font-mono">{message.url}</span>
                                {message.status ? (
                                  <span className="ml-auto shrink-0 font-mono tabular-nums">{message.status}</span>
                                ) : null}
                              </>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </TabsContent>
                  <TabsContent value="replay" className="min-h-0 overflow-auto">
                    <div className="space-y-4 p-5">
                      <div className="flex items-start gap-2">
                        <Checkbox
                          id={`traffic-apply-rules-${selected.id}`}
                          checked={applyRules}
                          disabled={replaying}
                          onCheckedChange={(checked) => setApplyRules(checked === true)}
                        />
                        <div className="grid gap-1">
                          <label htmlFor={`traffic-apply-rules-${selected.id}`} className="font-medium text-sm">
                            Apply capture rewrite rules
                          </label>
                          <p className="text-muted-foreground text-xs">
                            Off by default. Replays bypass capture rewrite rules unless this is enabled.
                          </p>
                        </div>
                      </div>
                      {replayTruncated ? (
                        <p className="text-amber-600 text-xs dark:text-amber-400">
                          Replay is disabled because this exchange only has a truncated body preview loaded.
                        </p>
                      ) : null}
                      <Button
                        size="sm"
                        onClick={replaySelected}
                        disabled={detailLoading || replaying || replayTruncated}
                        title={replayTruncated ? "Truncated body previews cannot be replayed" : undefined}
                      >
                        {replaying ? (
                          <Loader2Icon className="size-3.5 animate-spin" />
                        ) : (
                          <PlayIcon className="size-3.5" />
                        )}
                        {replaying ? "Replaying..." : "Replay request"}
                      </Button>
                      {replayError ? <p className="text-destructive text-xs">{replayError}</p> : null}
                      {replayResult ? (
                        <div className="space-y-2">
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <Badge variant="secondary" className="font-mono tabular-nums">
                              {replayResult.status ?? 0}
                            </Badge>
                            <span className="font-mono text-muted-foreground">
                              {replayResult.method} {replayResult.url}
                            </span>
                            <span className="ml-auto text-muted-foreground tabular-nums">
                              {replayResult.duration_ms ?? 0} ms
                            </span>
                          </div>
                          <HttpCodeBlock raw={formatReplayResponse(replayResult)} />
                        </div>
                      ) : null}
                    </div>
                  </TabsContent>
                </Tabs>
              </>
            )}
          </SheetContent>
        </Sheet>

        <AlertDialog
          open={deleteMode !== null}
          onOpenChange={(o) => {
            if (!o) setDeleteMode(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{deleteTitle}</AlertDialogTitle>
              <AlertDialogDescription>
                {deleteMode === "all" && (
                  <>
                    This permanently deletes all{" "}
                    <span className="font-semibold tabular-nums">{traffic?.count ?? 0}</span> traffic records (including
                    the raw requests and responses), ignoring the current filters, and cannot be undone. Traffic
                    evidence already bound to a finding lives in a separate evidence store and is unaffected.
                    <br />
                    <span className="text-muted-foreground">
                      Clearing also compacts the storage, giving the disk space the index occupied back to the system;
                      traffic recording pauses briefly while it runs.
                    </span>
                  </>
                )}
                {deleteMode === "selected" && (
                  <>
                    This permanently deletes every traffic record (including the raw requests and responses) of the{" "}
                    <span className="font-semibold tabular-nums">{selectedHosts.length}</span> selected targets (
                    <span className="font-mono">
                      {selectedHosts.slice(0, 3).join(", ")}
                      {selectedHosts.length > 3 ? "…" : ""}
                    </span>
                    ) and cannot be undone.
                  </>
                )}
                {deleteMode === "filter" && (
                  <>
                    This permanently deletes every traffic record (including the raw requests and responses) whose host
                    contains <span className="font-mono font-semibold">{hostQ}</span> and cannot be undone.
                  </>
                )}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
              <AlertDialogAction
                onClick={(e) => {
                  e.preventDefault();
                  confirmDelete();
                }}
                disabled={deleting}
                className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              >
                {deleting ? `${deleteVerb}ing...` : `Confirm the ${deleteVerb.toLowerCase()}`}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </TabsContent>
      <TabsContent value="hooks" className="min-h-0 flex-1 overflow-auto">
        <TrafficHooksPanel />
      </TabsContent>
    </Tabs>
  );
}
