import { http } from "@/lib/api";
import type {
  Finding,
  FindingAssetTree,
  FindingGroupsPage,
  FindingStatus,
  FindingsPage,
  Severity,
} from "@/lib/types";

import type { ReportState, VerificationStatus } from "./finding-verification";

export interface FindingListFilters {
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string;
  query?: string;
  sort?: "severity" | "time";
  assetScope?: string;
  verification?: "all" | VerificationStatus;
}

function findingFilterParams(filters: FindingListFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.severity && filters.severity !== "all") params.set("severity", filters.severity);
  if (filters.status && filters.status !== "all") params.set("status", filters.status);
  if (filters.vulnclass && filters.vulnclass !== "all") params.set("vulnclass", filters.vulnclass);
  if (filters.task && filters.task !== "all") params.set("task_id", filters.task);
  if (filters.query?.trim()) params.set("q", filters.query.trim());
  if (filters.sort) params.set("sort", filters.sort);
  if (filters.assetScope) params.set("asset_scope", filters.assetScope);
  if (filters.verification && filters.verification !== "all") {
    params.set("verification_status", filters.verification);
  }
  return params;
}

export function findFindingsPage(filters: FindingListFilters & { page: number; pageSize: number }) {
  const params = findingFilterParams(filters);
  params.set("page", String(filters.page));
  params.set("limit", String(filters.pageSize));
  return http<FindingsPage>(`/exploration/findings?${params.toString()}`);
}

export function findFindingGroups(filters: FindingListFilters & { page: number; pageSize: number }) {
  const params = findingFilterParams(filters);
  params.set("page", String(filters.page));
  params.set("limit", String(filters.pageSize));
  return http<FindingGroupsPage>(`/exploration/findings/groups?${params.toString()}`);
}

export function findFindingAssetTree(filters: FindingListFilters) {
  return http<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(filters).toString()}`);
}

export function bulkUpdateFindings(request: {
  ids: string[];
  status?: FindingStatus;
  report_state?: ReportState;
}) {
  return http<{ updated: number }>("/findings/bulk", {
    method: "PATCH",
    body: JSON.stringify(request),
  });
}

export function patchFindingExtras(
  id: string,
  fields: {
    name?: string;
    vulnclass?: string;
    severity?: Severity;
    status?: FindingStatus;
    poe_level?: number;
    counterevidence?: string;
    confidence_rationale?: string;
    report_state?: ReportState;
  },
) {
  return http<Finding>(`/exploration/findings/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(fields),
  });
}

export async function downloadFindingsExport(options: {
  format: "md-single" | "md-zip" | "csv" | "json";
  scope: "filtered" | "all" | "selected";
  filters?: FindingListFilters;
  ids?: string[];
}) {
  const params = new URLSearchParams({ format: options.format, scope: options.scope });
  if (options.scope === "selected") {
    params.set("ids", (options.ids ?? []).join(","));
  } else if (options.scope === "filtered" && options.filters) {
    for (const [key, value] of findingFilterParams(options.filters)) params.set(key, value);
  }
  const token = typeof window === "undefined" ? null : localStorage.getItem("imtrex_token");
  const response = await fetch(`/api/exploration/findings/export?${params.toString()}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!response.ok) throw new Error(`export: ${response.status}`);
  const blob = await response.blob();
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = disposition.match(/filename="?([^"]+)"?/);
  const filename = match?.[1] ?? "findings-export";
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
