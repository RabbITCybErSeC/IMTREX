"use client";

import * as React from "react";

import { BuildingIcon, CheckIcon, ChevronDownIcon, SearchIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { en } from "@/i18n/en";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import type { Company } from "@/lib/types";
import { cn } from "@/lib/utils";

export const COMPANY_FILTER_STORAGE_KEY = "imtrex_company_filter";
export const COMPANY_FILTER_EVENT = "imtrex-company-filter-change";

const FINDINGS_LIST_PATHS = new Set([
  "/api/exploration/findings",
  "/api/exploration/findings/stats",
  "/api/exploration/findings/groups",
  "/api/exploration/findings/asset-tree",
  "/api/exploration/findings/export",
]);

let fetchInterceptorInstalled = false;

function readStoredCompanyID(): string {
  const raw = getLocalStorageValue(COMPANY_FILTER_STORAGE_KEY);
  if (!raw || !/^[1-9]\d*$/.test(raw)) {
    return "";
  }
  return raw;
}

function companyQueryParamForPath(pathname: string): string | null {
  if (FINDINGS_LIST_PATHS.has(pathname)) {
    return "company";
  }
  if (pathname === "/api/tasks" || pathname === "/api/traffic") {
    return "company";
  }
  if (pathname === "/api/assets" || pathname === "/api/assets/counts") {
    return "company_id";
  }
  return null;
}

export function installCompanyFetchInterceptor() {
  if (typeof window === "undefined" || fetchInterceptorInstalled) {
    return;
  }
  const originalFetch = window.fetch.bind(window);
  window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    const companyID = readStoredCompanyID();
    if (!companyID || (typeof input !== "string" && !(input instanceof URL))) {
      return originalFetch(input, init);
    }
    try {
      const rawURL = typeof input === "string" ? input : input.toString();
      const url = new URL(rawURL, window.location.origin);
      if (url.origin !== window.location.origin) {
        return originalFetch(input, init);
      }
      const param = companyQueryParamForPath(url.pathname);
      if (
        !param ||
        url.searchParams.has(param) ||
        url.searchParams.has("company") ||
        url.searchParams.has("company_id")
      ) {
        return originalFetch(input, init);
      }
      url.searchParams.set(param, companyID);
      return originalFetch(url.toString(), init);
    } catch {
      return originalFetch(input, init);
    }
  };
  fetchInterceptorInstalled = true;
}

function totalAssetCount(companies: Company[]): number {
  let total = 0;
  for (const company of companies) {
    total += company.asset_count ?? 0;
  }
  return total;
}

export function GlobalCompanySwitcher({ className }: { className?: string }) {
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [selectedID, setSelectedID] = React.useState("");
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");

  React.useEffect(() => {
    installCompanyFetchInterceptor();
    setSelectedID(readStoredCompanyID());
    api
      .companies()
      .then(setCompanies)
      .catch(() => undefined);
    const handleStorage = (event: StorageEvent) => {
      if (event.key === COMPANY_FILTER_STORAGE_KEY) {
        setSelectedID(readStoredCompanyID());
      }
    };
    window.addEventListener("storage", handleStorage);
    return () => window.removeEventListener("storage", handleStorage);
  }, []);

  const selectedCompany = React.useMemo(
    () => companies.find((company) => String(company.id) === selectedID),
    [companies, selectedID],
  );
  const filteredCompanies = React.useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) {
      return companies;
    }
    return companies.filter((company) => company.name.toLowerCase().includes(needle));
  }, [companies, query]);

  function selectCompany(id: string) {
    setSelectedID(id);
    if (id) {
      setLocalStorageValue(COMPANY_FILTER_STORAGE_KEY, id);
    } else {
      try {
        window.localStorage.removeItem(COMPANY_FILTER_STORAGE_KEY);
      } catch {
        // Ignore storage failures in private browsing modes.
      }
    }
    setOpen(false);
    setQuery("");
    window.dispatchEvent(new CustomEvent(COMPANY_FILTER_EVENT, { detail: id }));
    window.location.reload();
  }

  return (
    <div className={cn("flex flex-col gap-1", className)}>
      <span className="px-1 font-medium text-[10px] text-muted-foreground uppercase tracking-wide">Company</span>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button variant="outline" size="sm" className="h-8 w-full justify-between gap-2 px-2 text-xs">
            <span className="flex min-w-0 items-center gap-1.5">
              <BuildingIcon className="size-3.5 shrink-0" />
              <span className="truncate">{selectedCompany?.name ?? en.common.allCompanies}</span>
            </span>
            <span className="flex shrink-0 items-center gap-1">
              {selectedCompany ? <Badge variant="secondary">{selectedCompany.asset_count ?? 0}</Badge> : null}
              <ChevronDownIcon className="size-3.5 text-muted-foreground" />
            </span>
          </Button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-64 p-2">
          <div className="relative">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder={en.common.searchCompanies}
              className="h-8 pl-7 text-xs"
            />
          </div>
          <div className="flex max-h-72 flex-col gap-0.5 overflow-y-auto">
            <button
              type="button"
              onClick={() => selectCompany("")}
              className={cn(
                "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-xs hover:bg-accent",
                selectedID === "" && "bg-accent",
              )}
            >
              <span className="flex min-w-0 items-center gap-1.5">
                <span className="flex size-4 shrink-0 items-center justify-center">
                  {selectedID === "" ? <CheckIcon className="size-3.5" /> : null}
                </span>
                <span className="truncate font-medium">{en.common.allCompanies}</span>
              </span>
              <Badge variant="secondary">{totalAssetCount(companies)}</Badge>
            </button>
            {filteredCompanies.map((company) => {
              const id = String(company.id);
              const active = selectedID === id;
              return (
                <button
                  key={company.id}
                  type="button"
                  onClick={() => selectCompany(id)}
                  className={cn(
                    "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-xs hover:bg-accent",
                    active && "bg-accent",
                  )}
                >
                  <span className="flex min-w-0 items-center gap-1.5">
                    <span className="flex size-4 shrink-0 items-center justify-center">
                      {active ? <CheckIcon className="size-3.5" /> : null}
                    </span>
                    <span className="truncate">{company.name}</span>
                  </span>
                  <Badge variant="secondary">{company.asset_count ?? 0}</Badge>
                </button>
              );
            })}
            {filteredCompanies.length === 0 ? (
              <p className="px-2 py-4 text-center text-muted-foreground text-xs">No company matches</p>
            ) : null}
          </div>
        </PopoverContent>
      </Popover>
    </div>
  );
}

if (typeof window !== "undefined") {
  installCompanyFetchInterceptor();
}
