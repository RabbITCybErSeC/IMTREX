"use client";

import * as React from "react";

export type NavigationHistoryValues = Record<string, string>;

const MAX_HISTORY_VALUE_LENGTH = 2048;

export function sanitizeHistoryValue(value: unknown): string | null {
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : null;
  }
  if (typeof value === "boolean") {
    return value ? "1" : "0";
  }
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  return trimmed.slice(0, MAX_HISTORY_VALUE_LENGTH);
}

export function readHistoryValues(search: string, keys: readonly string[]): NavigationHistoryValues {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const values: NavigationHistoryValues = {};
  for (const key of keys) {
    const value = params.get(key);
    if (value !== null && value !== "") {
      values[key] = value.slice(0, MAX_HISTORY_VALUE_LENGTH);
    }
  }
  return values;
}

export function buildHistorySearch(currentSearch: string, updates: Record<string, unknown>): string {
  const params = new URLSearchParams(currentSearch.startsWith("?") ? currentSearch.slice(1) : currentSearch);
  for (const [key, raw] of Object.entries(updates)) {
    const value = sanitizeHistoryValue(raw);
    if (value === null) {
      params.delete(key);
    } else {
      params.set(key, value);
    }
  }
  const next = params.toString();
  return next ? `?${next}` : "";
}

export function applyHistorySearch(updates: Record<string, unknown>, options?: { replace?: boolean }): string {
  if (typeof window === "undefined") {
    return "";
  }
  const search = buildHistorySearch(window.location.search, updates);
  const url = `${window.location.pathname}${search}${window.location.hash}`;
  if (options?.replace) {
    window.history.replaceState(window.history.state, "", url);
  } else {
    window.history.pushState(window.history.state, "", url);
  }
  return search;
}

export function useNavigationHistory<T extends NavigationHistoryValues>(defaults: T) {
  const defaultsRef = React.useRef(defaults);
  defaultsRef.current = defaults;
  const keySignature = Object.keys(defaults).join("\u0000");
  const keys = React.useMemo(() => (keySignature ? keySignature.split("\u0000") : []), [keySignature]);
  const [values, setValues] = React.useState<T>(() => ({ ...defaults }));
  const [hydrated, setHydrated] = React.useState(false);

  React.useEffect(() => {
    const syncFromLocation = () => {
      const current = readHistoryValues(window.location.search, keys);
      const next = { ...defaultsRef.current } as Record<string, string>;
      for (const key of keys) {
        if (current[key] !== undefined) {
          next[key] = current[key];
        }
      }
      setValues(next as T);
      setHydrated(true);
    };
    syncFromLocation();
    window.addEventListener("popstate", syncFromLocation);
    return () => window.removeEventListener("popstate", syncFromLocation);
  }, [keys]);

  const update = React.useCallback(
    (updates: Record<string, unknown>, options?: { replace?: boolean }) => {
      if (typeof window === "undefined") {
        return;
      }
      const search = buildHistorySearch(window.location.search, updates);
      const url = `${window.location.pathname}${search}${window.location.hash}`;
      if (options?.replace) {
        window.history.replaceState(window.history.state, "", url);
      } else {
        window.history.pushState(window.history.state, "", url);
      }
      setValues((current) => {
        const next = { ...current } as Record<string, string>;
        for (const [key, raw] of Object.entries(updates)) {
          const value = sanitizeHistoryValue(raw);
          if (value === null) {
            const fallback = (defaultsRef.current as Record<string, string>)[key];
            if (fallback !== undefined) {
              next[key] = fallback;
            } else {
              delete next[key];
            }
          } else {
            next[key] = value;
          }
        }
        return next as T;
      });
    },
    [],
  );

  return { values, params: values, hydrated, update };
}
