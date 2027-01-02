"use client";

import * as React from "react";

import { RadioTowerIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { http } from "@/lib/api";

interface ProxyPoolEntry {
  id: string;
  label: string;
  address: string;
  address_set: boolean;
  enabled: boolean;
  active: boolean;
  egress_ip?: string;
  last_check_at?: string;
  last_check_ok?: boolean;
  created_at: string;
  updated_at: string;
}

interface ActivationReport {
  saved: boolean;
  recorder: boolean;
  browser_sync: boolean;
  agents: boolean;
}

interface CheckResult {
  ok: boolean;
  egress_ip?: string;
  error?: string;
}

function parseProxyEntries(payload: unknown): ProxyPoolEntry[] {
  if (Array.isArray(payload)) return payload as ProxyPoolEntry[];
  if (!payload || typeof payload !== "object") return [];
  const record = payload as { proxies?: unknown; entries?: unknown };
  if (Array.isArray(record.proxies)) return record.proxies as ProxyPoolEntry[];
  if (Array.isArray(record.entries)) return record.entries as ProxyPoolEntry[];
  return [];
}

function proxyErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "request failed";
}

export function ProxyPoolCard() {
  const [entries, setEntries] = React.useState<ProxyPoolEntry[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [label, setLabel] = React.useState("");
  const [address, setAddress] = React.useState("");
  const [enabled, setEnabled] = React.useState(true);
  const [creating, setCreating] = React.useState(false);
  const [busyId, setBusyId] = React.useState<string | null>(null);
  const [editingId, setEditingId] = React.useState<string | null>(null);
  const [editLabel, setEditLabel] = React.useState("");
  const [editAddress, setEditAddress] = React.useState("");

  const load = React.useCallback(() => {
    setLoading(true);
    return http<unknown>("/proxy-pool")
      .then((payload) => setEntries(parseProxyEntries(payload)))
      .catch((error) => toast.error(`Failed to load proxy pool: ${proxyErrorMessage(error)}`))
      .finally(() => {
        setLoading(false);
        setLoaded(true);
      });
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const createEntry = () => {
    if (!label.trim() || !address.trim()) {
      toast.error("Proxy label and address are required");
      return;
    }
    setCreating(true);
    http<ProxyPoolEntry>("/proxy-pool", {
      method: "POST",
      body: JSON.stringify({ label: label.trim(), address: address.trim(), enabled }),
    })
      .then(() => {
        setLabel("");
        setAddress("");
        setEnabled(true);
        toast.success("Proxy candidate added");
        return load();
      })
      .catch((error) => toast.error(`Add failed: ${proxyErrorMessage(error)}`))
      .finally(() => setCreating(false));
  };

  const patchEntry = (
    entry: ProxyPoolEntry,
    patch: { label?: string; address?: string; enabled?: boolean },
    success: string,
  ) => {
    setBusyId(entry.id);
    return http<ProxyPoolEntry>(`/proxy-pool/${entry.id}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    })
      .then(() => {
        toast.success(success);
        return load();
      })
      .catch((error) => toast.error(`Update failed: ${proxyErrorMessage(error)}`))
      .finally(() => setBusyId(null));
  };

  const startEdit = (entry: ProxyPoolEntry) => {
    setEditingId(entry.id);
    setEditLabel(entry.label);
    setEditAddress("");
  };

  const saveEdit = (entry: ProxyPoolEntry) => {
    const trimmedLabel = editLabel.trim();
    if (!trimmedLabel) {
      toast.error("Proxy label is required");
      return;
    }
    const patch: { label: string; address?: string } = { label: trimmedLabel };
    if (editAddress.trim()) {
      patch.address = editAddress.trim();
    }
    setBusyId(entry.id);
    http<ProxyPoolEntry>(`/proxy-pool/${entry.id}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    })
      .then(() => {
        setEditingId(null);
        setEditAddress("");
        toast.success("Proxy candidate updated");
        return load();
      })
      .catch((error) => toast.error(`Update failed: ${proxyErrorMessage(error)}`))
      .finally(() => setBusyId(null));
  };

  const toggleEnabled = (entry: ProxyPoolEntry, nextEnabled: boolean) => {
    void patchEntry(
      entry,
      { enabled: nextEnabled },
      nextEnabled ? "Proxy candidate enabled" : "Proxy candidate disabled",
    );
  };

  const activateEntry = (entry: ProxyPoolEntry) => {
    setBusyId(entry.id);
    http<ActivationReport>(`/proxy-pool/${entry.id}/activate`, { method: "POST" })
      .then((report) => {
        toast.success(
          `Activated ${entry.label} (saved ${report.saved}, recorder ${report.recorder}, browser ${report.browser_sync}, agents ${report.agents})`,
        );
        return load();
      })
      .catch((error) => toast.error(`Activate failed: ${proxyErrorMessage(error)}`))
      .finally(() => setBusyId(null));
  };

  const checkEntry = (entry: ProxyPoolEntry) => {
    setBusyId(entry.id);
    http<CheckResult>(`/proxy-pool/${entry.id}/check`, { method: "POST" })
      .then((result) => {
        if (result.ok) {
          toast.success(result.egress_ip ? `Check passed, exit IP ${result.egress_ip}` : "Check passed");
        } else {
          toast.error(`Check failed: ${result.error || "unknown error"}`);
        }
        return load();
      })
      .catch((error) => toast.error(`Check failed: ${proxyErrorMessage(error)}`))
      .finally(() => setBusyId(null));
  };

  const deleteEntry = (entry: ProxyPoolEntry) => {
    setBusyId(entry.id);
    http<{ ok: boolean }>(`/proxy-pool/${entry.id}`, { method: "DELETE" })
      .then(() => {
        toast.success("Proxy candidate deleted");
        return load();
      })
      .catch((error) => toast.error(`Delete failed: ${proxyErrorMessage(error)}`))
      .finally(() => setBusyId(null));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <RadioTowerIcon className="size-4" />
          Proxy Pool
        </CardTitle>
        <CardDescription>
          Encrypted egress proxy candidates (http / https / socks5). Normalized addresses are stored masked and never
          returned in plaintext. Activating a candidate atomically updates the global proxy, recording proxy upstream,
          browser MCP and agent proxy environment. Health checks run a handshake or a GET to the configured exit-IP
          check URL with no redirects and a 15s timeout.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-col gap-2">
          <Label htmlFor="proxy-pool-label" className="font-normal text-muted-foreground text-sm">
            Candidate label
          </Label>
          <div className="flex flex-col gap-2 md:flex-row md:items-center">
            <Input
              id="proxy-pool-label"
              placeholder="Primary pivot"
              value={label}
              disabled={!loaded || creating}
              onChange={(event) => setLabel(event.target.value)}
            />
            <Input
              id="proxy-pool-address"
              autoComplete="off"
              placeholder="http://host:port, https://host:port or socks5://user:pass@host:1080"
              value={address}
              disabled={!loaded || creating}
              onChange={(event) => setAddress(event.target.value)}
            />
          </div>
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <Switch
                id="proxy-pool-enabled"
                checked={enabled}
                disabled={!loaded || creating}
                onCheckedChange={setEnabled}
              />
              <Label htmlFor="proxy-pool-enabled" className="font-normal text-muted-foreground text-sm">
                Enabled
              </Label>
            </div>
            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" onClick={() => void load()} disabled={!loaded || loading}>
                {loading ? "Refreshing..." : "Refresh"}
              </Button>
              <Button type="button" onClick={createEntry} disabled={!loaded || creating}>
                {creating ? "Adding..." : "Add proxy"}
              </Button>
            </div>
          </div>
        </div>

        <div className="rounded-md border border-border/60">
          {!loaded ? (
            <p className="p-3 text-muted-foreground text-xs">Loading proxy candidates...</p>
          ) : entries.length === 0 ? (
            <p className="p-3 text-muted-foreground text-xs">No proxy candidates yet</p>
          ) : (
            <div className="divide-y">
              {entries.map((entry) => {
                const busy = busyId === entry.id;
                const editing = editingId === entry.id;
                const checkLabel =
                  entry.last_check_ok === undefined
                    ? "not checked"
                    : entry.last_check_ok
                      ? "last check ok"
                      : "last check failed";
                return (
                  <div key={entry.id} className="flex flex-col gap-3 p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-col gap-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-sm">{entry.label}</span>
                          {entry.active ? (
                            <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-emerald-600">Active</span>
                          ) : null}
                          {!entry.enabled ? (
                            <span className="bg-muted px-2 py-0.5 text-muted-foreground">Disabled</span>
                          ) : null}
                        </div>
                        <span className="font-mono text-muted-foreground">
                          {entry.address_set ? entry.address : "not set"}
                        </span>
                        <span className="text-muted-foreground">
                          {entry.egress_ip ? `Exit IP ${entry.egress_ip} · ` : ""}
                          {checkLabel}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => activateEntry(entry)}
                          disabled={busy || !entry.enabled || entry.active}
                        >
                          {entry.active ? "Active" : "Activate"}
                        </Button>
                        <Button type="button" variant="outline" onClick={() => checkEntry(entry)} disabled={busy}>
                          Check
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => startEdit(entry)}
                          disabled={busy || editing}
                        >
                          Edit
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => toggleEnabled(entry, !entry.enabled)}
                          disabled={busy || (entry.active && entry.enabled)}
                        >
                          {entry.enabled ? "Disable" : "Enable"}
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => deleteEntry(entry)}
                          disabled={busy || entry.active}
                        >
                          <Trash2Icon className="size-3" />
                          Delete
                        </Button>
                      </div>
                    </div>
                    {editing ? (
                      <div className="flex flex-col gap-2 md:flex-row md:items-center">
                        <Input
                          aria-label="Edit proxy label"
                          value={editLabel}
                          disabled={busy}
                          onChange={(event) => setEditLabel(event.target.value)}
                        />
                        <Input
                          aria-label="Edit proxy address"
                          autoComplete="off"
                          placeholder="Leave empty to keep the stored address"
                          value={editAddress}
                          disabled={busy}
                          onChange={(event) => setEditAddress(event.target.value)}
                        />
                        <div className="flex items-center gap-2">
                          <Button type="button" onClick={() => saveEdit(entry)} disabled={busy}>
                            Save
                          </Button>
                          <Button type="button" variant="outline" onClick={() => setEditingId(null)} disabled={busy}>
                            Cancel
                          </Button>
                        </div>
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>
        <p className="flex items-center gap-2 text-muted-foreground text-xs">
          <ShieldAlertIcon className="size-3" />
          Saving global proxy in settings manually clears the active pool attribution.
        </p>
      </CardContent>
    </Card>
  );
}
