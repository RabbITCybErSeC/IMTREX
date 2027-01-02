"use client";

import * as React from "react";

import {
  CpuIcon,
  FlaskConicalIcon,
  KeyboardIcon,
  LanguagesIcon,
  PaletteIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { en, LOCALE_OPTIONS, type Locale } from "@/i18n/en";
import { api, http } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { applyThemePreset } from "@/lib/preferences/theme-utils";
import type { Settings } from "@/lib/types";

import { ProxyPoolCard } from "./_components/proxy-pool-card";
import { UpdateCard } from "./_components/update-card";

interface NoiseLimits {
  name: string;
  per_host_rps: number;
  jitter_percent: number;
  per_host_inflight: number;
  global_inflight: number;
}

interface NoiseHost {
  host: string;
  requests: number;
  delayed: number;
  total_delay_ms: number;
  inflight: number;
  dedup_hits: number;
  retries: number;
  checkpoints: number;
  last_status: number;
}

interface NoiseStatus {
  profile: string;
  limits?: NoiseLimits;
  profiles?: NoiseLimits[];
  hosts?: NoiseHost[];
}

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [trafficRetentionDays, setTrafficRetentionDays] = React.useState("0");
  const [savingRetention, setSavingRetention] = React.useState(false);
  const [pruningRetention, setPruningRetention] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // Constraint-injection scope (both on by default).
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // Experimental: noa context compaction (off by default).
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  const [noiseProfile, setNoiseProfile] = React.useState("off");
  const [noiseStatus, setNoiseStatus] = React.useState<NoiseStatus | null>(null);
  const [savingNoise, setSavingNoise] = React.useState(false);
  // Pure front-end preference: not via /api/settings, read/written directly to localStorage.
  const sendMode = useChatSendMode();
  const [themePreset, setThemePreset] = React.useState<"default" | "neon">("default");
  const [locale, setLocale] = React.useState<Locale>("en");

  React.useEffect(() => {
    setThemePreset(document.documentElement.getAttribute("data-theme-preset") === "neon" ? "neon" : "default");
    const savedLocale = getLocalStorageValue("imtrex_locale");
    if (savedLocale && LOCALE_OPTIONS.some((option) => option.value === savedLocale)) {
      setLocale(savedLocale as Locale);
    }
  }, []);

  const changeThemePreset = (value: string) => {
    const next = value === "neon" ? "neon" : "default";
    setThemePreset(next);
    applyThemePreset(next);
    void persistPreference("theme_preset", next);
    toast.success(next === "neon" ? "Neon theme enabled" : "Default theme restored");
  };

  const changeLocale = (value: string) => {
    const next = LOCALE_OPTIONS.some((option) => option.value === value) ? (value as Locale) : "en";
    setLocale(next);
    setLocalStorageValue("imtrex_locale", next);
    toast.success(`Language set to ${LOCALE_OPTIONS.find((option) => option.value === next)?.label ?? "English"}`);
  };

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setTrafficRetentionDays(String((s as Settings & { traffic_retention_days?: number }).traffic_retention_days ?? 0));
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setNoiseProfile((s as Settings & { noise_profile?: string }).noise_profile ?? "off");
  }, []);

  const loadNoiseStatus = React.useCallback(() => {
    return http<NoiseStatus>("/settings/noise")
      .then((status) => {
        setNoiseStatus(status);
        if (status.profile) setNoiseProfile(status.profile);
      })
      .catch(() => undefined);
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("Concurrency must be an integer greater than 0");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("Worker agent concurrency saved (applies to tasks started later)");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("Python interpreter saved");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
    void loadNoiseStatus();
  }, [apply, loadNoiseStatus]);

  const saveNoiseProfile = (value: string) => {
    setNoiseProfile(value);
    setSavingNoise(true);
    api
      .setSettings({ noise_profile: value } as unknown as Partial<Settings>)
      .then((s) => {
        apply(s);
        toast.success(`Target noise profile set to ${value}`);
        return loadNoiseStatus();
      })
      .catch((e) => {
        toast.error(`Save failed: ${(e as Error).message}`);
        return api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSavingNoise(false));
  };

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const retentionDaysValue = () => {
    const days = Number(trafficRetentionDays);
    if (!Number.isInteger(days) || days < 0) {
      toast.error("Retention days must be an integer of 0 or more");
      return null;
    }
    return days;
  };

  const saveRetention = () => {
    const days = retentionDaysValue();
    if (days === null) return;
    setSavingRetention(true);
    api
      .setSettings({ traffic_retention_days: days } as unknown as Partial<Settings>)
      .then((s) => {
        apply(s);
        toast.success(days > 0 ? `Traffic retention set to ${days} days` : "Traffic retention disabled (keep forever)");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingRetention(false));
  };

  const pruneTrafficNow = () => {
    const days = retentionDaysValue();
    if (days === null) return;
    setPruningRetention(true);
    api
      .setSettings({ traffic_retention_days: days } as unknown as Partial<Settings>)
      .then((s) => {
        apply(s);
        return http<{ deleted: number; retention_days?: number }>("/traffic/retention/run", { method: "POST" });
      })
      .then((result) => {
        toast.success(
          result.deleted > 0
            ? `${result.deleted} traffic records older than ${days} days were pruned`
            : "No traffic records were older than the retention window",
        );
      })
      .catch((e) => toast.error(`Prune failed: ${(e as Error).message}`))
      .finally(() => setPruningRetention(false));
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "Agent automatic traffic binding enabled" : "Agent automatic traffic binding disabled");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`Save failed: ${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? "noa context compaction enabled (applies to runs started later)"
            : "noa context compaction disabled (built-in compaction restored)",
        );
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`Save failed: ${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("Web search config saved");
      })
      .catch((e) => {
        toast.error(`Save failed: ${(e as Error).message}`);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("Brave API key saved");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("Tavily API key saved");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "Egress proxy saved" : "Egress proxy cleared (direct connection)");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "Global proxy saved" : "Global proxy cleared (direct connection)");
      })
      .catch((e) => toast.error(`Save failed: ${(e as Error).message}`))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`Search test succeeded · ${r.backend} returned ${r.count} results`);
        else toast.error(`Search test failed: ${r.error || "unknown error"}`);
      })
      .catch((e) => toast.error(`Search test failed: ${(e as Error).message}`))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">System settings</h1>
        <p className="text-muted-foreground text-sm">Global runtime switches</p>
      </div>

      {/* Multi-column instead of grid: the web-search card is several times taller than the
          rest and its height varies with the selected backend (the brave/tavily key inputs
          render conditionally). A grid would stretch every row to the tallest card and leave
          large gaps beside it, while columns balance by content height. Card spacing comes
          from mb rather than gap — in a column layout, column-gap only handles the columns,
          and row spacing must come from the children. */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <UpdateCard />

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Traffic capture
            </CardTitle>
            <CardDescription>
              When on, all agents' HTTP traffic is fully stored through the recording proxy, and the traffic_search /
              traffic_get tools plus the proxy config are injected into agents (the prompt includes proxy instructions).
              <br />
              When off (default) no traffic is recorded: agents do
              <b>not</b> get the proxy config or traffic tools, and the prompt contains <b>no</b> proxy-related content.
              Toggling rebuilds the agents immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="font-normal text-muted-foreground text-sm">
              {trafficCapture
                ? "On · recording traffic and injecting the proxy"
                : "Off · no recording, no proxy injection"}
            </Label>
            <Switch
              id="traffic-capture"
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              Target noise
            </CardTitle>
            <CardDescription>
              Shared per-host pacing for WebFetch, custom HTTP tools, enrichment probes, and marked Bash proxy traffic.{" "}
              <b>Off</b> is a zero-overhead passthrough. Higher profiles slow requests, add jitter, and cap in-flight
              traffic; the governor also retries ordinary 429/503 responses and aborts immediately on
              Cloudflare/Vercel/AWS WAF JavaScript checkpoints (use browser tooling instead of retrying). The runtime
              setting takes precedence over <code>IMTREX_NOISE_PROFILE</code>, and the active limits are injected into
              agent prompts.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="noise-profile" className="font-normal text-muted-foreground text-sm">
                Noise profile
              </Label>
              <Select value={noiseProfile} disabled={!loaded || savingNoise} onValueChange={saveNoiseProfile}>
                <SelectTrigger id="noise-profile" className="w-72">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(noiseStatus?.profiles ?? []).map((profile) => (
                    <SelectItem key={profile.name} value={profile.name}>
                      {profile.name}
                      {profile.per_host_rps > 0
                        ? ` · ${profile.per_host_rps} req/s/host · ±${profile.jitter_percent}% jitter · in-flight ${profile.per_host_inflight}/${profile.global_inflight}`
                        : " · passthrough"}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between gap-4">
              <p className="text-muted-foreground text-xs">
                {noiseStatus?.limits && noiseStatus.limits.name !== "off"
                  ? `Active: ${noiseStatus.limits.name} · per-host ${noiseStatus.limits.per_host_rps} req/s, ±${noiseStatus.limits.jitter_percent}% jitter, per-host in-flight ${noiseStatus.limits.per_host_inflight}, global in-flight ${noiseStatus.limits.global_inflight}`
                  : "Active: off · direct passthrough with no pacing or deduplication"}
              </p>
              <Button type="button" variant="outline" onClick={() => void loadNoiseStatus()} disabled={!loaded}>
                Refresh counters
              </Button>
            </div>
            <div className="rounded-md border border-border/60">
              {(noiseStatus?.hosts ?? []).length === 0 ? (
                <p className="p-3 text-muted-foreground text-xs">No governed hosts yet</p>
              ) : (
                <div className="divide-y">
                  {(noiseStatus?.hosts ?? []).map((host) => (
                    <div
                      key={host.host}
                      className="grid grid-cols-1 gap-1 p-3 text-xs md:grid-cols-[2fr_repeat(6,minmax(0,1fr))]"
                    >
                      <span className="truncate font-mono">{host.host}</span>
                      <span className="text-muted-foreground">requests {host.requests}</span>
                      <span className="text-muted-foreground">delayed {host.delayed}</span>
                      <span className="text-muted-foreground">wait {host.total_delay_ms} ms</span>
                      <span className="text-muted-foreground">inflight {host.inflight}</span>
                      <span className="text-muted-foreground">dedup {host.dedup_hits}</span>
                      <span className="text-muted-foreground">retries {host.retries}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Trash2Icon className="size-4" />
              Traffic retention
            </CardTitle>
            <CardDescription>
              Automatically prune recorded traffic older than this many days during the hourly sweep. <b>0</b> keeps
              traffic forever (the default). Finding evidence snapshots bound to a finding live in a separate store and
              are never deleted by traffic retention. Manual pruning also reclaims blob and SQLite index space.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="traffic-retention-days" className="font-normal text-muted-foreground text-sm">
              Retention days (0 = keep forever)
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="traffic-retention-days"
                type="number"
                min={0}
                className="w-32 font-mono text-sm"
                value={trafficRetentionDays}
                disabled={!loaded || savingRetention || pruningRetention}
                onChange={(event) => setTrafficRetentionDays(event.target.value)}
              />
              <Button type="button" onClick={saveRetention} disabled={!loaded || savingRetention || pruningRetention}>
                Save
              </Button>
              <Button
                type="button"
                variant="outline"
                onClick={pruneTrafficNow}
                disabled={!loaded || savingRetention || pruningRetention}
              >
                {pruningRetention ? "Pruning…" : "Prune now"}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {trafficRetentionDays && Number(trafficRetentionDays) > 0
                ? `Traffic older than ${trafficRetentionDays} days is pruned`
                : "Traffic is kept forever"}
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Agent automatic traffic binding
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              Off by default. When on, the report agent triggered by a new finding checks existing HTTP
              requests/responses and binds the matching traffic before writing the report.
              <b>Inspecting packets and the extra tool calls increase token usage.</b>
              <br />
              TCP, uncaptured or non-matching traffic can still be reported normally. This switch does not affect
              traffic capture, manual binding or viewing saved evidence. It applies to the next agent run; when turned
              off, new automatic bindings are rejected immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="font-normal text-muted-foreground text-sm">
              {agentTrafficBinding ? "On · increases token usage" : "Off · manual binding still available"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Global proxy
            </CardTitle>
            <CardDescription>
              All agents' <b>target traffic</b> egresses through this proxy (hides the source IP / hops through a
              pivot). Supports <b>http / https / socks5</b>, optionally with <code>user:pass</code> auth. Empty =
              direct.
              <br />
              With <b>traffic capture</b> on, it acts as the <b>upstream</b> of the recording proxy (traffic is still
              fully stored, then egresses through this proxy); with capture off, it is injected directly into the
              agent's bash / WebFetch egress. Independent of the web-search proxy and the LLM proxy.
              <br />
              <b>Note</b>: with capture <b>off</b>, socks5 relies on each CLI tool supporting <code>ALL_PROXY</code>{" "}
              (curl works; some tools may ignore it); if you mainly use socks5, prefer enabling traffic capture — that
              path is dialed by the MITM proxy itself, invisible to the tools and reliable.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="font-normal text-muted-foreground text-sm">
              Proxy address
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder="socks5://user:pass@host:1080 or http://host:port (empty = direct)"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                Save
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim()
                ? "Configured · all target traffic egresses through this proxy"
                : "Not configured · target traffic egresses directly"}
            </p>
          </CardContent>
        </Card>

        <ProxyPoolCard />

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              Operation constraint injection
            </CardTitle>
            <CardDescription>
              When on, each task's <b>operation constraints</b> (the allow/deny entries maintained under "Operation
              constraints" in the task overview) are appended to the corresponding agent's system prompt to frame the
              exploration boundary (e.g. "only test the current port", "no brute force").
              <br />
              Injection into the <b>planner</b> and the <b>worker</b> can be controlled separately; both default to on.
              Toggling takes effect immediately (read on the next round), no agent rebuild needed. Once off, that agent
              no longer sees the constraints.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="font-normal text-muted-foreground text-sm">
                Inject into planner{injectPlanner ? " · on" : " · off"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="font-normal text-muted-foreground text-sm">
                Inject into worker{injectWorker ? " · on" : " · off"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              Experimental features
            </CardTitle>
            <CardDescription>
              Mechanisms still under validation, off by default. They may change agent behavior or affect stability;
              enable them only after understanding the impact.
              <br />
              <b>noa context compaction</b>: the model actively compacts long conversation history (norma v0.4.0). When
              on, the four agent types on the platform (<b>planner / worker / main agent / chat</b>) hand context over
              to noa instead of the built-in compaction, and the compacted originals are archived under the task working
              directory for later review. Toggling takes effect immediately (for runs started later), no agent rebuild
              needed; turning it off restores built-in compaction right away.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="font-normal text-muted-foreground text-sm">
              noa context compaction{noaCompaction ? " · on" : " · off"}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              Web search
            </CardTitle>
            <CardDescription>
              This is the <b>master switch + source config</b> for web search. Only when on can you individually enable
              <b>web_search</b> in <b>each agent's config</b> (it returns titles/links/snippets only, no page fetching;
              fetching is WebFetch's job). Web search does <b>not</b> go through the recording proxy; it is independent
              of traffic capture.
              <br />
              Sources: <b>DuckDuckGo (ddgs)</b> (no key), <b>Brave (free tier)</b> (requires a Brave API key),{" "}
              <b>Tavily</b> (requires a Tavily API key) or <b>DeepSeek</b> (reuses the current LLM profile). When the
              master switch is off, the per-agent web search switches are unavailable.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="font-normal text-muted-foreground text-sm">
                {webSearch ? "Master switch on · can be enabled per agent" : "Off · agents cannot enable web search"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="font-normal text-muted-foreground text-sm">Search source</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="Select a source" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo (ddgs · free, no key)</SelectItem>
                    <SelectItem value="brave-free">Brave (free tier · key required)</SelectItem>
                    <SelectItem value="tavily">Tavily (key required)</SelectItem>
                    <SelectItem value="deepseek">DeepSeek (official)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="flex flex-col gap-2 rounded-md border border-border/60 bg-muted/30 p-3">
                <p className="font-medium text-sm">DeepSeek official web search</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  This source directly reuses the <b>currently active LLM profile</b>. It therefore
                  <b>only supports official DeepSeek models</b>, and the profile <b>must use the anthropic protocol</b>—
                  DeepSeek's OpenAI-protocol endpoint does not support server-side search. Switching the LLM profile may
                  break this source.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Unlike other sources, the search is <b>executed by DeepSeek's server</b>: each search costs an extra
                  model call (token fees), the search request <b>does not go through the egress proxy above</b> and{" "}
                  <b>is not recorded as traffic</b>; results contain <b>only titles and links</b>
                  (no snippets), and the body is fetched by WebFetch when needed.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Whether these conditions are met is up to you to confirm; the system does not enforce them. Use the
                  "Test search" button below to verify with a real run.
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="font-normal text-muted-foreground text-sm">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-emerald-500 text-xs">Configured</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? "Configured (leave empty to keep)" : "Enter the Brave API key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-amber-500 text-xs">
                    Brave is selected but no key is configured — the search tool stays off until a key is saved.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  The free tier allows about 2,000 queries/month. Get a key at https://brave.com/search/api/.
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="font-normal text-muted-foreground text-sm">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-emerald-500 text-xs">Configured</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={
                      tavilyKeySet ? "Configured (leave empty to keep)" : "Enter the Tavily API key (tvly-…)"
                    }
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-amber-500 text-xs">
                    Tavily is selected but no key is configured — the search tool stays off until a key is saved.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">Sign up at https://tavily.com to get an API key.</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="font-normal text-muted-foreground text-sm">
                  Egress proxy (optional)
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder="http://host:port or socks5://host:port (empty = direct)"
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    Save
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  Standalone egress proxy used only to reach the search endpoint (VPN/SOCKS, etc.). Unrelated to the
                  MITM traffic-recording proxy; use it when the search endpoint is unreachable directly.
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  Runs a real "test" search with the current settings (source + proxy + key) to verify it works.
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "Testing…" : "Test search"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Custom scripts · Python interpreter
            </CardTitle>
            <CardDescription>
              Custom <b>script</b>-type tools use it to run Python. It is auto-detected at startup (python3 preferred);
              enter the absolute path of a venv / specific version here, or leave empty to auto-detect at runtime.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3 (empty = auto-detect)"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                Detect again
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              Work concurrency · worker agents
            </CardTitle>
            <CardDescription>
              Number of worker agents running concurrently per task (default 3). Higher values mean more parallel
              probing and higher usage. Changes
              <b>apply to tasks started later</b>; running tasks are unaffected.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              Chat composer send key
            </CardTitle>
            <CardDescription>
              Shared by the chat page and the main-agent composer in task details; takes effect immediately, no save
              needed.
              <br />
              This preference is <b>stored only in this browser</b> and not synced with your account; switching browsers
              or clearing site data resets it.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="font-normal text-muted-foreground text-sm">
              Send behavior
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <PaletteIcon className="size-4" />
              {en.settings.appearanceTitle}
            </CardTitle>
            <CardDescription>{en.settings.appearanceDescription}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="theme-preset" className="font-normal text-muted-foreground text-sm">
                {en.settings.themePresetLabel}
              </Label>
              <Select value={themePreset} onValueChange={changeThemePreset}>
                <SelectTrigger id="theme-preset" className="w-72">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="default">{en.settings.themeDefault}</SelectItem>
                  <SelectItem value="neon">{en.settings.themeNeon}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between gap-4">
              <div className="flex min-w-0 flex-col gap-0.5">
                <Label
                  htmlFor="ui-locale"
                  className="flex items-center gap-1.5 font-normal text-muted-foreground text-sm"
                >
                  <LanguagesIcon className="size-3.5" />
                  {en.settings.localeLabel}
                </Label>
                <p className="text-muted-foreground text-xs">{en.settings.localeDescription}</p>
              </div>
              <Select value={locale} onValueChange={changeLocale}>
                <SelectTrigger id="ui-locale" className="w-72">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {LOCALE_OPTIONS.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
