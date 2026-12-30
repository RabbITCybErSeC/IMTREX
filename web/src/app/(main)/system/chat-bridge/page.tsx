"use client";

import * as React from "react";

import { BotIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { http } from "@/lib/api";

interface ChatBridge {
  id: number;
  kind: string;
  name: string;
  enabled: boolean;
  bot_token: string;
  has_bot_token: boolean;
  allowed_chat_ids: string[];
  allowed_user_ids: string[];
  share_text: boolean;
  config_version: number;
  created_at: string;
  updated_at: string;
}

interface ChatBridgeForm {
  id: number | null;
  name: string;
  enabled: boolean;
  botToken: string;
  allowedChatIDs: string;
  allowedUserIDs: string;
  shareText: boolean;
}

const EMPTY_FORM: ChatBridgeForm = {
  id: null,
  name: "",
  enabled: false,
  botToken: "",
  allowedChatIDs: "",
  allowedUserIDs: "",
  shareText: false,
};

function parseIDs(text: string): string[] {
  const seen = new Set<string>();
  const ids: string[] = [];
  for (const part of text.split(/[\s,]+/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    ids.push(trimmed);
  }
  return ids;
}

export default function ChatBridgePage() {
  const [bridges, setBridges] = React.useState<ChatBridge[]>([]);
  const [open, setOpen] = React.useState(false);
  const [form, setForm] = React.useState<ChatBridgeForm>(EMPTY_FORM);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(() => {
    http<{ bridges: ChatBridge[] }>("/chat-bridges")
      .then((response) => setBridges(response.bridges ?? []))
      .catch((error) => toast.error("Failed to load chat bridges: " + (error as Error).message))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  function updateForm(patch: Partial<ChatBridgeForm>) {
    setForm((current) => ({ ...current, ...patch }));
  }

  function openCreate() {
    setForm(EMPTY_FORM);
    setOpen(true);
  }

  function openEdit(bridge: ChatBridge) {
    setForm({
      id: bridge.id,
      name: bridge.name,
      enabled: bridge.enabled,
      botToken: "",
      allowedChatIDs: bridge.allowed_chat_ids.join("\n"),
      allowedUserIDs: bridge.allowed_user_ids.join("\n"),
      shareText: bridge.share_text,
    });
    setOpen(true);
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error("Enter a bridge name");
      return;
    }
    if (!form.id && !form.botToken.trim()) {
      toast.error("Enter the Telegram bot token");
      return;
    }
    setSaving(true);
    try {
      const payload: Record<string, unknown> = {
        kind: "telegram",
        name: form.name.trim(),
        enabled: form.enabled,
        allowed_chat_ids: parseIDs(form.allowedChatIDs),
        allowed_user_ids: parseIDs(form.allowedUserIDs),
        share_text: form.shareText,
      };
      if (form.botToken.trim()) {
        payload.bot_token = form.botToken.trim();
      }
      if (form.id) {
        await http<ChatBridge>(`/chat-bridges/${form.id}`, {
          method: "PATCH",
          body: JSON.stringify(payload),
        });
        toast.success("Chat bridge saved");
      } else {
        await http<ChatBridge>("/chat-bridges", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        toast.success("Chat bridge added");
      }
      setOpen(false);
      load();
    } catch (error) {
      toast.error("Save failed: " + (error as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function toggleEnabled(bridge: ChatBridge) {
    try {
      await http<ChatBridge>(`/chat-bridges/${bridge.id}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: !bridge.enabled }),
      });
      load();
    } catch (error) {
      toast.error("Operation failed: " + (error as Error).message);
    }
  }

  async function removeBridge(bridge: ChatBridge) {
    try {
      await http<{ ok: boolean }>(`/chat-bridges/${bridge.id}`, { method: "DELETE" });
      toast.success("Chat bridge deleted: " + bridge.name);
      load();
    } catch (error) {
      toast.error("Delete failed: " + (error as Error).message);
    }
  }

  const editing = form.id ? bridges.find((bridge) => bridge.id === form.id) ?? null : null;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Chat Bridge</h1>
          <p className="text-muted-foreground text-sm">
            Run task commands, chat with the Main Agent, and approve interception or target-gate requests from Telegram.
          </p>
        </div>
        <Button onClick={openCreate}>
          <PlusIcon />
          Add bridge
        </Button>
      </div>

      {loading ? (
        <p className="text-muted-foreground text-sm">Loading chat bridges...</p>
      ) : bridges.length === 0 ? (
        <Card>
          <CardContent className="text-muted-foreground flex flex-col items-center gap-2 py-10 text-sm">
            <BotIcon className="size-8" />
            <p>No Telegram chat bridges configured yet.</p>
            <Button onClick={openCreate} variant="outline">
              <PlusIcon />
              Add the first bridge
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {bridges.map((bridge) => (
            <Card key={bridge.id} className="gap-3">
              <CardHeader>
                <div className="flex items-center gap-2">
                  <BotIcon className="text-muted-foreground size-4 shrink-0" />
                  <CardTitle className="truncate text-base">{bridge.name}</CardTitle>
                  <div className="ml-auto flex items-center gap-2">
                    <Switch
                      checked={bridge.enabled}
                      onCheckedChange={() => {
                        void toggleEnabled(bridge);
                      }}
                      aria-label="Enable chat bridge"
                    />
                    <Button size="icon" variant="outline" aria-label="Edit" onClick={() => openEdit(bridge)}>
                      <PencilIcon />
                    </Button>
                    <Button
                      size="icon"
                      variant="outline"
                      aria-label="Delete"
                      onClick={() => {
                        void removeBridge(bridge);
                      }}
                    >
                      <Trash2Icon className="text-destructive" />
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="grid gap-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline">{bridge.kind}</Badge>
                  <Badge variant="outline">{bridge.enabled ? "Enabled" : "Disabled"}</Badge>
                  <Badge variant="outline">{bridge.share_text ? "Share text" : "Excerpts hidden"}</Badge>
                  <Badge variant="outline">v{bridge.config_version}</Badge>
                </div>
                <div className="text-muted-foreground grid gap-1">
                  <div>
                    {bridge.allowed_chat_ids.length} allowed chat{bridge.allowed_chat_ids.length === 1 ? "" : "s"} ·{" "}
                    {bridge.allowed_user_ids.length} allowed user{bridge.allowed_user_ids.length === 1 ? "" : "s"}
                  </div>
                  <div className="truncate font-mono text-xs">Token: {bridge.bot_token || "not set"}</div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="w-full data-[side=right]:sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{form.id ? "Edit chat bridge" : "Add Telegram chat bridge"}</SheetTitle>
            <SheetDescription>
              Configure the bot token, allowed group or private chat IDs, allowed operator user IDs, and excerpt policy.
            </SheetDescription>
          </SheetHeader>

          <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
            <div className="grid gap-4 py-4">
              <div className="grid gap-2">
                <Label htmlFor="cb-name">Bridge name</Label>
                <Input
                  id="cb-name"
                  placeholder="Operations approvals"
                  value={form.name}
                  onChange={(event) => updateForm({ name: event.target.value })}
                />
              </div>

              <div className="grid gap-2">
                <Label htmlFor="cb-token">Telegram bot token</Label>
                <Input
                  id="cb-token"
                  type="password"
                  autoComplete="off"
                  placeholder={editing?.bot_token ? `Current: ${editing.bot_token}` : "123456:ABC-DEF..."}
                  value={form.botToken}
                  onChange={(event) => updateForm({ botToken: event.target.value })}
                />
                <p className="text-muted-foreground text-xs">
                  {form.id
                    ? "Leave empty to keep the stored token. Entering a new token replaces it."
                    : "Required. The token is encrypted at rest and masked after saving."}
                </p>
              </div>

              <div className="grid gap-2">
                <Label htmlFor="cb-chats">Allowed chat IDs</Label>
                <Textarea
                  id="cb-chats"
                  rows={3}
                  placeholder="One chat ID per line or separated by commas"
                  value={form.allowedChatIDs}
                  onChange={(event) => updateForm({ allowedChatIDs: event.target.value })}
                />
              </div>

              <div className="grid gap-2">
                <Label htmlFor="cb-users">Allowed user IDs</Label>
                <Textarea
                  id="cb-users"
                  rows={3}
                  placeholder="One Telegram user ID per line or separated by commas"
                  value={form.allowedUserIDs}
                  onChange={(event) => updateForm({ allowedUserIDs: event.target.value })}
                />
              </div>

              <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
                <div>
                  <Label htmlFor="cb-enabled">Enabled</Label>
                  <p className="text-muted-foreground text-xs">The bridge ignores all commands and callbacks while disabled.</p>
                </div>
                <Switch
                  id="cb-enabled"
                  checked={form.enabled}
                  onCheckedChange={(checked) => updateForm({ enabled: checked })}
                />
              </div>

              <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
                <div>
                  <Label htmlFor="cb-share">Share text excerpts</Label>
                  <p className="text-muted-foreground text-xs">
                    Off by default. When enabled, fenced excerpts are kept in replies and tool input is shown on approval
                    requests; secrets are still scrubbed.
                  </p>
                </div>
                <Switch
                  id="cb-share"
                  checked={form.shareText}
                  onCheckedChange={(checked) => updateForm({ shareText: checked })}
                />
              </div>

              <div className="flex gap-2">
                <Button onClick={() => void saveForm()} disabled={saving}>
                  {saving ? "Saving..." : "Save"}
                </Button>
                <Button variant="outline" onClick={() => setOpen(false)} disabled={saving}>
                  Cancel
                </Button>
              </div>
            </div>
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}
