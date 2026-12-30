"use client";

import * as React from "react";

import { CheckCircle2Icon, ExternalLinkIcon, RefreshCwIcon, TriangleAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { http } from "@/lib/api";

interface UpdateStatus {
  enabled: boolean;
  current: string;
  latest?: string;
  has_update: boolean;
  comparable?: boolean;
  html_url?: string;
  published_at?: string;
  error?: string;
}

export function UpdateCard() {
  const [status, setStatus] = React.useState<UpdateStatus | null>(null);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(() => {
    setLoading(true);
    http<UpdateStatus>("/system/update-status")
      .then(setStatus)
      .catch(() => setStatus(null))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  const enabled = status?.enabled === true;
  const current = status?.current ?? "";
  const latest = status?.latest ?? "";

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="text-base">Version</CardTitle>
        <CardDescription>
          Read-only release information. Set <span className="font-mono">IMTREX_UPDATE_CHECK=1</span> on the server to
          show a notice when a newer GitHub release is available.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted-foreground">Current version</span>
          <Badge variant="secondary" className="font-mono">
            {current || "…"}
          </Badge>
          <Button variant="outline" size="sm" onClick={load} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
            Refresh status
          </Button>
        </div>

        {!loading && status && !enabled && (
          <p className="text-muted-foreground text-xs">
            Update checks are disabled. Enable <span className="font-mono">IMTREX_UPDATE_CHECK=1</span> and restart
            IMTREX to show the opt-in release banner.
          </p>
        )}

        {enabled && status?.error && (
          <p className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            Could not check for updates: {status.error}
          </p>
        )}

        {enabled && !status?.error && status?.has_update && latest && (
          <div className="flex flex-wrap items-center gap-2 rounded-md border border-primary/40 bg-primary/10 p-2 text-sm">
            <span className="font-medium">New version {latest} is available.</span>
            {status.html_url && (
              <a
                href={status.html_url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-xs underline-offset-4 hover:underline"
              >
                View release <ExternalLinkIcon className="size-3" />
              </a>
            )}
          </div>
        )}

        {enabled && !status?.error && latest && !status?.has_update && status?.comparable !== false && (
          <p className="flex items-center gap-2 text-muted-foreground text-xs">
            <CheckCircle2Icon className="size-3.5 text-emerald-600" />
            You are on the latest version.
          </p>
        )}

        {enabled && !status?.error && latest && status?.comparable === false && (
          <p className="text-muted-foreground text-xs">
            Automatic version comparison is unavailable for development builds.
          </p>
        )}
      </CardContent>
    </Card>
  );
}
