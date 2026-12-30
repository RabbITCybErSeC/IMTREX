"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpCircleIcon } from "lucide-react";

import { http } from "@/lib/api";

interface UpdateStatus {
  enabled: boolean;
  latest?: string;
  has_update: boolean;
  html_url?: string;
}

/**
 * Opt-in top-bar release banner. The backend performs the GitHub check only when
 * IMTREX_UPDATE_CHECK=1 is set and caches the result for 24 hours, so this mount
 * stays silent by default and never calls GitHub on every page load.
 */
export function UpdateBadge() {
  const [latest, setLatest] = React.useState("");
  const [releaseUrl, setReleaseUrl] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    http<UpdateStatus>("/system/update-status")
      .then((status) => {
        if (!alive || !status.enabled || !status.has_update || !status.latest) return;
        setLatest(status.latest.replace(/^v(?=\d)/, ""));
        setReleaseUrl(status.html_url ?? "");
      })
      .catch(() => {
        // Silent: the top bar never shows update-check errors.
      });
    return () => {
      alive = false;
    };
  }, []);

  if (!latest) return null;

  const className =
    "inline-flex items-center gap-1.5 rounded-full bg-primary px-2.5 py-1 font-medium text-primary-foreground text-xs transition-opacity hover:opacity-90";
  const content = (
    <>
      <span className="relative flex size-1.5">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary-foreground opacity-75" />
        <span className="relative inline-flex size-1.5 rounded-full bg-primary-foreground" />
      </span>
      <ArrowUpCircleIcon className="size-3.5" />
      <span className="hidden sm:inline">New version {latest}</span>
      <span className="sm:hidden">New version</span>
    </>
  );

  if (releaseUrl) {
    return (
      <a
        href={releaseUrl}
        target="_blank"
        rel="noreferrer"
        title={`A new version ${latest} is available; open the release page`}
        className={className}
      >
        {content}
      </a>
    );
  }

  return (
    <Link href="/system/settings" title={`A new version ${latest} is available`} className={className}>
      {content}
    </Link>
  );
}
