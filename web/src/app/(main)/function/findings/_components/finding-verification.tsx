"use client";

import type { Finding } from "@/lib/types";
import { cn } from "@/lib/utils";

export const VERIFICATION_STATUSES = [
  "verified",
  "unverified",
  "blocked",
  "not_assessed",
  "false_positive",
] as const;

export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number];

export const REPORT_STATES = ["none", "submitted", "accepted", "rejected", "duplicate"] as const;

export type ReportState = (typeof REPORT_STATES)[number];

export interface FindingVerificationFields {
  poe_level?: number;
  verification_status?: VerificationStatus;
  verification_note?: string;
  counterevidence?: string;
  confidence_rationale?: string;
  report_state?: ReportState;
}

export type FindingWithVerification = Finding & FindingVerificationFields;

export function verificationStatusLabel(status?: string, poeLevel?: number) {
  switch (status) {
    case "verified":
      return `Verified L${poeLevel === 4 ? 4 : 3}`;
    case "blocked":
      return "Blocked";
    case "not_assessed":
      return "Not assessed";
    case "false_positive":
      return "False positive";
    default:
      return "Unverified";
  }
}

export function reportStateLabel(state?: string) {
  switch (state) {
    case "submitted":
      return "Submitted";
    case "accepted":
      return "Accepted";
    case "rejected":
      return "Rejected";
    case "duplicate":
      return "Duplicate";
    default:
      return "None";
  }
}

const VERIFICATION_CLASSES: Record<string, string> = {
  verified: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  unverified: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  blocked: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30",
  not_assessed: "bg-muted text-muted-foreground border-border",
  false_positive: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
};

export function VerificationBadge({
  status,
  poeLevel,
  note,
  className,
}: {
  status?: string;
  poeLevel?: number;
  note?: string;
  className?: string;
}) {
  const normalized = status && VERIFICATION_STATUSES.includes(status as VerificationStatus) ? status : "unverified";
  return (
    <span
      title={note || verificationStatusLabel(normalized, poeLevel)}
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        VERIFICATION_CLASSES[normalized],
        className,
      )}
    >
      {verificationStatusLabel(normalized, poeLevel)}
    </span>
  );
}
