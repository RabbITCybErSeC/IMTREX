import type { CompanyScopeKind, CompanyScopeRule } from "@/lib/types";

export const MAX_COMPANY_SCOPE_VALUE_LENGTH = 1024;

export type CompanyScopeTextIssue = {
  line: number;
  rule?: CompanyScopeRule;
  error?: string;
};

export type ParsedCompanyScopeText = {
  rules: CompanyScopeRule[];
  errors: Array<{ line: number; error: string }>;
};

export const COMPANY_SCOPE_KINDS = new Set<CompanyScopeKind>(["domain", "ip", "cidr", "icp", "keyword"]);

export function isCompanyScopeKind(value: unknown): value is CompanyScopeKind {
  return typeof value === "string" && COMPANY_SCOPE_KINDS.has(value as CompanyScopeKind);
}

function isIPv4(value: string): boolean {
  const parts = value.split(".");
  return (
    parts.length === 4 && parts.every((part) => (part === "0" || /^[1-9]\d{0,2}$/.test(part)) && Number(part) <= 255)
  );
}

function isIPv6(value: string): boolean {
  if (!value.includes(":") || /[^0-9a-f:.]/i.test(value) || value.includes(":::")) return false;
  const halves = value.split("::");
  if (halves.length > 2) return false;
  const countSegments = (half: string): number | null => {
    if (!half) return 0;
    const segments = half.split(":");
    let count = 0;
    for (const [index, segment] of segments.entries()) {
      if (segment.includes(".")) {
        if (index !== segments.length - 1 || !isIPv4(segment)) return null;
        count += 2;
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(segment)) return null;
        count++;
      }
    }
    return count;
  };
  const left = countSegments(halves[0]);
  const right = countSegments(halves[1] ?? "");
  if (left === null || right === null) return false;
  return halves.length === 2 ? left + right < 8 : left === 8;
}

function ipVersion(value: string): 4 | 6 | null {
  if (isIPv4(value)) return 4;
  if (isIPv6(value)) return 6;
  return null;
}

function looksLikeIPAddress(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.includes("://") || /\s/.test(trimmed)) return false;
  if ((trimmed.match(/:/g) ?? []).length >= 2) {
    const parts = trimmed.split(":");
    let validSegments = 0;
    for (const part of parts) {
      if (!part) {
        if (validSegments > 0 || trimmed.startsWith("::")) return true;
        continue;
      }
      if (part.length > 4 || !/^[0-9a-f]+$/i.test(part)) return false;
      validSegments++;
      if (validSegments >= 2) return true;
    }
    return false;
  }
  return trimmed.includes(".") && /^[0-9.]+$/.test(trimmed);
}

function domainHostname(value: string): string | null {
  try {
    let candidate = value;
    if (value.startsWith("//")) candidate = `http:${value}`;
    else if (!value.includes("://")) candidate = `http://${value}`;
    const url = new URL(candidate);
    return (
      url.hostname
        .replace(/^\[|\]$/g, "")
        .replace(/\.$/, "")
        .toLowerCase() || null
    );
  } catch {
    return null;
  }
}

export function companyScopeRuleError(rule: CompanyScopeRule): string {
  const value = rule.value.trim();
  if (!value) return "Enter a scope value";
  if (Array.from(value).length > MAX_COMPANY_SCOPE_VALUE_LENGTH) {
    return `At most ${MAX_COMPANY_SCOPE_VALUE_LENGTH} characters`;
  }
  if (rule.kind === "domain") {
    if (/\s/.test(value)) return "Enter a valid domain or URL without spaces";
    const hostname = domainHostname(value);
    if (!hostname || ipVersion(hostname) !== null) return "Enter a valid domain or URL";
    const labels = hostname.split(".");
    if (
      hostname.length > 253 ||
      labels.length < 2 ||
      labels.some(
        (label) =>
          !label || label.length > 63 || label.startsWith("-") || label.endsWith("-") || !/^[a-z0-9-]+$/i.test(label),
      )
    ) {
      return "Enter a valid domain or URL";
    }
  }
  if (rule.kind === "ip" && ipVersion(value) === null) return "Enter a valid IP";
  if (rule.kind === "cidr") {
    const separator = value.lastIndexOf("/");
    if (separator <= 0) return "Enter a CIDR range";
    const address = value.slice(0, separator);
    const prefixText = value.slice(separator + 1);
    const version = ipVersion(address);
    if (version === null || !/^\d+$/.test(prefixText)) return "Enter a CIDR range";
    const prefix = Number(prefixText);
    if (version === 4 && (prefix < 16 || prefix > 32)) return "IPv4 prefix length must be /16 to /32";
    if (version === 6 && (prefix < 32 || prefix > 128)) return "IPv6 prefix length must be /32 to /128";
  }
  return "";
}

export function classifyCompanyScopeLine(
  raw: string,
  line: number,
  preservedRule?: CompanyScopeRule,
): CompanyScopeTextIssue {
  const value = raw.trim();
  if (Array.from(value).length > MAX_COMPANY_SCOPE_VALUE_LENGTH) {
    return { line, error: `At most ${MAX_COMPANY_SCOPE_VALUE_LENGTH} characters` };
  }
  if (preservedRule) {
    const rule = { kind: preservedRule.kind, value };
    const error = companyScopeRuleError(rule);
    return error ? { line, error } : { line, rule };
  }

  const separator = value.lastIndexOf("/");
  if (
    separator > 0 &&
    (ipVersion(value.slice(0, separator)) !== null || looksLikeIPAddress(value.slice(0, separator)))
  ) {
    const rule: CompanyScopeRule = { kind: "cidr", value };
    const error = companyScopeRuleError(rule);
    return error ? { line, error } : { line, rule };
  }
  if (ipVersion(value) !== null) return { line, rule: { kind: "ip", value } };
  if (looksLikeIPAddress(value)) return { line, error: "Enter a valid IP" };

  const looksLikeDomain = value.includes("://") || (!/\s/.test(value) && value.includes("."));
  if (looksLikeDomain) {
    const hostname = domainHostname(value);
    if (hostname && ipVersion(hostname) !== null) return { line, rule: { kind: "ip", value: hostname } };
    const rule: CompanyScopeRule = { kind: "domain", value };
    const error = companyScopeRuleError(rule);
    return error ? { line, error } : { line, rule };
  }
  if (/icp|备案/i.test(value)) return { line, rule: { kind: "icp", value } };
  return { line, rule: { kind: "keyword", value } };
}

export function parseCompanyScopeText(
  value: string,
  options: { preservedRules?: CompanyScopeRule[] } = {},
): ParsedCompanyScopeText {
  const nonEmpty = value
    .split(/\r?\n/)
    .map((raw, index) => ({ raw, line: index + 1 }))
    .filter(({ raw }) => raw.trim());
  const preserved = new Map<string, CompanyScopeRule[]>();
  for (const rule of options.preservedRules ?? []) {
    const key = rule.value.trim();
    preserved.set(key, [...(preserved.get(key) ?? []), rule]);
  }
  const issues = nonEmpty.map(({ raw, line }) => {
    const key = raw.trim();
    const queue = preserved.get(key);
    const preservedRule = queue?.shift();
    return classifyCompanyScopeLine(raw, line, preservedRule);
  });
  return {
    rules: issues.flatMap((item) => (item.rule ? [item.rule] : [])),
    errors: issues.flatMap((item) => (item.error ? [{ line: item.line, error: item.error }] : [])),
  };
}

export function normalizeCompanyScopeValue(rule: CompanyScopeRule): string {
  const value = rule.value.trim();
  if (rule.kind === "domain") return domainHostname(value) ?? value.toLowerCase();
  if (rule.kind === "icp") return value.toLowerCase().replace(/\s/gu, "");
  if (rule.kind === "keyword") return value.toLowerCase().split(/\s+/u).filter(Boolean).join(" ");
  return value.toLowerCase();
}

type ScopeRecordFields = {
  kind: CompanyScopeKind;
  domain: string;
  net: string;
  value: string;
  raw: string;
  reason: string;
  approved_by_operator: boolean;
  ip_family: number;
  net_start: string;
  net_end: string;
};

type ParsedAddress = { family: 4 | 6; value: bigint };

function parseIPv4Value(value: string): bigint | null {
  if (!isIPv4(value)) return null;
  return value.split(".").reduce((total, part) => (total << BigInt(8)) | BigInt(Number(part)), BigInt(0));
}

function parseIPv6Value(value: string): bigint | null {
  let input = value.toLowerCase();
  if (input.startsWith("[") && input.endsWith("]")) input = input.slice(1, -1);
  if (!input || input.includes("%")) return null;
  const embedded = input.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (embedded) {
    const v4 = parseIPv4Value(embedded[2]);
    if (v4 === null) return null;
    input = `${embedded[1]}${Number((v4 >> BigInt(16)) & BigInt(0xffff)).toString(16)}:${Number(v4 & BigInt(0xffff)).toString(16)}`;
  }
  const halves = input.split("::");
  if (halves.length > 2) return null;
  const parseGroups = (half: string) => (half ? half.split(":") : []);
  const left = parseGroups(halves[0]);
  const right = halves.length === 2 ? parseGroups(halves[1]) : [];
  if (left.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  if (right.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  const total = halves.length === 2 ? left.length + right.length : left.length;
  if (halves.length === 2 ? total >= 8 : total !== 8) return null;
  const groups = halves.length === 2 ? [...left, ...Array(8 - total).fill("0"), ...right] : left;
  return groups.reduce(
    (accumulator, group) => (accumulator << BigInt(16)) | BigInt(Number.parseInt(group, 16)),
    BigInt(0),
  );
}

function formatIPv4Value(value: bigint): string {
  return [BigInt(24), BigInt(16), BigInt(8), BigInt(0)]
    .map((shift) => Number((value >> shift) & BigInt(0xff)))
    .join(".");
}

function formatIPv6Value(value: bigint): string {
  const groups = Array.from({ length: 8 }, (_, index) => Number((value >> BigInt((7 - index) * 16)) & BigInt(0xffff)));
  let bestStart = -1;
  let bestLength = 0;
  for (let index = 0; index < groups.length; ) {
    if (groups[index] !== 0) {
      index += 1;
      continue;
    }
    let end = index;
    while (end < groups.length && groups[end] === 0) end += 1;
    if (end - index > bestLength && end - index >= 2) {
      bestStart = index;
      bestLength = end - index;
    }
    index = end;
  }
  if (bestStart < 0) return groups.map((group) => group.toString(16)).join(":");
  const left = groups
    .slice(0, bestStart)
    .map((group) => group.toString(16))
    .join(":");
  const right = groups
    .slice(bestStart + bestLength)
    .map((group) => group.toString(16))
    .join(":");
  return `${left}::${right}`;
}

function parseAddressValue(value: string): ParsedAddress | null {
  const v4 = parseIPv4Value(value);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = parseIPv6Value(value);
  if (v6 !== null) return { family: 6, value: v6 };
  return null;
}

function prefixBounds(address: ParsedAddress, bits: number) {
  const totalBits = address.family === 4 ? 32 : 128;
  const hostBits = BigInt(totalBits - bits);
  const hostMask = hostBits === BigInt(0) ? BigInt(0) : (BigInt(1) << hostBits) - BigInt(1);
  const start = address.value & ~hostMask;
  const end = start | hostMask;
  return {
    ip_family: address.family,
    net_start: start.toString(16).padStart(32, "0"),
    net_end: end.toString(16).padStart(32, "0"),
  };
}

export function companyScopeRecordFields(
  rule: CompanyScopeRule,
  companyId: string,
  reason = "",
): ScopeRecordFields & { company_id: string } {
  const raw = rule.value.trim();
  const normalized = normalizeCompanyScopeValue(rule);
  const fields: ScopeRecordFields = {
    kind: rule.kind,
    domain: "",
    net: "",
    value: "",
    raw,
    reason,
    approved_by_operator: false,
    ip_family: 0,
    net_start: "",
    net_end: "",
  };
  if (rule.kind === "domain") {
    fields.domain = normalized;
  } else if (rule.kind === "ip") {
    const address = parseAddressValue(normalized);
    if (!address) throw new Error(`Enter a valid IP: ${raw}`);
    const bits = address.family === 4 ? 32 : 128;
    fields.net = `${address.family === 4 ? formatIPv4Value(address.value) : formatIPv6Value(address.value)}/${bits}`;
    Object.assign(fields, prefixBounds(address, bits));
  } else if (rule.kind === "cidr") {
    const separator = normalized.lastIndexOf("/");
    const address = parseAddressValue(normalized.slice(0, separator));
    const bits = Number(normalized.slice(separator + 1));
    const totalBits = address?.family === 4 ? 32 : 128;
    if (!address || !Number.isInteger(bits) || bits < 0 || bits > totalBits) {
      throw new Error(`Enter a valid CIDR range: ${raw}`);
    }
    const hostBits = BigInt(totalBits - bits);
    const hostMask = hostBits === BigInt(0) ? BigInt(0) : (BigInt(1) << hostBits) - BigInt(1);
    const masked = address.value & ~hostMask;
    const canonical = address.family === 4 ? formatIPv4Value(masked) : formatIPv6Value(masked);
    fields.net = `${canonical}/${bits}`;
    Object.assign(fields, prefixBounds(address, bits));
  } else {
    fields.value = normalized;
  }
  return { company_id: companyId, ...fields };
}
