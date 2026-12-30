# Opt-in Egress Guard, Scope Exporter, and Compose Overlays

This directory and the companion Compose overlays add defense-in-depth without
changing the default stack:

- `cmd/imtrex-scope-export` exports operator-approved scope JSON into a
  deterministic egress-guard allowlist.
- `egress-guard/docker-compose.egress-guard.yml` runs an opt-in egress-guard
  container that enforces the exported allowlist for clients that use it.
- `docker-compose.desktop.yml` makes Docker-out-of-Docker workspace paths work
  on Docker Desktop for macOS and Windows.
- `docker-compose.selinux.yml` applies private `:Z` SELinux labels to the host
  bind mounts on enforcing SELinux hosts.

The base `docker-compose.yml` never requires the egress guard, and no SQL
migration is needed.

## Scope exporter

Build the stdlib-only exporter:

```bash
go build -o bin/imtrex-scope-export ./cmd/imtrex-scope-export
```

### Input

The exporter reads one JSON object from `-input` (default `-`, stdin). It
accepts both the Task Egress API response and a JSON export of the approved
scope tables:

```json
{
  "task_scope": [
    {"kind": "root_domain", "domain": "example.com", "source": "manual", "approved_by_operator": true, "expanded": false},
    {"kind": "subdomain", "domain": "api.example.com", "source": "agent", "approved_by_operator": true, "expanded": false},
    {"kind": "ip", "net": "203.0.113.10/32", "source": "manual", "approved_by_operator": true},
    {"kind": "cidr", "net": "10.20.30.0/24", "source": "agent", "approved_by_operator": true}
  ],
  "task_scope_egress": [
    {"kind": "domain", "value": "company.example.org"},
    {"kind": "cidr", "value": "198.51.100.0/24"}
  ],
  "company_scope": [
    {"kind": "domain", "domain": "company.example.net", "approved_by_operator": true}
  ],
  "grants": [
    {"kind": "domain_suffix", "value": "grant.example"},
    {"kind": "exact_ip", "value": "198.51.100.5"}
  ],
  "task_allow_rules": [
    {"enabled": true, "action": "allow", "kind": "domain_suffix", "pattern": "allow-rule.example"}
  ]
}
```

The Task Egress API response (`GET /api/tasks/:id/egress`) is also accepted
directly:

```json
{
  "task_id": "42",
  "domains": ["api.example.com"],
  "cidrs": ["203.0.113.10/32"]
}
```

Approval rules are enforced by the exporter, not trusted from the caller:

- Top-level `domains`, `cidrs`, and `networks` are treated as already approved
  allowlist values.
- `task_scope` rows are included only when `approved_by_operator` is true (or
  `source` is `manual`) and `expanded` is false. Unapproved agent/auto rows and
  expanded rows are validated but never exported. `company`, `icp`, and
  `keyword` rows are ignored; unknown kinds fail the export.
- `task_scope_egress` rows are frozen operator-approved snapshots and are
  always included. Unknown kinds fail the export.
- `company_scope` rows are included only when `approved_by_operator` is true.
- `grants` follow `db.TaskScopeGrants`: `domain_suffix`, `exact_domain`, and
  `fuzzy_domain` map to domains; `cidr`, `exact_ip`, and `fuzzy_ip` map to
  networks. A grant with `approved_by_operator: false` is excluded.
- `task_allow_rules` include only rules with `enabled: true` and
  `action: "allow"`. URL rule kinds are rejected because the allowlist holds
  only domains and CIDRs.

A JSON export of the database tables can be produced with:

```sql
SELECT json_build_object(
  'task_scope', COALESCE((
    SELECT json_agg(row_to_json(s)) FROM (
      SELECT kind, domain, net::text AS net, source, approved_by_operator, expanded
      FROM task_scope WHERE task_id = 42 ORDER BY id
    ) s), '[]'::json),
  'task_scope_egress', COALESCE((
    SELECT json_agg(row_to_json(e)) FROM (
      SELECT kind, value FROM task_scope_egress WHERE task_id = 42 ORDER BY id
    ) e), '[]'::json),
  'company_scope', COALESCE((
    SELECT json_agg(row_to_json(c)) FROM (
      SELECT cs.kind, cs.domain, cs.net::text AS net, cs.approved_by_operator
      FROM company_scope cs
      WHERE cs.company_id IN (
        SELECT company_id FROM task_scope
        WHERE task_id = 42 AND kind = 'company' AND approved_by_operator = true
      )
      ORDER BY cs.id
    ) c), '[]'::json),
  'task_allow_rules', COALESCE((
    SELECT json_agg(row_to_json(r)) FROM (
      SELECT enabled, action, kind, pattern
      FROM task_intercept_rules WHERE task_id = 42 ORDER BY id
    ) r), '[]'::json)
);
```

### Output and flags

```bash
bin/imtrex-scope-export -input scope.json -output egress-guard/allowlist.json
bin/imtrex-scope-export -input scope.json -format text
bin/imtrex-scope-export -input scope.json -format domains
bin/imtrex-scope-export -input scope.json -format cidrs
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-input` | `-` | Scope JSON path, or `-` for stdin |
| `-output` | `-` | Allowlist path, or `-` for stdout |
| `-format` | `json` | `json`, `text` (domains then networks), `domains`, or `cidrs` |
| `-allow-empty` | `false` | Allow an empty allowlist instead of failing closed |

The JSON output matches the egress proxy policy format and can be mounted
directly as `IMTREX_EGRESS_POLICY_FILE`:

```json
{
  "domains": [
    "api.example.com",
    "example.com"
  ],
  "networks": [
    "198.51.100.0/24",
    "203.0.113.10/32"
  ]
}
```

Security and determinism guarantees:

- Domains are lowercased, wildcard prefixes are reduced to suffixes, trailing
  dots are removed, and invalid labels or embedded separators fail the export.
- Networks are masked to canonical CIDRs; bare IPs become `/32` or `/128`, and
  IPv4-mapped IPv6 prefixes are normalized. IPv6 zones are rejected.
- Duplicate entries are removed. Domains and networks are sorted
  lexicographically, so identical input sets produce byte-identical output.
- Any invalid entry in an egress row fails the whole export, even if the row is
  unapproved. Empty results fail closed unless `-allow-empty` is passed.
- Limits match the sandbox: at most 8,192 entries and 120 KiB of canonical
  entries, with a 2 MiB input bound. Input must be a single JSON object.
- `-output` writes a temporary file in the target directory and atomically
  renames it, so a failed export never leaves a partial allowlist. A failed
  export also leaves any existing allowlist untouched.

Exit codes: `0` success, `1` invalid input or refused empty export, `2` usage
error.

## Egress-guard Compose overlay

Generate the allowlist first, then start the stack with the overlay:

```bash
go build -o bin/imtrex-scope-export ./cmd/imtrex-scope-export
bin/imtrex-scope-export -input scope.json -output egress-guard/allowlist.json
docker compose -f docker-compose.yml -f egress-guard/docker-compose.egress-guard.yml up -d --build
```

The overlay builds `egress-guard` from `Dockerfile.egress-proxy` and runs it as
a non-root, read-only container with all capabilities dropped:

- HTTP CONNECT proxy on `127.0.0.1:3128` and SOCKS5 proxy on `127.0.0.1:1080`,
  both bound to loopback by default.
- Policy loaded at startup from `./egress-guard/allowlist.json` (override with
  `IMTREX_EGRESS_GUARD_POLICY_FILE`). A missing or malformed policy fails
  closed at startup.
- Audit decisions appended to `/var/lib/imtrex/egress-guard/egress.jsonl` in
  the `egress-guard-audit` named volume.
- Optional environment variables: `IMTREX_EGRESS_GUARD_IMAGE`,
  `IMTREX_EGRESS_GUARD_POLICY_FILE`, `IMTREX_EGRESS_GUARD_HTTP_PORT`,
  `IMTREX_EGRESS_GUARD_SOCKS5_PORT`, and `IMTREX_EGRESS_GUARD_NEVER_CIDRS`.

Clients opt in by using the proxy (for example `HTTP_PROXY=http://egress-guard:3128`
inside the Compose network, or `http://127.0.0.1:3128` from the host). The
proxy enforces the operator-approved allowlist plus its built-in never-list.
Because only traffic sent through the proxy is filtered, keep the sandbox
runner's per-task internal networks enabled as the primary worker isolation
control. After exporting a new allowlist, restart the guard so it reloads the
policy:

```bash
bin/imtrex-scope-export -input scope.json -output egress-guard/allowlist.json
docker compose -f docker-compose.yml -f egress-guard/docker-compose.egress-guard.yml restart egress-guard
```

Inspect logs and audit output with:

```bash
docker compose -f docker-compose.yml -f egress-guard/docker-compose.egress-guard.yml logs -f egress-guard
docker compose -f docker-compose.yml -f egress-guard/docker-compose.egress-guard.yml exec egress-guard cat /var/lib/imtrex/egress-guard/egress.jsonl
```

## Docker Desktop overlay

Docker Desktop on macOS and Windows runs the engine in a VM, so per-task bind
mounts passed to the Docker daemon must use a host-absolute path that is also
shared with the VM. Export the absolute path of `./data` and merge the overlay
from the repository root:

```bash
export IMTREX_RUNNER_WORKSPACE_ROOT="$PWD/data"
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

PowerShell equivalent:

```powershell
$env:IMTREX_RUNNER_WORKSPACE_ROOT = (Join-Path (Get-Location) "data")
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

The overlay mounts that path at the same location inside `imtrex-runner` and
fails closed if `IMTREX_RUNNER_WORKSPACE_ROOT` is unset or empty. Make sure the
project drive or folder is available to Docker Desktop's file sharing. The
overlay can be combined with the egress-guard overlay by listing both files
after `docker-compose.yml`.

## SELinux overlay

On enforcing SELinux hosts (Fedora, RHEL, CentOS), merge the SELinux overlay so
the container processes receive the correct private `:Z` labels on `./data`,
`./keys`, and `./skills`:

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

`./keys` keeps a private label and must never be mounted into another
container; the shared lowercase label is not used. Do not reuse these
directories from unrelated containers. If files were copied from an unlabeled
location, restore their SELinux context on the host (for example with
`restorecon -R`). This overlay targets Linux SELinux hosts; use the Docker
Desktop overlay instead on macOS and Windows.
