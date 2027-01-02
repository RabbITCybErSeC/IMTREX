<div align="center">

# IMTREX

AI-driven autonomous penetration testing system (Go + Gin + embedded PocketBase, Next.js frontend)

</div>

---

## About

IMTREX is an AI-driven autonomous penetration testing system: a single Go binary with the Next.js
frontend and embedded PocketBase runtime (pure-Go SQLite) built in. Multiple LLM agents explore a
dual-graph model of your scope, exchange execution traces between workers, and keep multi-step
attack chains stable through a shared todolist.

IMTREX is an **actively modernized, hardened evolution of
[Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX)** (building on the 0.3.15 codebase and the
English localization foundation from [KbaHaxor/ARTEX-EN](https://github.com/KbaHaxor/ARTEX-EN)).
Upstream licensing, copyright, and terms of use are inherited and preserved under AGPL-3.0 (see
[License and disclaimer](#license-and-disclaimer)).

The dedicated multi-arch Docker image is published to GitHub Container Registry:

```bash
docker pull ghcr.io/rabbitcybersec/imtrex:latest
```

### What's Improved in IMTREX

- **Embedded PocketBase Datalayer**: Pure-Go SQLite PocketBase (`core.App`) stores all collections in
  an isolated `./pb_data` directory, exposes an allowlisted `/pb/api/*` API and Realtime, and keeps
  the opt-in loopback-only Admin UI on `127.0.0.1:8090/_/`. See
  [`docs/architecture.md`](docs/architecture.md) and [`docs/api-endpoints.md`](docs/api-endpoints.md).
- **Internalized Agent Runtime (`internal/agentkit`)**: Internalized and pruned the agent runtime
  and LLM wire transport directly into the repository (preserving Apache-2.0 provenance in
  [`internal/agentkit/NOTICE`](internal/agentkit/NOTICE)), removing external runtime coupling and
  unused transitive dependencies.
- **Hardening & Defense-in-Depth**:
  - Opt-in **Egress Guard & Scope Exporter** ([`egress-guard/README.md`](egress-guard/README.md),
    `cmd/imtrex-scope-export`) plus Docker Desktop (`docker-compose.desktop.yml`) and SELinux
    (`docker-compose.selinux.yml`) Compose overlays.
  - Optional **Interception Hardening Preset** ([`hardening/README.md`](hardening/README.md)) adding
    shell-aware `argv` deny rules and cloud metadata IP blocks.
  - Operational scripts for streaming PocketBase backups (`scripts/backup.sh`), password reset
    (`reset-password.sh`), and offline secret rotation (`scripts/rotate-secrets.sh`).
- **Modernized Frontend & Tooling (`web/`)**: Next.js 16, React 19, TypeScript 5.9, Tailwind CSS v4,
  and Biome (`lint` / `format` / `check`) with `husky` + `lint-staged` pre-commit hooks.
- **Containerized Local Dev Environment (`Makefile`)**: Unified `make development` workflow with
  automatic macOS native `container` CLI support on Darwin and `docker` fallback on Linux.
- **Automated Security & Quality CI**: `go test -race`, `govulncheck`, `shellcheck`, cross-platform
  build checks (`linux/amd64`, `darwin/arm64`, `windows/amd64`), and CI-enforced English
  localization across the codebase, UI, prompts, and docs.
- **Independent Multi-Arch Releases**: Dedicated GHCR images (`ghcr.io/rabbitcybersec/imtrex`) and
  checksum-verified cross-platform release archives ([`.github/workflows/release.yml`](.github/workflows/release.yml)).

---

## Key Features

- **Dual-Graph Autonomous Engine**: Splits globally shared assets (`asset graph`) from per-task
  exploration chains (`exploration graph`), linked by anchors for live asset test coverage.
- **Approval Record Details**: Expandable interception and approval records across the global
  "Approval records" page, per-task "Interception approvals" view, and chat approval cards (modeled
  after [AegisHook's `CallDetail`](https://github.com/RuoJi6/AegisHook/blob/main/web/src/components/CallDetail.vue)).
- **Asset Sync (ScopeSentry)**: Connect [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) on
  the **Asset sync** page to import domains, subdomains, IPs, ports, sites, and endpoints by project
  or task directly into IMTREX's asset graph.
- **Manual Finding Retests**: Trigger dedicated `retester` agent sessions from any finding row or
  finding detail page without restarting the original scan. Conclusions (`Still reproducible`,
  `Fixed`, `Inconclusive`), evidence, and session links are persisted; a confirmed `Fixed`
  conclusion automatically updates the finding's disposition while preserving original evidence.
- **Side Questions (`/btw`)**: Ask context-aware follow-up questions against a live agent snapshot
  without interrupting the main tool loop ([`sidequestion/README.md`](sidequestion/README.md)).
- **Recorded MITM Traffic & Evidence**: Full HTTP/HTTPS traffic capture, full-text response search,
  and verifiable traffic evidence binding on findings
  ([`docs/vulnerability-traffic-evidence.md`](docs/vulnerability-traffic-evidence.md)).

---

## Quick Start

> Requires an **LLM API key** (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, also configurable in the
> UI). All data is stored in an embedded PocketBase runtime; no external database is required.

### Option 1: One-Click Install Script (Recommended)

```bash
git clone https://github.com/RabbITCybErSeC/IMTREX.git
cd IMTREX
./install.sh
```

Choose **(1) All Docker** (generates `.env` and runs `docker compose up -d`) or **(2) Local**
(builds the single binary with embedded UI and starts it; data lives in `./pb_data`). Then open
**http://localhost:8787** (`/setup` creates the admin password using the one-time setup token
printed to the server logs).

### Option 2: Docker Compose (Manual)

```bash
git clone https://github.com/RabbITCybErSeC/IMTREX.git
cd IMTREX
cp .env.example .env          # set IMTREX_RUNNER_TOKEN, optionally ANTHROPIC_API_KEY
docker compose up -d          # pulls ghcr.io/rabbitcybersec/imtrex
# -> http://localhost:8787
```

The image ships with the recon toolchain (`nmap`, Playwright + Chromium, `ripgrep`, `curl`, `jq`,
`dnsutils`, `whois`, etc.) and persists `./pb_data`, `./data`, `./keys`, and `./skills` as bind mounts.

### Option 3: Prebuilt Binary (Releases)

Download the archive for your platform from
[Releases](https://github.com/RabbITCybErSeC/IMTREX/releases):

```bash
cp config.example.json config.json   # optional: skill_dir and S3 archive settings
./start.sh                           # supervisor script -> http://localhost:8787
```

> Always run `./start.sh` instead of `./imtrex` directly so UI one-click updates and automatic
> rollback work. For source builds, custom Docker images, Nginx HTTPS/SSE reverse proxy setup, and
> upgrade procedures, see [`docs/deployment.md`](docs/deployment.md) and
> [`docs/docker.md`](docs/docker.md).

---

## Architecture Overview

```mermaid
flowchart LR
  UI["Next.js UI (go:embed)"] -->|HTTP / SSE| SRV["Go + Gin Server"]
  SRV --> ENG["Planner & Worker Engine"]
  ENG --> AG["internal/agentkit"]
  AG --> DB[("Embedded PocketBase (SQLite WAL, ./pb_data)")]
  AG --> SUB["MITM Proxy / Intercept Guard / MCP / Skills"]
```

Read the full breakdown — layer table, dual-graph schema, event-driven intent loop, cross-worker
trace exchange, and planner shared todolist — in **[`docs/architecture.md`](docs/architecture.md)**.

---

## Documentation

Browse the full index in **[`docs/README.md`](docs/README.md)**:

- **[System Architecture](docs/architecture.md)** — Dual-graph design, engine loop, worker traces, and shared todolist
- **[Deployment, Configuration & Upgrading](docs/deployment.md)** — Source builds, release archives, Nginx SSE reverse proxy, and upgrades
- **[Docker Image Build Guide](docs/docker.md)** — Local amd64/arm64/multi-arch image builds and troubleshooting
- **[Development & Contributing](docs/development.md)** — `make development` (Darwin `container` / Linux `docker`), `./dev.sh`, tests, Biome, and CI gates
- **[API Endpoints](docs/api-endpoints.md)** — PocketBase `/pb/api/*` allowlist, retained Gin `/api/*` routes, and SSE streams
- **[MCP Server](docs/MCP_SERVER.md)** — Remote `http` and legacy `sse` MCP integration
- **[Vulnerability Traffic Evidence](docs/vulnerability-traffic-evidence.md)** — Traffic capture and finding evidence binding

---

## References

- [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX)
- [KbaHaxor/ARTEX-EN](https://github.com/KbaHaxor/ARTEX-EN)
- [oritera/Cairn](https://github.com/oritera/Cairn)

---

## License and disclaimer

### Open source license

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; the full
terms are in the [LICENSE](LICENSE) file at the repository root.

This means anyone is free to use, modify and distribute this project, but **derivative works must
also be released under AGPL-3.0**; in particular, **if you modify this project and make it available
to users over a network (e.g. by deploying it as an online service), you must also make the complete
corresponding source code available to those users**.

> ⚠️ **Important**: an open source license does not itself restrict what the software may be used
> for. The "Permitted use" and "Disclaimer" sections below are additional terms and a formal
> statement from the author to users. Please observe them.

**IMTREX is intended solely for personal study, source code research and local technical validation.
It must not be used to launch actual tests against any online system or website.**

### Permitted use

- Only for **reading, studying and researching this project's source code**, and for validating
  technical principles in a **locally isolated environment**;
- Suitable for personal study, academic research, code review and other non-offensive purposes.

### Prohibited use

- **Using this tool to scan, probe, exploit or attack any website, online service or networked
  system is strictly prohibited** (whether or not you have authorization, and whether or not the
  assets are your own);
- Using this tool for any real penetration test, red/blue team engagement or production environment
  is strictly prohibited;
- Using this tool for unauthorized intrusion, data theft, extortion, denial of service or any
  destructive or criminal activity is strictly prohibited;
- Using this tool for anything that violates the laws and regulations of your country or region is
  strictly prohibited.

### Compliance responsibility

Users must comply with all laws and regulations on cybersecurity, data protection and computer crime
in their own country or region (in mainland China these include, but are not limited to, the
Cybersecurity Law, the Data Security Law, the Personal Information Protection Law and the related
judicial interpretations). **All legal liability and consequences arising from use of this tool rest
solely with the user.**

### Disclaimer

This project is provided "AS IS", without warranty of any kind, express or implied. The author and
contributors accept no liability for any direct or indirect loss, data loss, system damage or legal
dispute resulting from use of this tool, whether or not it was used appropriately. **By downloading,
installing or using this project, you confirm that you have read, understood and agreed to all of
the above terms.**
