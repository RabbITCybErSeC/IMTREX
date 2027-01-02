# IMTREX Documentation

Welcome to the IMTREX documentation hub. Start with the [project README](../README.md) for an
overview and quick start, then use the guides below for deeper architecture, deployment, API, and
development details.

## Core Guides

| Document | Description |
| --- | --- |
| [System Architecture](architecture.md) | Embedded PocketBase datalayer, isolated `pb_data`, dual-graph model (asset graph + exploration graph), engine layers, intent lifecycle, cross-worker trace exchange, and the planner's shared todolist. |
| [Deployment, Configuration & Upgrading](deployment.md) | Building from source, release archives, `pb_data`/environment configuration, CLI maintenance commands, HTTPS/SSE reverse proxy setup (Nginx), all 5 upgrade paths, and operational hardening. |
| [Docker Image Build Guide](docker.md) | How the local build fits together (`web` static export → `go:embed` → `docker build`), amd64/arm64/multi-arch builds, `./pb_data` isolation, bundled recon toolchain, and troubleshooting. |
| [Development & Contributing](development.md) | Containerized local dev (`make development` with Darwin `container` / Linux `docker`), host `./dev.sh`, PocketBase Admin UI, mock UI preview, Go & frontend test/lint commands, and CI quality gates. |

## API & Integration References

| Document | Description |
| --- | --- |
| [API Endpoints](api-endpoints.md) | PocketBase `/pb/api/*` allowlist, retained Gin `/api/*` control-plane routes, and SSE streams. |
| [MCP Server](MCP_SERVER.md) | Connecting external MCP clients and configuring remote `http` (Streamable HTTP) or `sse` MCP servers. |
| [Vulnerability Traffic Evidence](vulnerability-traffic-evidence.md) | How recorded MITM HTTP traffic is captured, indexed, and bound as verifiable evidence on findings. |

## Component & Operations Guides

Component-specific documentation stays co-located with its implementation:

- **Side Questions (`/btw`)**: [`sidequestion/README.md`](../sidequestion/README.md) — Independent context-snapshot Q&A, streaming, concurrency/budget limits, and HTTP/SSE contract.
- **Egress Guard & Compose Overlays**: [`egress-guard/README.md`](../egress-guard/README.md) — Opt-in egress allowlist enforcement, `cmd/imtrex-scope-export`, Docker Desktop (`docker-compose.desktop.yml`), and SELinux (`docker-compose.selinux.yml`) overlays.
- **Interception Hardening Preset**: [`hardening/README.md`](../hardening/README.md) — Optional stricter `argv` deny rules and cloud metadata IP blocks (`hardening/apply-intercept-rules.sh`).
- **Chrome/Edge Capture Extension**: [`extension/chrome-capture/README.md`](../extension/chrome-capture/README.md) — Manifest V3 browser extension for capturing single-tab traffic into IMTREX.
- **Bundled Wordlists**: [`wordlists/README.md`](../wordlists/README.md) — Curated offline wordlists mounted at `/opt/wordlists` (`common.txt`, `api.txt`, `subdomains.txt`, `params.txt`).
- **Operations Scripts**: [`scripts/backup.sh`](../scripts/backup.sh) (streaming PocketBase backup), `reset-password.sh` (CLI password reset), and [`scripts/rotate-secrets.sh`](../scripts/rotate-secrets.sh) (offline secret key rotation with post-rotation backup).
