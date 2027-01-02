# Development & Contributing

This guide covers local development setups, running tests and linters, and the CI checks enforced
on every push and pull request.

---

## Containerized Development (Recommended)

The [`Makefile`](../Makefile) spins up the Go backend (`:8787` API / `:8788` proxy /
`127.0.0.1:8090` PocketBase Admin UI) and the Next.js dev server (`:5173`) in isolated dev
containers with persistent build and module volumes. PocketBase data lives in `./pb_data`; there is
no PostgreSQL container. Containerized dev enables the Admin UI with
`IMTREX_PB_ADMIN_UI=true`, `IMTREX_PB_ADMIN_ADDR=0.0.0.0:8090`, and
`IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK=true` paired strictly with the loopback-only publish
`-p 127.0.0.1:8090:8090`. The Makefile automatically selects macOS native `container` on Darwin
and `docker` on Linux and other platforms (override with `CONTAINER_CLI=docker`):

```bash
make development           # start Go backend + Next.js frontend (embedded PocketBase, no Postgres)
make development-backend   # restart only the Go backend container
make development-frontend  # restart only the Next.js frontend container
make development-logs      # show recent backend & frontend container logs
make development-status    # inspect running dev containers
make development-down      # stop and remove dev containers (keeps volumes)
```

---

## Running Directly on the Host

```bash
./dev.sh    # backend (:8787) + traffic proxy (:8788) + PB admin (127.0.0.1:8090) + frontend next dev (:5173)
```

`dev.sh` enables the PocketBase Admin UI at `http://127.0.0.1:8090/_/` and stores data in
`./pb_data`. Or run components individually:

- **Backend**: `go run ./cmd/imtrex` (without `-tags embedui`, the frontend is served by `next dev`
  rather than embedded; `IMTREX_PB_ADMIN_UI=true` enables the loopback Admin UI on `:8090`).
- **Frontend**: `cd web && npm run dev` (`/api` is proxied to `:8787`, with hot reload).
- **Mock UI preview (no backend)**: `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`.

---

## Testing, Typechecking & Linting

### Go Backend

```bash
go build ./...
go vet ./...
go test -race ./...
```

> All database and server tests run hermetically against per-test `t.TempDir()` PocketBase
> instances; no external database service or environment variable is needed.

### Next.js Frontend (`web/`)

The frontend uses Next.js 16, React 19, TypeScript 5.9, Tailwind CSS v4, and Biome:

```bash
cd web
npx tsc --noEmit     # TypeScript typecheck
npm run check        # Biome lint + format check
npm run check:fix    # Auto-fix Biome issues
```

### Shell Scripts

```bash
shellcheck -S warning install.sh update.sh start.sh reset-password.sh build.sh dev.sh scripts/*.sh
```

---

## CI Quality Gates

Every push and pull request runs two GitHub Actions workflows:

- **[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)**:
  - `go test -race ./...` (hermetic PocketBase tests)
  - `govulncheck ./...` (Go vulnerability scan)
  - `web` job: `npm ci`, `npm run check`, `node --test src/lib/*.test.mjs`, `npm run build:static`,
    and `NEXT_PUBLIC_MOCK=1 npm run build:static`
  - `shellcheck` across operational shell scripts (including `dev.sh`)
  - Cross-compilation checks for `linux/amd64`, `darwin/arm64`, and `windows/amd64`
- **[`.github/workflows/cjk-check.yml`](../.github/workflows/cjk-check.yml)**:
  - Runs `python3 tools/find_cjk.py --check` to keep the codebase, UI, and documentation consistently
    in English.
  - Intentional non-ASCII exceptions (such as ICP filing detection patterns, LLM gateway quota
    markers, and GBK/non-ASCII test fixtures) are explicitly documented in
    [`tools/cjk-allowlist.json`](../tools/cjk-allowlist.json).

Tag pushes (`v*`) trigger **[`.github/workflows/release.yml`](../.github/workflows/release.yml)**,
which builds cross-platform release archives with `SHA256SUMS` and publishes the multi-arch
`ghcr.io/rabbitcybersec/imtrex` Docker image.
