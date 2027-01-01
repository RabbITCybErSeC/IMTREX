# Development & Contributing

This guide covers local development setups, running tests and linters, and the CI checks enforced
on every push and pull request.

---

## Containerized Development (Recommended)

The [`Makefile`](../Makefile) spins up PostgreSQL (`:5433`), the Go backend (`:8787` API / `:8788`
proxy), and the Next.js dev server (`:5173`) in isolated dev containers with persistent build and
module volumes. It automatically selects macOS native `container` on Darwin and `docker` on Linux
and other platforms (override with `CONTAINER_CLI=docker`):

```bash
make development           # start PostgreSQL + Go backend + Next.js frontend
make development-backend   # restart only the Go backend container
make development-frontend  # restart only the Next.js frontend container
make development-logs      # show recent backend & frontend container logs
make development-status    # inspect running dev containers
make development-down      # stop and remove dev containers (keeps volumes)
```

---

## Running Directly on the Host

```bash
./dev.sh    # backend (:8787) + traffic proxy (:8788) + frontend next dev (:5173) -> http://localhost:5173
```

Or run components individually:

- **Backend**: `go run ./cmd/imtrex` (without `-tags embedui`, the frontend is served by `next dev`
  rather than embedded).
- **Frontend**: `cd web && npm run dev` (`/api` is proxied to `:8787`, with hot reload).
- **Mock UI preview (no backend)**: `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`.

---

## Testing, Typechecking & Linting

### Go Backend

```bash
go build ./...
go vet ./...
go test -race -p 1 ./...
```

> PostgreSQL-backed test suites skip automatically when `IMTREX_PG_DSN` is unset. Set
> `IMTREX_PG_DSN` (for example, pointing at the `make development-postgres` container on `:5433`)
> to run the full database integration suite.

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
shellcheck -S warning install.sh update.sh start.sh reset-password.sh build.sh scripts/*.sh
```

---

## CI Quality Gates

Every push and pull request runs two GitHub Actions workflows:

- **[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)**:
  - `go test -race -p 1 ./...`
  - `govulncheck ./...` (Go vulnerability scan)
  - `shellcheck` across operational shell scripts
  - Cross-compilation checks for `linux/amd64`, `darwin/arm64`, and `windows/amd64`
- **[`.github/workflows/cjk-check.yml`](../.github/workflows/cjk-check.yml)**:
  - Runs `python3 tools/find_cjk.py --check` to keep the codebase, UI, and documentation consistently
    in English.
  - Intentional non-ASCII exceptions (such as ICP filing detection patterns, legacy database
    compatibility markers, LLM gateway quota markers, and GBK/non-ASCII test fixtures) are
    explicitly documented in [`tools/cjk-allowlist.json`](../tools/cjk-allowlist.json).

Tag pushes (`v*`) trigger **[`.github/workflows/release.yml`](../.github/workflows/release.yml)**,
which builds cross-platform release archives with `SHA256SUMS` and publishes the multi-arch
`ghcr.io/rabbitcybersec/imtrex` Docker image.
