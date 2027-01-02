# Deployment, Configuration & Upgrading

This guide covers building IMTREX from source, producing release archives, configuring the server
and reverse proxy, upgrading existing instances, and applying optional hardening and backup tooling.

For quick-start installation (`./install.sh`, `docker compose up -d`, or prebuilt release binaries),
see the [project README](../README.md#quick-start). For building custom or multi-arch Docker images,
see [Docker Image Build Guide](docker.md).

---

## Building From Source

### Single Binary (Linux / macOS)

```bash
# 1) static export of the frontend
cd web && npm ci && npm run build:static && cd ..
# 2) copy it into the embed directory
cp -r web/out server/webui/dist
# 3) build (the frontend is only embedded with -tags embedui)
CGO_ENABLED=0 go build -tags embedui -o imtrex ./cmd/imtrex
./start.sh
```

> `server/webui/dist` must exist **before** the Go build: `//go:embed all:webui/dist` fails at
> compile time when it is missing. Without `-tags embedui` the binary builds fine but serves
> *"the frontend is not embedded in this binary"* instead of the UI.

> Start with `./start.sh` rather than running `./imtrex` directly. It is a supervisor script: when
> the program exits, the exit code decides whether it is restarted, and **the UI one-click update
> relies on it to swap the binary**. To run in the background: `nohup ./start.sh >imtrex.log 2>&1 &`.

### Cross-Platform Release Archives

`build.sh` builds and embeds the frontend, strips debug information via the Go linker, and zips the
release files. In release mode it produces zips for Linux amd64/arm64 and macOS amd64/arm64 by
default:

```bash
./build.sh --release
# artifacts: dist/imtrex-<version>-<os>-<arch>.zip
```

UPX self-extracting binaries can be incompatible with some Linux kernels, virtualized environments,
or security policies, so UPX is off by default. Use `IMTREX_TARGETS` to customize targets; once you
have confirmed compatibility, pass `--upx` explicitly:

```bash
IMTREX_TARGETS=linux/amd64,darwin/arm64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

---

## Configuration

### Embedded PocketBase & Storage

IMTREX embeds PocketBase (pure-Go SQLite) in the single binary; no external database is required.

- **Data directory**: `pb_data/` next to the executable by default. Override with `IMTREX_PB_DATA_DIR`
  or `-pb-data DIR` (Docker Compose mounts `./pb_data:/app/pb_data`). Keep `pb_data` outside
  `./data` and never mount it into `imtrex-runner`.
- **Workspace data**: `-data DIR` defaults to `data/` and holds workspaces,
  transcripts, the FTS5 traffic index, evidence blobs, and task archives.
- **Migrations & seeds**: compiled PocketBase migrations and built-in seeds run automatically on
  every start; `data.db` and `auxiliary.db` are owner-only (`0600`).
- **Secrets**: `keys/secret.key` (or `IMTREX_JWT_KEY_DIR`) holds the AES-256-GCM key for sealed
  fields. `IMTREX_SECRET_KEY` may supply the key from the environment but is scrubbed after startup;
  archive the old `keys/secret.key` before rotating.
- **Config file**: `config.json` is optional and only covers `skill_dir` and `archive_s3` (see
  [`config.example.json`](../config.example.json)).
- **PocketBase Admin UI (opt-in, loopback only)**: set `IMTREX_PB_ADMIN_UI=true` to serve `/_/` on
  `IMTREX_PB_ADMIN_ADDR` (default `127.0.0.1:8090`). Non-loopback binds are refused unless
  `IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK=true`, and every request is checked for a loopback `Host`
  header. Production Compose keeps the UI disabled and port `8090` unpublished; create the Admin
  account with `./imtrex superuser upsert --email admin@example.com`.

### CLI Maintenance Commands

```bash
./imtrex backup --out -                 # stream a verified .zip backup to stdout (or --out file)
./imtrex reset-password                 # reset break-glass user (password via stdin or IMTREX_NEW_PASSWORD)
./imtrex reset-password --username NAME # reset a specific user
./imtrex superuser upsert --email admin@example.com   # Admin UI superuser (IMTREX_PB_SUPERUSER_PASSWORD or stdin)
./imtrex user create|disable|enable --username NAME   # manage secondary users
./imtrex -rotate-secrets                # offline secret rotation (stop imtrex first)
```

Passwords are read from stdin or the named environment variable, never from argv. Live operations
delegate over the local admin socket when `imtrex` is running; otherwise they run offline under the
exclusive `.imtrex.lock`. Use `-pb-data DIR` to target a non-default data directory.

### LLM & Concurrency

- **LLM credentials**: `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or configure
  providers directly on the **LLM configuration** page in the UI.
- **Optional overrides**: `IMTREX_LLM_PROVIDER`, `IMTREX_LLM_MODEL`, `IMTREX_LLM_BASE_URL`,
  `IMTREX_LLM_PROXY`.
- **Concurrency**: The number of work agents per task is configured under **System settings**
  (default `3`).
- **Remote MCP**: Under **System settings**, pick `http` (Streamable HTTP) or `sse` (legacy SSE).
  Legacy SSE services typically open the event stream with `GET /sse` and receive JSON-RPC requests
  on `/message?sessionId=...`; set the URL to `/sse` and add `Authorization=Bearer <token>`. See
  [MCP Server](MCP_SERVER.md) for details.
- **Common flags**: `./start.sh -addr :8787 -data ./data -pb-data ./pb_data -proxy :8788`
  (`-addr` serves the frontend, `/pb/api/*`, and `/api/*`; `-proxy` is the traffic recording proxy).
  `start.sh` passes flags through to `imtrex` verbatim.

### Deploying Behind a Reverse Proxy (HTTPS / Port 443)

The frontend and the API/SSE are served on the same backend port (`:8787` by default), and the
realtime activity stream uses a **same-origin** URL by default, so **you do not need to configure
`NEXT_PUBLIC_SSE_BASE`**: expose only 443 publicly and keep 8787 on the internal network.

SSE is a long-lived connection with continuous pushes, so the reverse proxy **must disable
buffering**; otherwise the browser connects but never receives events (the activity stream spins).
Nginx example:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Critical for SSE: no buffering, long timeout, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> Set `NEXT_PUBLIC_SSE_BASE` **at build time** only when SSE must come from a different origin than
> the page (for example, a dedicated subdomain). The variable is baked into the static bundle by
> `next build`, so setting it at container runtime has no effect.

---

## Upgrading

> **v3.0.0 clean-slate cutover:** Embedded PocketBase replaces PostgreSQL. There is no
> PostgreSQL-to-PocketBase data migrator and legacy v1–v3 task archives fail closed with a format
> error. Operators needing historical data should export reports before upgrading or stay on the
> prior release tag.
>
> An upgrade replaces the program only and preserves `./pb_data`, `./data`, `./keys`, and `./skills`.
> **Migrations need no manual step** — PocketBase migrations run automatically on startup.
> `./update.sh` always creates a verified pre-upgrade `.zip` backup in `$BACKUP_DIR` (default
> `./backups`) via [`scripts/backup.sh`](../scripts/backup.sh) before pulling or rebuilding. To roll
> back after a schema change, stop `imtrex`, restore the pre-upgrade `.zip` into `<pbDataDir>` with
> the matching `keys/secret.key`, and start the previous binary/image.

### Option 1: One-Click Update From the UI (Recommended)

On **System settings** (`/system/settings`), the **Version and updates** card lets you check for and
install new versions without logging into the server.

When you click **Update**: the release package for the current platform is downloaded -> verified
against `SHA256SUMS` -> smoke-tested with `-h` -> staged as `imtrex.new` -> the program exits and
`start.sh` restarts it, completing the swap.

- **Safe rollback**: if verification or smoke testing fails, the staged file is discarded. If the
  swapped-in binary fails to start 3 times in a row, `start.sh` rolls back to `imtrex.old` (keeping
  the failing binary as `imtrex.failed` for diagnosis). You can also roll back manually from the UI
  (note: database schema changes are not rolled back).
- **Interrupts running tasks**: an update restarts the server, so run it when idle.
- **Development builds**: updating is disabled when the version is `dev` or has a `git describe`
  suffix.
- **Docker note**: UI updates replace only the `imtrex` binary, not the container image's baked-in
  toolchain, and recreating the container reverts to the image's binary. To upgrade the full image,
  use `docker compose pull imtrex && docker compose up -d imtrex`.
- **Proxy support**: configure **global proxy** on the same page if reaching GitHub requires a
  proxy. Updates are downloaded only from GitHub domains over HTTPS.

### Option 2: One-Click Update Script

```bash
cd IMTREX
./update.sh
```

Runs a mandatory pre-upgrade streaming backup first (live via `exec -T` or stopped via
`run --rm -T`), optionally runs `git pull`, then lets you choose **(1) Docker update** (pulls
`IMTREX_TAG`, defaulting to `latest`, and recreates `imtrex`) or **(2) Local rebuild** (rebuilds
static frontend and `./imtrex`). Use `./update.sh --local` or `./update.sh --docker` to skip the
menu.

### Option 3: Docker Compose (Manual)

```bash
cd IMTREX
git pull                       # update compose / scripts (optional)
# To pin a version: set IMTREX_TAG=v0.3.15 in .env; otherwise latest is used
docker compose pull imtrex
docker compose up -d imtrex    # restart on the new image -> PocketBase migrations run automatically
docker image prune -f          # clean up old images (optional)
```

### Option 4: Prebuilt Binary (Releases)

Download the new zip from [Releases](https://github.com/RabbITCybErSeC/IMTREX/releases), stop the
old process, overwrite `imtrex` and `skills/` (keeping your `config.json`, `pb_data/`, `data/`, and
`keys/`), then restart:

```bash
cp -r <unpacked dir>/skills ./ && cp <unpacked dir>/imtrex ./
./start.sh
```

### Option 5: Rebuild From Source

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o imtrex ./cmd/imtrex
# restart ./start.sh
```

---

## Hardening, Egress Control & Operations

- **Egress Guard & Compose Overlays**: See [`egress-guard/README.md`](../egress-guard/README.md) for
  opt-in egress allowlist enforcement (`cmd/imtrex-scope-export`), Docker Desktop workspace path
  support (`docker-compose.desktop.yml`), and SELinux bind-mount labels
  (`docker-compose.selinux.yml`).
- **Interception Hardening Preset**: See [`hardening/README.md`](../hardening/README.md) to apply
  stricter shell-aware `argv` deny rules and cloud metadata IP blocks.
- **Backups, Password Reset & Secret Rotation**: Use
  [`scripts/backup.sh`](../scripts/backup.sh) (`--local` or `--docker`, streams `imtrex backup --out -`
  from running or stopped `imtrex`, verifies the `.zip`, and prunes with `--keep N`),
  `./reset-password.sh` (`imtrex reset-password` via stdin/env, never argv), and
  [`scripts/rotate-secrets.sh`](../scripts/rotate-secrets.sh) (requires `imtrex` stopped, warns you
  to archive the old `keys/secret.key`, rotates encrypted values and sessions offline, then creates
  a post-rotation backup). Back up `pb_data` and `data/evidence` together; pre-rotation backups
  require the archived old `keys/secret.key`.
