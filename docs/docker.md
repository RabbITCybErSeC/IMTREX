# Building the Docker image

The dedicated IMTREX image is published to GitHub Container Registry as
`ghcr.io/rabbitcybersec/imtrex` by this repository's release workflow. `docker compose up -d` pulls
that image out of the box, so you only need to build a local image when customizing the binary or
toolchain.

This is still the recommended way to run IMTREX under Docker: unlike a native binary, the image
carries the whole recon toolchain (nmap, Playwright + chromium, dnsutils, whois, netcat, ripgrep, jq,
Python 3.12, Node 20) that the agents reach for through `Bash`.

---

## How the build is put together

The Dockerfile **compiles nothing**. It installs the tooling and copies in a Go binary you built
beforehand:

```dockerfile
COPY dist/${TARGETARCH}/imtrex /app/imtrex
```

So the real work happens before `docker build`, in three steps:

```
web/  --(next build, NEXT_EXPORT=1)-->  web/out
web/out  --(copy)-->  server/webui/dist
server/webui/dist  --(go build -tags embedui)-->  dist/<arch>/imtrex   <-- the image copies this
```

The frontend ends up **inside the binary** via `//go:embed all:webui/dist`. That is why
`.dockerignore` excludes `web/out` and `server/webui/dist`: the image never needs them, the binary
already carries them. It also means `server/webui/dist` has to exist at **Go build time**, not at
`docker build` time.

Upstream's CI does the same thing — it builds the Linux binaries in one job and the image job just
downloads them into `dist/amd64` and `dist/arm64` before building.

---

## Prerequisites

| | Version | Notes |
| --- | --- | --- |
| Go | >= 1.27 | see `go.mod` |
| Node | >= 20 | Playwright requires it; the image installs 20.x itself |
| Docker | with Compose v2 | `docker compose version` must work |

---

## Build (amd64)

The common case: an x86-64 server or an Intel/AMD desktop.

```bash
# 1) static export of the frontend  (~3-4 min)
cd web && npm ci && npm run build:static && cd ..

# 2) copy it into the embed directory
rm -rf server/webui/dist && cp -r web/out server/webui/dist

# 3) cross-compile the LINUX binary the image expects  (~1 min, ~49 MB)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -o dist/amd64/imtrex ./cmd/imtrex

# 4) build the image  (~5-10 min the first time: apt + npm + chromium)
docker build -t imtrex:latest .
```

> `GOOS=linux` is not optional. The image copies a Linux ELF binary; building without it on macOS
> produces a Mach-O binary and the container exits immediately with `exec format error`.

---

## Build (arm64, or both)

For an ARM server or Apple Silicon, swap the architecture — the directory name must match
`TARGETARCH`, so `arm64` goes in `dist/arm64`:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags embedui -o dist/arm64/imtrex ./cmd/imtrex
docker build -t imtrex:latest .
```

For a **multi-arch** image, build both binaries first, then use buildx. Only the apt/npm layer is
emulated, which is why the release workflow does it this way:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -o dist/amd64/imtrex ./cmd/imtrex
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags embedui -o dist/arm64/imtrex ./cmd/imtrex

docker buildx create --use --name imtrex-builder   # once
docker buildx build --platform linux/amd64,linux/arm64 -t imtrex:latest --load .
```

> `--load` with more than one platform needs the **containerd image store** (Docker Desktop:
> Settings -> General -> "Use containerd for pulling and storing images"; check with
> `docker info | grep snapshotter`). Without it the classic image store cannot hold a manifest list,
> so either `--push` to a registry or build one platform at a time.

---

## Run it

The tracked compose file already points at the published image:

```bash
cp .env.example .env            # set IMTREX_RUNNER_TOKEN, optionally ANTHROPIC_API_KEY
docker compose up -d
```

Then open **http://localhost:8787** (the first visit goes to `/setup` to set the admin password
using the one-time setup token printed in the container logs). The Compose stack runs `imtrex` and
`imtrex-runner` only; embedded PocketBase persists to `./pb_data` and the production Compose file
keeps `IMTREX_PB_ADMIN_UI=false` with port `8090` unpublished.

To run a locally built image instead, copy the override template rather than editing the tracked
file:

```bash
cp docker-compose.override.yml.example docker-compose.override.yml
docker compose up -d
```

`docker compose` merges `docker-compose.override.yml` automatically. It contains:

```yaml
services:
  imtrex:
    image: imtrex:latest
    pull_policy: never
```

`pull_policy: never` matters: the image only exists locally, and without it compose tries to pull
`imtrex:latest` and fails.

Verify you are on the right build:

```bash
docker compose exec imtrex /app/imtrex -h      # the help text is in English
```

---

## Upgrading

For the published image:

```bash
docker compose pull imtrex
docker compose up -d imtrex
```

`./update.sh` creates a mandatory pre-upgrade streaming backup and does the same thing; the
one-click update in the UI downloads the matching IMTREX release binary and `SHA256SUMS` from this
repository.

For a locally built image, rebuild and recreate:

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && cp -r web/out server/webui/dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -o dist/amd64/imtrex ./cmd/imtrex
docker build -t imtrex:latest .
docker compose up -d imtrex
```

Data is unaffected either way: `./pb_data`, `./data`, `./keys`, and `./skills` survive a rebuild,
and PocketBase migrations run automatically on every start. Version 3.0.0 is a clean-slate
cutover from PostgreSQL (no PostgreSQL data migration); restore a pre-upgrade `.zip` backup with the
matching `keys/secret.key` to roll back.

---

## What is in the image

Base `python:3.12-slim-bookworm`, plus:

- **Recon / network**: `nmap`, `dnsutils` (dig, nslookup), `whois`, `netcat-openbsd`, `telnet`, `ping`, `curl`, `wget`
- **Browser**: `@playwright/mcp`, `@playwright/cli`, `playwright` and **chromium with its system deps**, all preinstalled so nothing is downloaded at runtime
- **General**: `ripgrep`, `jq`, `git`, `unzip`, `vim`, Node 20, Python 3.12

Ports `8787` (UI + API) and `8788` (recording proxy). `./pb_data`, `./data`, `./keys`, and
`./skills` are bind-mounted from the project root, so editing a skill needs no rebuild — the
container reads the host copy. `./pb_data` is mounted only on `imtrex`, never on `imtrex-runner`.

To add a tool the agents should reach through `Bash`, extend the apt line in the `Dockerfile`; the
comment there already marks it as the place to adjust.

---

## Troubleshooting

**`COPY dist/amd64/imtrex: not found`**
Step 3 was skipped or wrote somewhere else. The path must be exactly `dist/<TARGETARCH>/imtrex` —
`amd64`, not `x86_64`.

**`exec /app/imtrex: exec format error`**
The binary is for the wrong platform. Rebuild with `GOOS=linux` and a `GOARCH` matching the image's
architecture.

**The UI shows "the frontend is not embedded in this binary"**
`-tags embedui` was missing from the `go build`.

**`pattern all:webui/dist: no matching files found`**
Step 2 was skipped — `server/webui/dist` has to exist before the Go build.

**`Error response from daemon: pull access denied for ghcr.io/rabbitcybersec/imtrex`**
The GHCR package has not been published yet, or it is private. Publish it with the release workflow,
make the package public in the repository's package settings, or authenticate with
`docker login ghcr.io`.

**`Error response from daemon: pull access denied for imtrex`**
`pull_policy: never` is missing from the local-image override, or you ran `docker compose pull`.
