#!/usr/bin/env bash
# IMTREX update script: (1) Docker update (pre-upgrade backup, pull a new image, recreate)
# (2) local rebuild (pre-upgrade backup, rebuild the binary). The counterpart to install.sh.
# Embedded PocketBase migrations run automatically on startup; ./pb_data, ./data, ./keys and ./skills are untouched.
# Usage: ./update.sh [--local | --docker]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

# Strip Windows CRLF line endings so .env values parse correctly.
normalize_env(){
  [ -f .env ] || return 0
  if grep -q $'\r' .env; then
    cp -p .env .env.tmp && tr -d '\r' < .env > .env.tmp && mv .env.tmp .env
    ok "Normalized CRLF line endings in .env"
  fi
}

# Confirm the Docker engine is reachable and report buildx availability.
check_engine(){
  command -v docker >/dev/null 2>&1 || die "docker not found"
  docker info >/dev/null 2>&1 \
    || die "docker is installed but the engine is not reachable (start Docker Desktop or dockerd)"
  if docker buildx version >/dev/null 2>&1; then
    ok "docker buildx detected"
  else
    warn "docker buildx not detected; docker build may be unavailable"
  fi
}

# -- Optional: sync the repository to the latest code (compose / scripts / local build sources all rely on this) -----
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "not a git working copy, skipping git pull"; return; }
  [ "$(ask 'Pull the latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    die "git pull --ff-only failed; refusing to rebuild stale code (resolve the changes or divergence and retry)"
  fi
}

# Mandatory pre-upgrade streaming backup to host $BACKUP_DIR (running or stopped).
pre_upgrade_backup(){
  local mode="$1"
  local backup_args=("--$mode")
  if [ "$mode" = "local" ] && [ -n "${IMTREX_BIN:-}" ]; then
    backup_args+=(--bin "$IMTREX_BIN")
  fi
  info "Creating mandatory pre-upgrade backup..."
  if ! bash "$ROOT/scripts/backup.sh" "${backup_args[@]}"; then
    die "pre-upgrade backup failed; aborting update"
  fi
  ok "Pre-upgrade backup verified"
}

prepare_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not found; run ./install.sh to deploy first"
  check_engine
  [ -f .env ] || die ".env not found; run ./install.sh to complete the first deployment"
  normalize_env
}

# -- (1) Docker update ----------------------------------------------
update_docker(){
  # Optional: upgrade to a specific version tag (leave empty to keep IMTREX_TAG from .env, defaulting to latest)
  local tag; tag="$(ask 'Target image tag (Enter to keep .env / latest)' '')"
  if [ -n "$tag" ]; then
    if grep -q '^IMTREX_TAG=' .env; then
      sed -i.bak "s|^IMTREX_TAG=.*|IMTREX_TAG=${tag}|" .env && rm -f .env.bak
    else
      printf '\nIMTREX_TAG=%s\n' "$tag" >> .env
    fi
    ok "IMTREX_TAG set to ${tag}"
  fi

  info "Pulling the new image (imtrex only)..."
  docker compose pull imtrex
  info "Recreating and starting (PocketBase migrations run automatically on restart)..."
  docker compose up -d imtrex
  ok "Update complete -> http://localhost:8787"
  info "View logs: docker compose logs -f imtrex"
  info "Clean up old images (optional): docker image prune -f"
}

# -- (2) local rebuild ----------------------------------------------
update_local(){
  command -v go >/dev/null 2>&1 || die "Go (>=1.27) not found: https://go.dev/dl/"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding the static frontend assets..."
    ( cd web && NEXT_TELEMETRY_DISABLED=1 npm ci --ignore-scripts && NEXT_TELEMETRY_DISABLED=1 npm run build:static )
    rm -rf server/webui/dist && cp -R web/out server/webui/dist
    info "Rebuilding the single binary with the frontend embedded..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o imtrex ./cmd/imtrex
  else
    warn "npm not found: building a backend **without the frontend embedded** (run npm run dev separately for the frontend)"
    CGO_ENABLED=0 go build -o imtrex ./cmd/imtrex
  fi
  ok "Build complete -> ./imtrex"
  warn "Restart the running imtrex process for it to take effect (PocketBase migrations run automatically on restart)"
}

MODE=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --local)
      MODE="local"
      shift
      ;;
    --docker)
      MODE="docker"
      shift
      ;;
    -h|--help)
      echo "Usage: ./update.sh [--local | --docker]"
      exit 0
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

if [ -z "$MODE" ]; then
  echo "=============================="
  echo "  IMTREX update"
  echo "  1) Docker update (pull a new image and recreate)"
  echo "  2) Local update (rebuild with go)"
  echo "=============================="
  case "$(ask 'Choice' 1)" in
    1) MODE="docker" ;;
    2) MODE="local" ;;
    *) die "Invalid choice" ;;
  esac
fi

if [ "$MODE" = "docker" ]; then
  prepare_docker
  pre_upgrade_backup docker
  sync_repo
  update_docker
  exit 0
fi

pre_upgrade_backup local
sync_repo
update_local
