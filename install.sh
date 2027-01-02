#!/usr/bin/env bash
# IMTREX install script: (1) everything in Docker  (2) build and run locally
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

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

# -- docker detection / automatic installation ---------------------
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    check_engine
    ok "docker and docker compose detected"; return
  fi
  warn "docker / docker compose not found"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask 'Install Docker automatically? (y/n)' y)" = y ]; then
        curl -fsSL https://get.docker.com | sh
        sudo usermod -aG docker "$USER" || true
        ok "Docker installed (log out and back in for the group change to take effect without sudo)"
      else
        die "Please install docker yourself and try again"
      fi ;;
    Darwin) die "On macOS, install Docker Desktop: https://www.docker.com/products/docker-desktop/" ;;
    *)      die "Please install docker yourself and try again" ;;
  esac
}

# -- (1) everything in Docker ---------------------------------------
install_docker(){
  ensure_docker
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local token key
    token="$(ask 'Runner token (Enter for a random one)' "$(rand)")"
    key="$(ask 'ANTHROPIC_API_KEY (may be left empty and configured in the UI later)' '')"
    sed -i.bak "s|^IMTREX_RUNNER_TOKEN=.*|IMTREX_RUNNER_TOKEN=${token}|" .env
    sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=${key}|" .env
    rm -f .env.bak
    ok ".env generated (IMTREX_RUNNER_TOKEN is set)"
  else
    info "Reusing the existing .env"
  fi
  normalize_env
  if ! grep -Eq '^IMTREX_RUNNER_TOKEN=.+' .env; then
    printf '\nIMTREX_RUNNER_TOKEN=%s\n' "$(rand)" >> .env
    ok "Generated IMTREX_RUNNER_TOKEN in .env"
  fi
  info "Pulling images and starting..."
  docker compose pull || true
  docker compose up -d
  ok "Started -> http://localhost:8787"
  info "PocketBase data: ./pb_data, keys: ./keys, logs: docker compose logs -f imtrex"
}

# -- (2) build and run locally --------------------------------------
install_local(){
  info "Embedded PocketBase stores data in ./pb_data (isolated from ./data); no database setup is required."
  # Check the Go toolchain
  command -v go >/dev/null 2>&1 || die "Go not found; please install Go (>=1.27) first: https://go.dev/dl/"
  ok "Go: $(go version)"

  # Embedding the frontend requires node to produce the static assets
  if command -v npm >/dev/null 2>&1; then
    info "Building the static frontend assets..."
    ( cd web && NEXT_TELEMETRY_DISABLED=1 npm ci --ignore-scripts && NEXT_TELEMETRY_DISABLED=1 npm run build:static )
    rm -rf server/webui/dist && cp -R web/out server/webui/dist
    info "Building the single binary with the frontend embedded..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o imtrex ./cmd/imtrex
  else
    warn "npm not found: building a backend **without the frontend embedded** (run npm run dev separately for the frontend)"
    CGO_ENABLED=0 go build -o imtrex ./cmd/imtrex
  fi
  ok "Build complete -> ./imtrex"

  info "Starting... (Ctrl-C to quit)"
  ./imtrex
}

echo "=============================="
echo "  IMTREX install"
echo "  1) Install everything in Docker"
echo "  2) Run locally (build with go)"
echo "=============================="
case "$(ask 'Choice' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "Invalid choice" ;;
esac
