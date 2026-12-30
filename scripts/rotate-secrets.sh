#!/usr/bin/env bash
# Rotate the IMTREX AES-256-GCM secrets key: re-encrypt all sealed database values in one
# transaction, revoke every active user session, and atomically replace secret.key after commit.
#
# Usage: scripts/rotate-secrets.sh [--local | --docker] [--bin PATH]
#
# Options:
#   --local        Run the local imtrex binary (default: $IMTREX_BIN or <repo>/imtrex)
#   --docker       Run /app/imtrex -rotate-secrets in a one-off docker compose container
#   --bin PATH     Local imtrex binary path
#
# Restart IMTREX after a successful rotation so the running server loads the new key.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="auto"
BIN="${IMTREX_BIN:-$ROOT/imtrex}"

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --docker)
      MODE="docker"
      shift
      ;;
    --local)
      MODE="local"
      shift
      ;;
    --bin)
      [ "$#" -ge 2 ] || die "--bin requires a path"
      BIN="$2"
      shift 2
      ;;
    --bin=*)
      BIN="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

if [ "$MODE" = "auto" ]; then
  if [ -x "$BIN" ]; then
    MODE="local"
  elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    MODE="docker"
  else
    die "imtrex binary not found at $BIN and docker compose is unavailable"
  fi
fi

if [ "$MODE" = "local" ]; then
  [ -x "$BIN" ] || die "imtrex binary not found or not executable: $BIN"
  "$BIN" -rotate-secrets
elif [ "$MODE" = "docker" ]; then
  command -v docker >/dev/null 2>&1 || die "docker not found"
  docker compose version >/dev/null 2>&1 || die "docker compose not found"
  (cd "$ROOT" && docker compose run --rm -T --entrypoint /app/imtrex imtrex -rotate-secrets)
else
  die "invalid mode: $MODE"
fi

echo "Secret key rotated and existing sessions revoked. Restart IMTREX so the running server loads the new key."
