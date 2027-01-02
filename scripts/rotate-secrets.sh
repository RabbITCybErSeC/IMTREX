#!/usr/bin/env bash
# Rotate the IMTREX AES-256-GCM secrets key offline, revoke all sessions, and create a fresh backup.
#
# Usage: scripts/rotate-secrets.sh [--local | --docker] [--bin PATH]
#
# Options:
#   --local        Run the local imtrex binary (default: $IMTREX_BIN or <repo>/imtrex)
#   --docker       Run in a one-off docker compose imtrex container
#   --bin PATH     Local imtrex binary path
#
# Stop IMTREX before rotating. Archive the old keys/secret.key securely first: backups made
# before rotation can only be decrypted with that old key. A post-rotation backup runs at the end.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="auto"
BIN="${IMTREX_BIN:-$ROOT/imtrex}"

die() { echo "error: $*" >&2; exit 1; }
usage() {
  cat <<'EOF'
Usage: scripts/rotate-secrets.sh [--local | --docker] [--bin PATH]

Options:
  --local        Run the local imtrex binary (default: $IMTREX_BIN or <repo>/imtrex)
  --docker       Run in a one-off docker compose imtrex container
  --bin PATH     Local imtrex binary path

Stop IMTREX before rotating. Archive the old keys/secret.key securely first.
EOF
}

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
  pb_data_dir="${IMTREX_PB_DATA_DIR:-$ROOT/pb_data}"
  if [ -S "$pb_data_dir/.imtrex-admin.sock" ]; then
    die "imtrex appears to be running (found $pb_data_dir/.imtrex-admin.sock); stop it before rotating secrets"
  fi
elif [ "$MODE" = "docker" ]; then
  command -v docker >/dev/null 2>&1 || die "docker not found"
  docker compose version >/dev/null 2>&1 || die "docker compose not found"
  running_services="$(cd "$ROOT" && docker compose ps --status running --services 2>/dev/null || true)"
  if [[ $'\n'"$running_services"$'\n' == *$'\nimtrex\n'* ]]; then
    die "imtrex is running; stop it before rotating secrets (docker compose stop imtrex)"
  fi
else
  die "invalid mode: $MODE"
fi

key_path="${IMTREX_JWT_KEY_DIR:-$ROOT/keys}/secret.key"
echo "WARNING: Archive the old keys/secret.key securely before rotating." >&2
echo "WARNING: Backups created before rotation require the old key to decrypt." >&2
if [ -f "$key_path" ]; then
  echo "WARNING: Copy $key_path to secure offline storage now." >&2
fi

if [ "$MODE" = "local" ]; then
  "$BIN" -rotate-secrets
else
  (cd "$ROOT" && docker compose run --rm -T --entrypoint /app/imtrex imtrex -rotate-secrets)
fi

backup_args=("--$MODE")
if [ "$MODE" = "local" ]; then
  backup_args+=(--bin "$BIN")
fi
if ! bash "$ROOT/scripts/backup.sh" "${backup_args[@]}"; then
  die "secret key rotated, but the post-rotation backup failed; run scripts/backup.sh manually"
fi

echo "Secret key rotated and existing sessions revoked. Restart IMTREX so the running server loads the new key."
