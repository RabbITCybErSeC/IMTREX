#!/usr/bin/env bash
# Reset an IMTREX user password through the imtrex CLI (live via admin socket, or offline).
#
# Usage: reset-password.sh [--local | --docker] [--bin PATH] [--username NAME] [-y]
#
# Options:
#   --local          Run the local imtrex binary (default: $IMTREX_BIN or <repo>/imtrex)
#   --docker         Run the imtrex compose service (exec when running, one-off when stopped)
#   --bin PATH       Local imtrex binary path
#   --username NAME  User to reset (default: the sole break-glass user)
#   -y, --yes        Skip the interactive confirmation prompt
#
# Security: the new password is read from IMTREX_NEW_PASSWORD, stdin, or a silent prompt and
# passed to imtrex reset-password only through stdin/env, never in process argv.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
MODE="auto"
BIN="${IMTREX_BIN:-$ROOT/imtrex}"
USERNAME=""
ASSUME_YES=0
NEWPASS="${IMTREX_NEW_PASSWORD:-}"

die() { echo "error: $*" >&2; exit 1; }
usage() {
  cat <<'EOF'
Usage: reset-password.sh [--local | --docker] [--bin PATH] [--username NAME] [-y]

Options:
  --local          Run the local imtrex binary (default: $IMTREX_BIN or <repo>/imtrex)
  --docker         Run the imtrex compose service (exec when running, one-off when stopped)
  --bin PATH       Local imtrex binary path
  --username NAME  User to reset (default: the sole break-glass user)
  -y, --yes        Skip the interactive confirmation prompt
EOF
}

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
    --bin)
      [ "$#" -ge 2 ] || die "--bin requires a path"
      BIN="$2"
      shift 2
      ;;
    --bin=*)
      BIN="${1#*=}"
      shift
      ;;
    --username)
      [ "$#" -ge 2 ] || die "--username requires a value"
      USERNAME="$2"
      shift 2
      ;;
    --username=*)
      USERNAME="${1#*=}"
      shift
      ;;
    -y|--yes)
      ASSUME_YES=1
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

case "$MODE" in
  local)
    [ -x "$BIN" ] || die "imtrex binary not found or not executable: $BIN"
    ;;
  docker)
    command -v docker >/dev/null 2>&1 || die "docker not found"
    docker compose version >/dev/null 2>&1 || die "docker compose not found"
    ;;
  *)
    die "invalid mode: $MODE"
    ;;
esac

if [[ -z "$NEWPASS" ]]; then
  if [[ -t 0 ]]; then
    read -r -s -p "Enter the new password (12-72 bytes): " NEWPASS; echo >&2
    read -r -s -p "Enter it again to confirm: " confirm_password; echo >&2
    [[ "$NEWPASS" == "$confirm_password" ]] || die "the two entries do not match"
  else
    IFS= read -r NEWPASS || true
  fi
fi
[[ -n "$NEWPASS" ]] || die "the password must not be empty"
char_count=${#NEWPASS}
byte_count=$(LC_ALL=C; printf '%s' "$NEWPASS" | wc -c | tr -d ' ')
[[ "$char_count" -ge 12 ]] || die "the password must be at least 12 characters"
[[ "$byte_count" -le 72 ]] || die "the password cannot exceed 72 bytes"

target="the sole break-glass user"
if [[ -n "$USERNAME" ]]; then
  target="user $USERNAME"
fi
if [[ "$ASSUME_YES" -ne 1 && -t 0 ]]; then
  read -r -p "Reset the password for $target? [y/N] " answer
  [[ "$answer" == "y" || "$answer" == "Y" ]] || die "cancelled"
fi

reset_args=(reset-password)
if [[ -n "$USERNAME" ]]; then
  reset_args+=(--username "$USERNAME")
fi

imtrex_container_running() {
  local services
  services="$(cd "$ROOT" && docker compose ps --status running --services 2>/dev/null || true)"
  case $'\n'"$services"$'\n' in
    *$'\nimtrex\n'*) return 0 ;;
    *) return 1 ;;
  esac
}

if [ "$MODE" = "local" ]; then
  printf '%s' "$NEWPASS" | "$BIN" "${reset_args[@]}"
else
  if imtrex_container_running; then
    printf '%s' "$NEWPASS" | (cd "$ROOT" && docker compose exec -T imtrex /app/imtrex "${reset_args[@]}")
  else
    printf '%s' "$NEWPASS" | (cd "$ROOT" && docker compose run --rm -T --entrypoint /app/imtrex imtrex "${reset_args[@]}")
  fi
fi

unset NEWPASS
echo "OK: the password for $target has been reset (existing sessions were revoked; no restart needed)."
