#!/usr/bin/env bash
# Back up the embedded PocketBase database and prune older backups.
#
# Usage: scripts/backup.sh [--local | --docker] [--keep N] [--dir DIR] [--bin PATH]
#
# Options:
#   --local        Run the local imtrex binary (default: $IMTREX_BIN or <repo>/imtrex)
#   --docker       Stream from the imtrex compose service (exec when running, one-off when stopped)
#   --keep N       Number of most recent backups to keep (default: 7; positive integer, no leading zeros)
#   --dir DIR      Backup directory (default: $IMTREX_BACKUP_DIR, $BACKUP_DIR, or <repo>/backups)
#   --bin PATH     Local imtrex binary path
#
# Backups are streamed as a verified non-empty .zip, written atomically as
# imtrex-<UTC timestamp>-<pid>.zip, and older ones are removed only after the new backup succeeds.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="auto"
KEEP=7
BACKUP_DIR="${IMTREX_BACKUP_DIR:-${BACKUP_DIR:-}}"
BIN="${IMTREX_BIN:-$ROOT/imtrex}"

die() { echo "error: $*" >&2; exit 1; }
usage() {
  cat <<'EOF'
Usage: scripts/backup.sh [--local | --docker] [--keep N] [--dir DIR] [--bin PATH]

Options:
  --local        Run the local imtrex binary (default: $IMTREX_BIN or <repo>/imtrex)
  --docker       Stream from the imtrex compose service (exec when running, one-off when stopped)
  --keep N       Number of most recent backups to keep (default: 7; positive integer)
  --dir DIR      Backup directory (default: $IMTREX_BACKUP_DIR, $BACKUP_DIR, or <repo>/backups)
  --bin PATH     Local imtrex binary path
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
    --keep)
      [ "$#" -ge 2 ] || die "--keep requires a value"
      KEEP="$2"
      shift 2
      ;;
    --keep=*)
      KEEP="${1#*=}"
      shift
      ;;
    --dir)
      [ "$#" -ge 2 ] || die "--dir requires a value"
      BACKUP_DIR="$2"
      shift 2
      ;;
    --dir=*)
      BACKUP_DIR="${1#*=}"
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

if ! [[ "$KEEP" =~ ^[1-9][0-9]*$ ]]; then
  die "--keep must be a positive integer without leading zeros (got '$KEEP')"
fi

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

command -v python3 >/dev/null 2>&1 || command -v unzip >/dev/null 2>&1 \
  || die "python3 or unzip is required to verify the backup archive"

[ -n "$BACKUP_DIR" ] || BACKUP_DIR="$ROOT/backups"

imtrex_container_running() {
  local services
  services="$(cd "$ROOT" && docker compose ps --status running --services 2>/dev/null || true)"
  case $'\n'"$services"$'\n' in
    *$'\nimtrex\n'*) return 0 ;;
    *) return 1 ;;
  esac
}

stream_backup() {
  if [ "$MODE" = "local" ]; then
    "$BIN" backup --out -
  elif imtrex_container_running; then
    (cd "$ROOT" && docker compose exec -T imtrex /app/imtrex backup --out -)
  else
    (cd "$ROOT" && docker compose run --rm -T --entrypoint /app/imtrex imtrex backup --out -)
  fi
}

verify_backup_zip() {
  local archive="$1"
  [ -s "$archive" ] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, zipfile
try:
    with zipfile.ZipFile(sys.argv[1]) as archive:
        names = archive.namelist()
        if not names or archive.testzip() is not None:
            sys.exit(1)
except Exception:
    sys.exit(1)' "$archive"
  else
    unzip -tqq "$archive" >/dev/null 2>&1 || return 1
    unzip -Z1 "$archive" 2>/dev/null | grep . >/dev/null
  fi
}

umask 077
mkdir -p "$BACKUP_DIR"

pending=""
cleanup() {
  if [ -n "$pending" ]; then
    rm -f "$pending"
  fi
}
trap cleanup EXIT

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
final="$BACKUP_DIR/imtrex-${stamp}-$$.zip"
pending="$(mktemp "$BACKUP_DIR/.imtrex-backup.XXXXXX")"

if ! stream_backup >"$pending"; then
  die "$MODE backup command failed"
fi
verify_backup_zip "$pending" || die "backup output is not a valid non-empty zip archive"
mv "$pending" "$final"
pending=""

oldest_first=()
while IFS= read -r backup_file; do
  if [ -n "$backup_file" ]; then
    oldest_first+=("$backup_file")
  fi
done < <(ls -1tr "$BACKUP_DIR"/imtrex-*.zip 2>/dev/null || true)
if [ "${#oldest_first[@]}" -gt "$KEEP" ]; then
  remove_count=$((${#oldest_first[@]} - KEEP))
  for ((index = 0; index < remove_count; index++)); do
    rm -f "${oldest_first[$index]}"
  done
fi

echo "backup written: $final"
