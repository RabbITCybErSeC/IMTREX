#!/usr/bin/env bash
# Back up the IMTREX PostgreSQL database with pg_dump and prune older backups.
#
# Usage: scripts/backup.sh [--keep N] [--dir DIR] [--dsn DSN]
#
# Options:
#   --keep N       Number of most recent backups to keep (default: 7; positive integer, no leading zeros)
#   --dir DIR      Backup directory (default: $IMTREX_BACKUP_DIR, $BACKUP_DIR, or <repo>/backups)
#   --dsn DSN      PostgreSQL DSN (default: $IMTREX_PG_DSN; otherwise pg_dump uses standard PG* environment)
#
# Backups are written as imtrex-<UTC timestamp>-<pid>.sql, and older ones are removed only after
# the new dump succeeds.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEEP=7
BACKUP_DIR="${IMTREX_BACKUP_DIR:-${BACKUP_DIR:-}}"
DSN="${IMTREX_PG_DSN:-}"

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; }

while [ "$#" -gt 0 ]; do
  case "$1" in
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
    --dsn)
      [ "$#" -ge 2 ] || die "--dsn requires a value"
      DSN="$2"
      shift 2
      ;;
    --dsn=*)
      DSN="${1#*=}"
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

[ -n "$BACKUP_DIR" ] || BACKUP_DIR="$ROOT/backups"
command -v pg_dump >/dev/null 2>&1 || die "pg_dump not found on this machine (install postgresql-client)"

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
final="$BACKUP_DIR/imtrex-${stamp}-$$.sql"
pending="$(mktemp "$BACKUP_DIR/.imtrex-backup.XXXXXX")"

pg_dump_args=(--no-owner --no-privileges)
if [ -n "$DSN" ]; then
  pg_dump_args+=(--dbname="$DSN")
fi
pg_dump "${pg_dump_args[@]}" >"$pending"
mv "$pending" "$final"
pending=""

shopt -s nullglob
backups=("$BACKUP_DIR"/imtrex-*.sql)
if [ "${#backups[@]}" -gt "$KEEP" ]; then
  remove_count=$((${#backups[@]} - KEEP))
  for ((index = 0; index < remove_count; index++)); do
    rm -f "${backups[$index]}"
  done
fi

echo "backup written: $final"
