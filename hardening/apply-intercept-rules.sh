#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sql_file="${script_dir}/intercept-rules.sql"
dsn="${IMTREX_PG_DSN:-${1:-}}"

if [[ -z "${dsn}" ]]; then
    echo "usage: IMTREX_PG_DSN=postgres://... $0 [dsn]" >&2
    exit 2
fi

if ! command -v psql >/dev/null 2>&1; then
    echo "error: psql is required to apply the interception hardening preset" >&2
    exit 1
fi

if [[ ! -f "${sql_file}" ]]; then
    echo "error: preset SQL file not found: ${sql_file}" >&2
    exit 1
fi

psql "${dsn}" -v ON_ERROR_STOP=1 -q -f "${sql_file}"
echo "interception hardening preset applied"
