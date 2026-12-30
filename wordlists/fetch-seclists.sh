#!/usr/bin/env bash
# Opt-in online fetch of upstream SecLists content into one deduplicated file.
# The four bundled wordlists in this directory are offline and need no download.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: fetch-seclists.sh [--small|--medium|--full] [-o FILE]

Fetch upstream SecLists wordlists and merge them into one output file.
Lines are deduplicated case-sensitively while preserving first-seen order.
The script requires network access; normal IMTREX runs use the bundled lists.

Tiers:
  --small   common + raft-small lists (default, smallest download)
  --medium  small plus raft-medium and directory-list-2.3-small
  --full    medium plus raft-large, directory-list-2.3-medium and DNS lists

Options:
  -o, --output FILE   output path (default: seclists-<tier>.txt next to this script)
  -h, --help          show this help

Environment:
  SECLISTS_REF   upstream branch, tag or commit (default: master)

Examples:
  ./fetch-seclists.sh --small
  ./fetch-seclists.sh --medium -o /tmp/seclists-medium.txt
  SECLISTS_REF=master ./fetch-seclists.sh --full -o /opt/wordlists/seclists-full.txt
EOF
}

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
tier="small"
output=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --small|--medium|--full)
      tier="${1#--}"
      shift
      ;;
    -o|--output)
      if [ "$#" -lt 2 ]; then
        printf 'error: %s needs a file path\n' "$1" >&2
        usage >&2
        exit 2
      fi
      output="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'error: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

small_lists=(
  "Discovery/Web-Content/common.txt"
  "Discovery/Web-Content/quickhits.txt"
  "Discovery/Web-Content/raft-small-directories.txt"
  "Discovery/Web-Content/raft-small-files.txt"
)
medium_lists=(
  "Discovery/Web-Content/raft-medium-directories.txt"
  "Discovery/Web-Content/raft-medium-files.txt"
  "Discovery/Web-Content/directory-list-2.3-small.txt"
  "Discovery/Web-Content/burp-parameter-names.txt"
)
full_lists=(
  "Discovery/Web-Content/raft-large-directories.txt"
  "Discovery/Web-Content/raft-large-files.txt"
  "Discovery/Web-Content/directory-list-2.3-medium.txt"
  "Discovery/DNS/subdomains-top1million-5000.txt"
)

files=("${small_lists[@]}")
if [ "$tier" = "medium" ] || [ "$tier" = "full" ]; then
  files+=("${medium_lists[@]}")
fi
if [ "$tier" = "full" ]; then
  files+=("${full_lists[@]}")
fi

ref="${SECLISTS_REF:-master}"
base_url="https://raw.githubusercontent.com/danielmiessler/SecLists/${ref}/"
if [ -z "$output" ]; then
  output="${script_dir}/seclists-${tier}.txt"
fi

tmp_file="$(mktemp "${TMPDIR:-/tmp}/imtrex-seclists.XXXXXX")"
trap 'rm -f "$tmp_file"' EXIT

for relative_path in "${files[@]}"; do
  printf 'fetching %s\n' "$relative_path" >&2
  curl -fsSL --retry 5 --retry-delay 2 --retry-connrefused \
    "${base_url}${relative_path}" >> "$tmp_file"
  printf '\n' >> "$tmp_file"
done

mkdir -p "$(dirname -- "$output")"
awk 'NF && !seen[$0]++' "$tmp_file" > "$output"
unique_lines="$(awk 'END { print NR }' "$output")"
printf 'wrote %s (%s unique lines)\n' "$output" "$unique_lines" >&2
