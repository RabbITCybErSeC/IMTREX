#!/usr/bin/env bash
# Verifies that SIGTERM/SIGINT stops start.sh during a crash-backoff sleep within 1s and never
# launches another imtrex process.
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

now_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cp start.sh "$tmp/start.sh"
cat >"$tmp/imtrex" <<'FAKE'
#!/bin/sh
printf 'x' >>"$IMTREX_TEST_COUNTER"
exit 1
FAKE
chmod +x "$tmp/start.sh" "$tmp/imtrex"

run_case() {
	local signal="$1" counter="$tmp/counter.$1" log="$tmp/log.$1"
	local pid i start end elapsed runs exited=0
	: >"$counter"
	# Reset SIGINT to default before exec: a non-interactive shell starts background jobs with
	# SIGINT ignored, which would make the script's own SIGINT trap impossible to install.
	IMTREX_TEST_COUNTER="$counter" python3 -c '
import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execv(sys.argv[1], sys.argv[1:])
' "$tmp/start.sh" >"$log" 2>&1 &
	pid=$!

	# Wait until the fake binary has crashed and start.sh has entered its 1s backoff sleep.
	i=0
	while [ "$i" -lt 100 ] && ! grep -q 'restarting in' "$log"; do
		sleep 0.02
		i=$((i + 1))
	done
	if ! grep -q 'restarting in' "$log"; then
		echo "FAIL($signal): start.sh never entered backoff"
		cat "$log"
		kill -KILL "$pid" 2>/dev/null || true
		return 1
	fi

	sleep 0.2
	start="$(now_ms)"
	kill -"$signal" "$pid"

	i=0
	while [ "$i" -lt 100 ]; do
		if ! kill -0 "$pid" 2>/dev/null; then
			exited=1
			break
		fi
		sleep 0.02
		i=$((i + 1))
	done
	end="$(now_ms)"

	if [ "$exited" -ne 1 ]; then
		kill -KILL "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
		echo "FAIL($signal): start.sh did not exit after SIG$signal"
		return 1
	fi
	wait "$pid" 2>/dev/null || true

	elapsed=$((end - start))
	runs=$(wc -c <"$counter" | tr -d ' ')
	if [ "$runs" -ne 1 ]; then
		echo "FAIL($signal): start.sh relaunched imtrex after SIG$signal (runs=$runs)"
		return 1
	fi
	if [ "$elapsed" -ge 1000 ]; then
		echo "FAIL($signal): backoff sleep was not interrupted (${elapsed}ms)"
		return 1
	fi
	echo "ok: SIG$signal stopped start.sh in ${elapsed}ms without relaunching"
}

run_case TERM
run_case INT
