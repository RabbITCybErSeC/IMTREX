#!/bin/sh
# IMTREX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >imtrex.log 2>&1 &   run in the background
#   ./start.sh -addr :9000           extra flags are passed through to imtrex verbatim
#
# It does exactly one thing: start imtrex, and when the process exits, decide from the exit code whether to start it again.
#
#   0      stopped normally by the user  -> leave the loop
#   75     the program asked to restart  -> rerun immediately ("one-click update" or "roll back" was clicked in the UI)
#   other  crash                         -> rerun after a backoff (1->2->4... capped at 60 seconds)
#
# Downloading, SHA256 verification and swapping the binary are deliberately not done here: that
# logic is the exact part that must never go wrong -- once a binary that cannot start is swapped
# in, this script would faithfully restart it over and over and the user would have to rescue the
# machine by hand. So verification and swapping all live in Go (the selfupdate package) and are
# done by imtrex itself at startup; this script stays dumb.
set -u

cd "$(dirname "$0")" || exit 1

BIN=./imtrex
[ -x "$BIN" ] || { echo "[imtrex] executable not found: $BIN" >&2; exit 1; }

RESTART_CODE=75
MAX_DELAY=60

child=0
sleep_pid=0
stopping=0

# Forward the stop signal to imtrex and interrupt any backoff sleep.
#
# This is required under Docker: docker stop only sends SIGTERM to PID 1 (this script), never to
# child processes. Without forwarding, imtrex never receives the signal, cannot shut down gracefully,
# and is hard-killed by SIGKILL after 10 seconds, cutting running tasks off mid-flight. Killing the
# backoff sleep too means a stop request never launches another process.
handle_stop() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
	if [ "$sleep_pid" -ne 0 ]; then
		kill "$sleep_pid" 2>/dev/null || true
	fi
}
trap handle_stop INT TERM

# Sleep for the backoff delay, but let a signal cut it short.
backoff() {
	sleep "$1" &
	sleep_pid=$!
	wait "$sleep_pid" 2>/dev/null || true
	sleep_pid=0
}

delay=1
while :; do
	if [ "$stopping" -eq 1 ]; then
		echo "[imtrex] stopped"
		exit 0
	fi

	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is still shutting
	# down gracefully, so we have to wait once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[imtrex] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[imtrex] exited normally"
			exit 0
			;;
		"$RESTART_CODE")
			# An update/rollback is staged: on the next run imtrex completes the swap at startup (see selfupdate.Bootstrap).
			echo "[imtrex] restart requested (applying the new version)..."
			delay=1
			;;
		*)
			echo "[imtrex] abnormal exit (code=$code), restarting in ${delay}s" >&2
			backoff "$delay"
			if [ "$stopping" -eq 1 ]; then
				echo "[imtrex] stopped"
				exit 0
			fi
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
