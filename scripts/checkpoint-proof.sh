#!/usr/bin/env bash
# checkpoint-proof.sh: proves that interrupting a live stdin ingest and then
# resuming it gives the same timeline as one uninterrupted run.
#
# One deterministic SimpleEvents file (with late and duplicate deliveries) is
# ingested once in one go: the reference export. Then, RUNS times, the same
# file is fed slowly into `timeline ingest --in - --checkpoint 200ms`, the
# ingest gets SIGINT after a seeded random delay, and the state it saved is
# checked to hold rows (progress was kept). The whole file is then ingested
# again into that state (a resume; rows dedupe by event ID), and its export
# must be byte-identical to the reference.
#
# Usage: scripts/checkpoint-proof.sh SIMPLE_EVENTS_BIN SIMPLE_CHANGE_BIN [RUNS]
# Exit status is non-zero if any run differs or kept no rows.
set -euo pipefail

if [ $# -lt 2 ]; then
	echo "usage: $0 SIMPLE_EVENTS_BIN SIMPLE_CHANGE_BIN [RUNS]" >&2
	exit 2
fi
SE=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
SC=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
RUNS=${3:-5}

D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT

# The input: deterministic, with late and duplicate deliveries.
"$SE" generate -q --sources aws=1 --count 30000 --seed 11 --end 2026-12-01T00:00:00Z \
	--late 0.05 --duplicates 0.02 --out "$D/events.jsonl"
lines=$(wc -l <"$D/events.jsonl")

# The reference: one uninterrupted run.
"$SC" timeline ingest --in - --state "$D/ref.jsonl" --telemetry off <"$D/events.jsonl" 2>/dev/null
"$SC" timeline export --state "$D/ref.jsonl" --telemetry off >"$D/ref.out" 2>/dev/null
echo "input: $lines records; reference export: $(wc -l <"$D/ref.out") rows"

# slow_feed writes the file in chunks of 500 lines, 50 ms apart (about 3 s
# for 30,000 lines), so SIGINT lands mid-stream. It stops quietly when the
# reader goes away.
slow_feed() {
	python3 -I -c '
import sys, time
try:
    with open(sys.argv[1], "rb") as f:
        out = sys.stdout.buffer
        while True:
            chunk = [f.readline() for _ in range(500)]
            chunk = [c for c in chunk if c]
            if not chunk:
                break
            out.write(b"".join(chunk))
            out.flush()
            time.sleep(0.05)
except BrokenPipeError:
    pass
' "$1" 2>/dev/null || true
}

rows_in() { grep -c '"kind":"row"' "$1" 2>/dev/null || true; }

fail=0
for i in $(seq 1 "$RUNS"); do
	state="$D/run$i.jsonl"
	delay=$(awk -v s="$i" 'BEGIN { srand(s); printf "%.2f", 0.5 + rand() * 2 }')

	# $! is the last command of the background pipeline: the ingest itself.
	slow_feed "$D/events.jsonl" |
		"$SC" timeline ingest --in - --checkpoint 200ms --state "$state" --telemetry off 2>"$D/run$i.err" &
	pid=$!
	sleep "$delay"
	kill -INT "$pid" 2>/dev/null || true
	code=0
	wait "$pid" || code=$?
	kept=$(rows_in "$state")
	kept=${kept:-0}

	# Resume: the whole file again into the same state, to a normal EOF.
	"$SC" timeline ingest --in - --state "$state" --telemetry off <"$D/events.jsonl" 2>>"$D/run$i.err"
	"$SC" timeline export --state "$state" --telemetry off >"$D/run$i.out" 2>/dev/null

	verdict=IDENTICAL
	if ! cmp -s "$D/ref.out" "$D/run$i.out"; then
		verdict=DIFFERENT
		fail=1
	fi
	if [ "$kept" -eq 0 ]; then
		verdict="$verdict (no rows kept)"
		fail=1
	fi
	echo "run $i: SIGINT after ${delay}s, exit $code, rows kept $kept, $verdict"
	if [ "$verdict" != IDENTICAL ]; then
		sed 's/^/    /' "$D/run$i.err" >&2
	fi
done

if [ "$fail" -ne 0 ]; then
	echo "checkpoint-proof: FAIL" >&2
	exit 1
fi
echo "checkpoint-proof: PASS"
