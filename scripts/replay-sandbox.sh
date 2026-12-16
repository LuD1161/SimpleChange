#!/usr/bin/env bash
# Regression check against a saved real-AWS sandbox run: replays the run's
# CloudTrail files through this checkout's simple-change, scores the result
# against the run's answer key, and fails when recall drops below the recorded
# value or any before or order flag is wrong.
#
# The real logs and the answer key are never part of this repository: the
# script only points at them. Settings (environment):
#   SANDBOX_RAW       CloudTrail tree of the run (required)
#   SANDBOX_DIR       folder with score.py, score2.py and logs/answer-key.jsonl (required)
#   SANDBOX_KEY       answer key (default $SANDBOX_DIR/logs/answer-key.jsonl)
#   SANDBOX_PYTHON    Python for the scorers (default $SANDBOX_DIR/.venv/bin/python, else python3)
#   SANDBOX_MIN_FOUND recorded recall: changes found, out of the key's (default 131)
#   SANDBOX_WINDOW    "from to" of the run, for the windowed replay (default the 2026-12-12 run)
#   SANDBOX_OUT       output folder (default a new temporary folder)
# Usage: SANDBOX_RAW=/path/to/raw SANDBOX_DIR=/path/to/run scripts/replay-sandbox.sh
set -euo pipefail

RAW=${SANDBOX_RAW:?set SANDBOX_RAW to the CloudTrail tree of the run}
DIR=${SANDBOX_DIR:?set SANDBOX_DIR to the folder with the scorers and answer key}
KEY=${SANDBOX_KEY:-$DIR/logs/answer-key.jsonl}
PY=${SANDBOX_PYTHON:-}
if [[ -z $PY ]]; then
  if [[ -x $DIR/.venv/bin/python ]]; then PY=$DIR/.venv/bin/python; else PY=python3; fi
fi
MIN=${SANDBOX_MIN_FOUND:-131}
read -r WFROM WTO <<<"${SANDBOX_WINDOW:-2026-12-12T21:32:00Z 2026-12-12T22:03:00Z}"
OUT=${SANDBOX_OUT:-$(mktemp -d)}

for p in "$RAW" "$DIR/score.py" "$DIR/score2.py" "$KEY"; do
  [[ -e $p ]] || { echo "replay-sandbox: missing $p" >&2; exit 2; }
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$OUT/simple-change
(cd "$ROOT" && go build -o "$BIN" ./cmd/simple-change)

args=()
while IFS= read -r f; do args+=(--in "$f"); done < <(find "$RAW" -name '*.json.gz' -path '*/CloudTrail/*' | sort)
[[ ${#args[@]} -gt 0 ]] || { echo "replay-sandbox: no CloudTrail files under $RAW" >&2; exit 2; }

status=0
for mode in nowin win; do
  d=$OUT/$mode
  mkdir -p "$d"
  extra=()
  [[ $mode == win ]] && extra=(--window-from "$WFROM" --window-to "$WTO")
  "$BIN" timeline ingest "${args[@]}" "${extra[@]}" --state "$d/tl.jsonl" --telemetry "$d/telemetry.jsonl" >"$d/ingest.txt" 2>&1
  "$PY" -I "$DIR/score.py" "$RAW" "$d/tl.jsonl" "$KEY" "$d/score" >"$d/score.txt"
  "$PY" -I "$DIR/score2.py" "$BIN" "$d/tl.jsonl" "$d/score" "$KEY" >"$d/score2.txt"
  "$PY" -I - "$d/score/scores.json" "$MIN" "$mode" <<'EOF' || status=1
import json, sys
res, need, mode = json.load(open(sys.argv[1])), int(sys.argv[2]), sys.argv[3]
t = {k: 0 for k in ("expected_changes", "found", "rows", "rows_all_checks_ok", "before_wrong", "flag_mismatch", "failed_wrongly_success")}
for g, r in res.items():
    if g in ("outside", "setup"):
        continue
    for k in t:
        t[k] += r.get(k, 0)
print(f"{mode}: recall {t['found']}/{t['expected_changes']} (recorded {need}), rows ok {t['rows_all_checks_ok']}/{t['rows']}, "
      f"wrong befores {t['before_wrong']}, flag mismatches {t['flag_mismatch']}, failed calls as success {t['failed_wrongly_success']}")
bad = t["found"] < need or t["before_wrong"] or t["flag_mismatch"] or t["failed_wrongly_success"]
sys.exit(1 if bad else 0)
EOF
done
echo "replay-sandbox: outputs in $OUT"
[[ $status -eq 0 ]] && echo "replay-sandbox: PASS" || echo "replay-sandbox: FAIL"
exit $status
