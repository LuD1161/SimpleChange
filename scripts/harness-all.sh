#!/usr/bin/env bash
# Runs the ground-truth harness (internal/harness) against every SimpleEvents
# build it is expected to pass on, and prints one PASS/FAIL line per build.
#
# Builds come from two places:
#   - SIMPLE_EVENTS_SRC: a SimpleEvents git checkout. Each ref in
#     SIMPLE_EVENTS_REFS is exported with `git archive` (the checkout is not
#     touched) and built. Default refs: the releases the harness must pass on.
#   - Arguments or SIMPLE_EVENTS_BINS (space separated): binaries already
#     built, for example unreleased branches.
#
#   SIMPLE_EVENTS_SRC=~/src/SimpleEvents scripts/harness-all.sh
#   scripts/harness-all.sh /path/to/simple-events-a /path/to/simple-events-b
#
# Expected to pass on:
#   v0.2.0  (d80d8c2). Its truth has three known defects; the harness
#           detects the format and checks those counts exactly.
#   v0.3.1  current release (8ab9c5a) and later: truth_format
#           timeline-truth/2, which links AWS actors only from Identity
#           Center user context (docs/adr/0003). Every metric must be 1.
#
# Each build's score line goes to out/harness-all/<name>.jsonl and its log to
# out/harness-all/<name>.log. Exit status is non-zero if any build fails.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/out/harness-all"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

bins=()
if [[ -n "${SIMPLE_EVENTS_SRC:-}" ]]; then
  for ref in ${SIMPLE_EVENTS_REFS:-v0.2.0 v0.3.1}; do
    src="$work/src-$ref"
    mkdir -p "$src"
    git -C "$SIMPLE_EVENTS_SRC" archive "$ref" | tar -x -C "$src"
    # A git archive has no VCS stamp, so link the ref in as the version, as
    # the release build does, so the score line names what was scored.
    mod=$(cd "$src" && go list -m)
    (cd "$src" && go build -ldflags "-X $mod/internal/version.Version=${ref#v}" -o "$work/se-$ref" ./cmd/simple-events)
    bins+=("$work/se-$ref")
  done
fi
for b in ${SIMPLE_EVENTS_BINS:-} "$@"; do
  bins+=("$(cd "$(dirname "$b")" && pwd)/$(basename "$b")")
done
if [[ ${#bins[@]} -eq 0 ]]; then
  echo "harness-all: no builds. Set SIMPLE_EVENTS_SRC to a SimpleEvents checkout, or pass binaries as arguments." >&2
  exit 2
fi

fail=0
n=0
for bin in "${bins[@]}"; do
  n=$((n + 1))
  name="$n-$(basename "$bin")"
  ver=$("$bin" version 2>/dev/null | head -1 || echo unknown)
  if SIMPLE_EVENTS_BIN="$bin" TIMELINE_SCORE_OUT="$out/$name.jsonl" \
      go -C "$root" test -count=1 -v -run TestTimelineTruth ./internal/harness >"$out/$name.log" 2>&1; then
    if grep -q -- '--- SKIP' "$out/$name.log"; then status=SKIP; fail=1; else status=PASS; fi
  else
    status=FAIL
    fail=1
  fi
  format=$(grep -o '"truth_format":"[^"]*"' "$out/$name.jsonl" 2>/dev/null | tail -1 | cut -d'"' -f4 || true)
  printf '%-4s %-24s version=%-50s truth_format=%s\n' "$status" "$name" "$ver" "${format:-?}"
  if [[ $status != PASS ]]; then
    grep -E 'gates failed|truth format changed|does not run|skipped' "$out/$name.log" | sed 's/^/     /' || true
  fi
done
exit $fail
