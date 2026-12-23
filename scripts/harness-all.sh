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
#   e0b61ee5ed76  the build CI pins (.github/workflows/ci.yml). It has
#           provider schemas, so the declared-truth cross-check applies to
#           it; v0.2.0 and v0.3.1 predate them.
#
# On each build it also runs two checks of SimpleEvents' truth against
# SimpleChange's rules, call by call, and prints both tables:
#   crosscheck  TestDeclaredChangeEffects: the change effect SimpleEvents
#               declares per call in its provider schemas (`change:`) against
#               SimpleChange's rule for the call. Builds that predate provider
#               schemas declare nothing: n/a. The schemas come from the build's
#               source (the exported ref; for a binary argument,
#               SIMPLE_EVENTS_SRC_DIR or the module version it records).
#   sweep       TestTruthSweep: every scored AWS truth row against
#               SimpleChange's row for the same event, per call.
#
# Each build's score line goes to out/harness-all/<name>.jsonl, the
# cross-check and sweep records to <name>.crosscheck.jsonl and
# <name>.sweep.jsonl, and the logs to <name>.log, <name>.crosscheck.log and
# <name>.sweep.log. Exit status is non-zero if any build fails any of them.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/out/harness-all"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

bins=()
srcs=() # srcs[i] is the source tree bins[i] was built from, "" if unknown
if [[ -n "${SIMPLE_EVENTS_SRC:-}" ]]; then
  for ref in ${SIMPLE_EVENTS_REFS:-v0.2.0 v0.3.1 e0b61ee5ed76}; do
    src="$work/src-$ref"
    mkdir -p "$src"
    git -C "$SIMPLE_EVENTS_SRC" archive "$ref" | tar -x -C "$src"
    # A git archive has no VCS stamp, so link the ref in as the version, as
    # the release build does, so the score line names what was scored.
    mod=$(cd "$src" && go list -m)
    (cd "$src" && go build -ldflags "-X $mod/internal/version.Version=${ref#v}" -o "$work/se-$ref" ./cmd/simple-events)
    bins+=("$work/se-$ref")
    srcs+=("$src")
  done
fi
for b in ${SIMPLE_EVENTS_BINS:-} "$@"; do
  bins+=("$(cd "$(dirname "$b")" && pwd)/$(basename "$b")")
  srcs+=("${SIMPLE_EVENTS_SRC_DIR:-}")
done
if [[ ${#bins[@]} -eq 0 ]]; then
  echo "harness-all: no builds. Set SIMPLE_EVENTS_SRC to a SimpleEvents checkout, or pass binaries as arguments." >&2
  exit 2
fi

fail=0
n=0
for i in "${!bins[@]}"; do
  bin=${bins[$i]}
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

  # The declared-truth cross-check, then the per-event sweep.
  src=${srcs[$i]}
  if SIMPLE_EVENTS_BIN="$bin" SIMPLE_EVENTS_SRC_DIR="$src" CROSSCHECK_OUT="$out/$name.crosscheck.jsonl" \
      go -C "$root" test -count=1 -v -run '^TestDeclaredChangeEffects$' ./internal/harness >"$out/$name.crosscheck.log" 2>&1; then
    if grep -q 'not applicable' "$out/$name.crosscheck.log"; then
      cstatus=n/a
    elif grep -q -- '--- SKIP' "$out/$name.crosscheck.log"; then
      cstatus=SKIP
      fail=1
    else
      cstatus=PASS
    fi
  else
    cstatus=FAIL
    fail=1
  fi
  printf '     crosscheck %-4s %s\n' "$cstatus" "$(grep -o 'crosscheck| declared=.*' "$out/$name.crosscheck.log" | sed 's/^crosscheck| //' || true)"
  if [[ $cstatus == n/a ]]; then
    echo "       this build predates provider schemas: it declares no change effects"
  else
    grep -o 'crosscheck| .*' "$out/$name.crosscheck.log" | grep -v 'crosscheck| declared=' | sed 's/^crosscheck| /       /' || true
    grep -E 'cannot find|disagree|compared no calls|has provider schemas' "$out/$name.crosscheck.log" | sed 's/^ */       /' || true
  fi
  if SIMPLE_EVENTS_BIN="$bin" SWEEP_OUT="$out/$name.sweep.jsonl" \
      go -C "$root" test -count=1 -v -run '^TestTruthSweep$' ./internal/harness >"$out/$name.sweep.log" 2>&1 &&
      ! grep -q -- '--- SKIP' "$out/$name.sweep.log"; then
    sstatus=PASS
  else
    sstatus=FAIL
    fail=1
  fi
  printf '     sweep      %-4s %s\n' "$sstatus" "$(grep -o 'sweep| calls=.*' "$out/$name.sweep.log" | sed 's/^sweep| //' || true)"
  grep -o 'sweep| .*' "$out/$name.sweep.log" | grep -v 'sweep| calls=' | sed 's/^sweep| /       /' || true
  grep -E 'disagree|no scored' "$out/$name.sweep.log" | sed 's/^ */       /' || true
done
exit $fail
