# ADR-0004 (SimpleChange): gate CI on the ground-truth harness with a pinned SimpleEvents

## Status

accepted (2026-12-19)

## Context

SimpleChange's core job is to reconstruct the entity change timeline and its
attribution from CloudTrail. Unit tests (the `go` CI job) check parsing, rules
and derivation on hand-written fixtures, but nothing in CI measured the quality
of the whole ingest → timeline → attribution pipeline against a labelled
corpus. The `make harness` target already does exactly that — it generates a
fixed-seed corpus with SimpleEvents, ingests it forward and reverse, and scores
the result with `simple-events score-timeline`, failing on any wrong merge,
wrong lifetime, wrong before value, missed row, or wrong/self-asserted/missing
actor link — but it was run by hand and `TestTimelineTruth` **skips** when
`SIMPLE_EVENTS_BIN` is unset, so a detection-quality regression could merge
green.

The CI header previously stated the workflow depends on no other repo. Wiring
the harness into CI changes that: scoring needs the SimpleEvents binary
(`score-timeline` lives there), so CI must fetch SimpleEvents.

## Decision

Add a separate `harness` CI job that `go install`s a **pinned** SimpleEvents
commit (`SIMPLE_EVENTS_VERSION`, currently `aed104fd134a`) and runs
`make harness` (timeline + actor links) and `make harness-attribution`
(ClickOps, planned-in-code and per-rule attribution labels). The job is
required on push and PR. The
core `go` job stays self-contained; the `harness` job is the one deliberate
cross-repo fetch. The pin is a commit, not the `v0.3.1` tag: that tag (Dec 12)
predates the access-key entity, the three verbs, and the `related`/`after` and
stopped-trail work SimpleChange now consumes, so it scores only 48 rows / 5
stories and could not catch a regression in those. The pinned commit scores 78
rows / 6 stories.

## Why

- Detection quality is the product. A silent drop in timeline recall or actor
  attribution is the worst kind of regression, and only a labelled end-to-end
  score catches it. Verified green at adoption: the pinned commit passes with
  row_precision = row_recall = 1.0, actor_link_accuracy = 1.0, 0 errors across
  all gates (78 AWS CloudTrail truth rows, 6 change stories).
- The dependency is **CI-time test tooling, not runtime**. SimpleChange imports
  no SimpleEvents code and reads no SimpleEvents store; the backbone-only rule
  (hub `AGENTS.md` fixed constraints — "Modules communicate only through the
  backbone: `sec.*` topics + `packages/sec-envelope`") is about module
  communication at runtime and is unaffected.
- **Pinned, not floating.** A fixed release keeps the gate deterministic and
  makes SimpleEvents format changes an explicit, reviewed version bump rather
  than a surprise red build. The harness also version-detects the truth format
  and accounts for known-defect counts per version.

## Alternatives considered

- **Vendor a generated corpus + truth into the repo.** Keeps CI fully
  self-contained, but scoring still needs the `score-timeline` scorer from
  SimpleEvents, and a committed corpus goes stale against rule-set changes and
  hides the generator's own coverage. Rejected.
- **Nightly/separate workflow instead of a required gate.** Lower friction, but
  a regression could sit on `main` until the next night. Rejected: the owner
  asked for a committed gate.

## Consequences

- Every SimpleChange change is scored on synthetic CloudTrail before merge.
- SimpleEvents releases are adopted by bumping `SIMPLE_EVENTS_VERSION` in
  `.github/workflows/ci.yml`, with the harness re-verified green in the same PR.
- Rollback is removing the `harness` job; the `make harness` target and the
  self-contained `go` job are unchanged.
