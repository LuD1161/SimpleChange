# ADR-0023 (SimpleChange): merge SQLite ingest parts through the store API

## Status

proposed (2026-12-31). Implemented locally; synthetic checks only so far.

## Context

SQLite permits one writer at a time per file. Separate part databases can be
ingested independently, but there is no supported way to combine them while
preserving attribution inputs, incremental-attribution sequence numbers,
coverage, raw records and dropped writes. Session rows also use per-file
interned string IDs, so copying their integer columns directly is unsafe.

## Decision

Add `db merge` for SQLite stores only. Require equal schema versions, no
staged sessions, and the same effective fingerprint key for the destination
and every source. Copy rows, dropped writes, raw records and coverage in
bounded batches through the existing store operations. This remaps session
strings and assigns the destination's next ingest sequence without new SQL
encoding rules. Do not copy attribution-answer tables: imported rows and
sessions receive fresh sequence numbers and the next `timeline attribute`
run calculates the destination's answers.

After every source's rows are present, follow the stored changes' access-key
and session-ARN references across all inputs and the destination, including
caller chains. Keep the newest web-identity session per role/provider as the
fallback used by attribution. Also keep every source session that had not
expired, as of that source's newest event (session issue or change time)
minus the session grace, with the callers up its chain. This is rule 3
("recent") of session cleanup (ADR-0015, `store.SessionRecent`), with the
same window: `--session-grace`, else `retention.session_grace`, default
24h. A session can start near the end of one part and make its first
change in the next; when the parts are merged by separate `db merge` calls,
no change in the first call points at it yet, and without this rule it was
dropped. Copy only those selected source sessions. A
repeat merge of unchanged parts is a no-op at the store level; a partial
failure is safe to retry because each batch uses the store's idempotent
replacement methods.

The command does not merge Postgres databases. It does not copy account
registrations or ingest cursors: a part database is an input to this command,
not a replacement for the destination's stream state.

## Options considered

1. **Copy SQLite tables directly.** Rejected: session dictionary IDs differ
   across files, and direct copies would bypass sequence triggers and store
   conflict rules.
2. **Export every part through JSONL, then import it.** Rejected: it creates
   large intermediate files and loads snapshots into memory; it also copies
   sessions that are not needed by stored changes.
3. **Use store writes with bounded batches.** Chosen: it reuses validation,
   deduplication and sequence allocation. It scans source sessions to find
   the cross-part reference closure, while holding only a batch plus the
   reference set in memory.

## Consequences and limits

- Sources remain unchanged and can be reused as backups.
- Output attribution is refreshed by the next `timeline attribute` run;
  copied stored answers are not trusted across parts.
- The merge is SQLite-only. Schema and key mismatches are refused before
  copying begins.
- A merged store holds the sources' recent sessions even when no change
  uses them yet, as an ingested store does. The next ingest's session
  cleanup removes the ones still unused once they age past the grace.
- Parts merged in separate calls give the same attributions as one call,
  as long as a session's first change comes less than the grace after the
  newest event of the part that holds the session. This is the same limit
  ingest has. On one synthetic day split at 12:00 (eight sessions started
  in part A and first used in part B,
  `TestDBMergeSessionStartsInOnePartUsedInTheNext`), the changes with no
  session behind their key were 2 in one store, 2 after merging A and B
  in one call, and 10 after merging A then B before this rule; 2 in all
  three layouts after it. Merge telemetry `sessions_recent` counts the
  sessions this rule selected, and `grace_seconds` records the window.
- Synthetic tests establish correctness for cross-part session references,
  idempotent reruns, and refusal cases. Large real-account performance has
  not been measured; no speed claim is made.
- The chosen sessions of each source are written in one transaction, as
  multi-row upserts with the conflict rule of every other session write:
  a session the destination already holds is rewritten only when a stored
  column differs, and `RETURNING` reports the rows written, so no
  per-session lookup runs. The sessions and their encoding are the same as
  when each session went through `ReplaceEvents` after a lookup; only the
  ingest sequence number and the generation advance once per source
  instead of once per batch. Telemetry `session_select_us` and
  `session_copy_us` time the two session phases.
