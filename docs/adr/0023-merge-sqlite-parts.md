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
fallback used by attribution. Copy only those selected source sessions. A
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
- Synthetic tests establish correctness for cross-part session references,
  idempotent reruns, and refusal cases. Large real-account performance has
  not been measured; no speed claim is made.
