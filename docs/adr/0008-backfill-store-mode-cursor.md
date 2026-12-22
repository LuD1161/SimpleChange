# ADR-0008 (SimpleChange): backfill store mode saves each stream's read position in the batch transaction

## Status

proposed (2026-12-22). A first, concrete step toward the source-adapter model of
[ADR-0006](0006-adapters-sqlite-default.md) ("`backfill`'s `LookupEvents` reader
becomes a source adapter … A position is saved in the same transaction as the
batch read up to it"). It does not build the full adapter interface; it wires the
one source we have today — CloudTrail `LookupEvents` — to the Postgres store with
a resumable, transactional position.

## Context

`backfill` walks `LookupEvents` newest-first, per region and per event class, and
emits each raw record to a sink. Today the only sink is the JSONL writer: the CLI
pipes its output to `simple-change timeline ingest`, two processes joined by a
pipe. The pipe carries no pagination state, so nothing persists where a stream
stopped. A backfill that is interrupted after reading 80 of 90 days re-reads all
90 on the next run; the event-id dedupe and coverage intervals make that *correct*
but not *cheap*.

The store already has the plumbing for a per-stream position and never calls it:
`Cursor`, `GetCursor`/`GetCursorTx`, `SaveCursor`/`SaveCursorTx`, keyed by
`(org, source, scope)` where `scope` is `<account>/<region>/<event class>`. The
`*Tx` forms exist precisely so a write batch can save its position in the same
commit. `backfill.go` carries the hook as a comment: "Store-mode checkpoint
(SaveCursorTx inside the ingest batch transaction) hooks in here once that API
lands; pipe/stdout mode saves no per-page cursor by design."

## Options

- **(a) Keep piping; persist nothing.** No resume position. A long backfill that
  dies re-pages the whole window every time.
- **(b) Persist the read position on the ingest side only.** Keep the pipe; have
  the store-mode ingest save a watermark in its batch transaction. Atomic, but the
  watermark is an ingest read-position, not the backfill page position: a restart
  still re-pages AWS from the top of the window.
- **(c) Backfill store mode: write direct to Postgres and save each stream's
  position in the batch transaction.** `backfill --db` normalizes and writes each
  page's rows to the store and advances that stream's cursor in the same commit;
  a rerun resumes each stream from its saved position. The pipe path is unchanged.

## Decision

Option (c).

- **`backfill --db` (or `SIMPLE_CHANGE_DATABASE_URL`) writes to Postgres directly**,
  through the same normalizer and the same store batch the file ingest uses, so
  backfill and live keep one write path (ADR-0003). Without a database URL,
  `backfill` prints JSONL exactly as before; the per-page cursor is Postgres-only.
- **The position is the oldest eventTime committed for that stream.** The cursor
  value is JSON `{"oldest":"<RFC3339>","done":<bool>}`. `LookupEvents` returns a
  stream newest-first over `[start, windowEnd]`; after a page commits, `oldest`
  is the earliest eventTime written so far. A rerun sets `windowEnd = oldest` and
  no `NextToken` and walks on from there — the same recovery the stream already
  uses when a `NextToken` expires mid-walk. The one-page overlap this re-reads is
  absorbed by the event-id dedupe, so resume is safe without trusting a page token
  across process restarts (tokens expire; a committed eventTime does not).
- **`done` marks a fully-read stream.** When a page returns no `NextToken`, the
  stream has reached `start`; the cursor is saved with `done:true` and a rerun
  skips that stream instead of re-walking an empty window.
- **One transaction holds the page's rows and its cursor.** A new store call
  writes the batch and saves the cursor before one commit. If the process dies
  mid-page the whole page rolls back, so the cursor never advances past rows that
  did not commit (which would leave a permanent gap), and rows never commit
  without their cursor (which would only cost a cheap re-read). Coverage is not in
  this transaction: it is claimed once per stream, over `[start, end]`, when the
  stream is fully read. The store's coverage insert dedupes but does not merge
  (intervals are merged at `db prune`), so a per-page claim would bloat the
  coverage table; the cursor already carries fine-grained resume, and an
  interrupted stream simply claims no coverage until a later run finishes it. This
  is coarser than pipe-mode ingest, whose `--checkpoint` claims coverage with a
  late-delivery grace as it reads.
- **Resume reads the cursor before the first `LookupEvents` of each stream**
  (`GetCursor`), so a rerun of an interrupted backfill starts each stream where it
  stopped.

## Consequences

- An interrupted backfill resumes per stream instead of re-paging the whole
  window; the AWS calls saved are the run's main cost.
- A page's rows and its read position commit together or not at all: the cursor
  never names a position past rows that are not stored, so a resume leaves no gap.
  Coverage is claimed per stream on completion, so an interrupted run under-claims
  coverage (a later run finishing the stream claims it) rather than over-claiming.
- `backfill` gains a store-writing mode; its default (JSONL to stdout, piped to
  `timeline ingest`) is unchanged, so existing runs and the onboarding docs still
  work.
- This is the `LookupEvents` source adapter of ADR-0006 in all but name; when the
  full source/store adapter interfaces land, this cursor logic is the position a
  source adapter reports.
- **Telemetry:** the existing `store.cursor_saves.<scope>` and
  `store.cursor_save_errors` counters now move in a store-mode backfill; backfill
  adds a counter for streams resumed from a saved cursor and streams skipped as
  done. Before/after numbers come from the same recorded-page harness the backfill
  tests use (no real account), timing a full run against a run interrupted and
  resumed.
- **Revisit when** a second source (S3, a queue) needs the same position handling:
  that is the trigger to lift this into the ADR-0006 source-adapter interface
  rather than keep it specific to `LookupEvents`.
