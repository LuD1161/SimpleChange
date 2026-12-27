# ADR-0021 (SimpleChange): write fewer index pages as the SQLite store grows

## Status

accepted (2026-12-27).

## Context

SQLite ingest got slower, and wrote more, as the database grew. A synthetic busy account was used to measure it: 235,000 STS sessions, 43,000 writes and 50,000 reads an hour, in 36 files an hour (sessions: 70% service roles, 15% chained, 10% IAM users, 3% web identity, 2% SAML; 3% of records a file late), ingested one run per hour, with session cleanup turned off so only the writes are measured. With the previous schema:

| Database | Bytes written by an hour's ingest | Store batch time | Wall |
|---|---|---|---|
| empty (hour 0) | 1.62 GB | 7.75 s | 10.0 s |
| 1.2 GB (hour 7) | 7.45 GB | | |
| 4.6 GB (hour 30) | 9.52 GB | 27.68 s | 30.6 s |

A WAL probe (a reader held open so the WAL keeps every frame, then each frame mapped to its b-tree with `dbstat`) on the 4.6 GB file showed where the writes went. The hour wrote 1,236,022 WAL frames (5.06 GB) in 74 commits, but only 353,888 distinct pages:

| b-tree | WAL frames | Share | Size |
|---|---|---|---|
| `sc_sessions_access_key` | 292,953 | 23.7% | 325 MB |
| `sc_sessions` unique key (event id first) | 292,148 | 23.6% | 310 MB |
| `sc_sessions_arn` | 285,256 | 23.1% | 368 MB |
| free and pointer-map pages | | 6.2% | |
| `sc_timeline_rows` primary key | | 6.0% | 219 MB |
| `sc_raw_records` primary key | | 5.0% | 120 MB |
| `sc_timeline_rows_subject` | | 5.0% | 115 MB |
| `sc_raw_records_event` | | 4.5% | 76 MB |

The three session indexes are keyed on random values: the access key, the event id, the session ARN. Once an index is larger than the page cache, nearly every insert lands on a different leaf page, so every 5,000-event batch rewrites about one page per session it stores, and every checkpoint writes those pages again. The cost grows with the index, not with the input. Sessions were 51% of the file (2.34 GB of 4.59 GB, indexes included).

## Options

1. **Larger write batches for everything.** A lab copy of the session table (4.56 million sessions plus one hour) wrote 837,000 WAL frames with 5,000-event batches and 165,000 with the hour in one transaction. But a batch never spans two input files, so that coverage is claimed per file, and holding events back in memory changes when coverage, cursors and the generation move. Rejected for rows; adopted for sessions only (option 4).
2. **Shorter keys in the session indexes.** Index the last 8 characters of the access key and of the session name instead of the whole string, and lead the unique key with the issue time, which arrives roughly in order. In the lab, combined with one transaction, this cut the WAL to 62,000 frames and halved the two indexes. A lookup must then check the full value in the row.
3. **Do not store sessions no change uses yet.** Rejected again, as in ADR-0020: attribution can reach any session in the grace window, by key, by ARN or as a chained parent, from a record that arrives later.
4. **Stage sessions and merge them now and then** (chosen, with option 2). Ingest appends sessions to a table with no index but its sequence number, and moves them into `sc_sessions` in one transaction every N sessions and before it claims coverage or ends. The first version held sessions in memory instead; it raised peak RSS from 385 MB to 1.13 GB on the empty database and from 626 MB to 1.54 GB on the 4.6 GB one, so they wait on disk.
5. **Raise the WAL auto-checkpoint, batch size or page cache.** Measured on the fixed schema at 4.7 to 5.8 GB: a checkpoint every 1 GB or 4 GB of WAL instead of every 256 MiB wrote 2.79 and 2.82 GB against 3.05 and 3.12 GB; 50,000-event batches 3.17 GB against 3.21 GB; a 1 GiB page cache 3.27 GB, with peak RSS 2.17 GB. None is worth its cost; not adopted.

## Decision

Migration `20261227060000_index_keys.sql`:

- `sc_sessions_access_key` is `(org, substr(access_key_id, -8))` and `sc_sessions_arn` is `(org, arn_prefix, substr(arn_tail, -8), issued_at) WHERE arn_tail <> ''`. The lookups compare the full key or name in the row, so two keys or names that share a suffix cost a row read, never a wrong answer (`TestSessionLookupsCompareFullValues`). The queries use unary `+` on the terms that must not drive the plan, so SQLite 3.40 and later pick these indexes; `TestSessionLookupPlans` checks the plans.
- The sessions' unique key becomes `(org, tenant, issued_at, event_id)`; the upsert targets it. It identifies the same rows as before.
- `sc_raw_records` gets the primary key `(org_id, source_event_id, source, source_tenant)`, which serves the raw-record lookup by event id, so the separate `sc_raw_records_event` index is dropped (`TestRawRecordsPlan`).
- `sc_sessions_staged` holds sessions written while staging is on (`DB.SetSessionStaging`), in the same encoding as `sc_sessions`. `DB.MergeSessions` moves them, organisation by organisation, in staging order, with the same upsert as a direct write, in one transaction, deletes them, and bumps the generation of each organisation whose sessions changed. Staged sessions are not read by the lookups until merged. Staging moves no generation, since nothing a reader sees changes; the merge moves it only when a session is inserted or changed (the upsert skips a row stored alike). `seq` is `AUTOINCREMENT`, so its high-water mark in `sqlite_sequence` never goes back when a merge empties the table.
- The migration rebuilds `sc_sessions` and `sc_raw_records`, keeping their rowids, and recreates the `sc_sts_sessions` view unchanged.

`timeline ingest` on SQLite turns staging on and merges every `--sqlite-session-batch` sessions (250,000 by default, about an hour of this account), at every checkpoint and at Finish before coverage is claimed, and before it returns the error of an input that was damaged or could not be read, so in those cases the sessions of every committed batch are in place whenever the run claims coverage or stops. A store error skips that last merge, since nothing more is written after a failed write. `--sqlite-session-batch 0` writes sessions with their events, as before. Postgres, the JSONL snapshot and `backfill` are unchanged.

Sessions left staged, by a run that was killed or that stopped on a store error, are merged by the next command that opens the store: every command (`serve`, `timeline attribute`, `timeline ingest`, `backfill`, `db prune`) merges them when it opens a SQLite store, before it reads or writes anything, whether it stages or not, so an old version never lands after a newer one. With nothing staged that is one read. If that merge fails (a running ingest holding the write lock past the busy timeout; its own merges will move them), the command logs a warning and goes on, except `timeline ingest`, which merges again and stops on failure. `db prune` (`DB.Prune`) also merges before it counts and deletes, so a staged session older than the retention cut is pruned, not brought back by the next merge (`TestPruneMergesStagedSessions`). The session cleanup at the end of ingest and backfill (`DB.PruneSessions`) merges before it reads, so a staged chained session keeps the old session it was assumed from; the cleanup reads the staging high-water mark before that merge and the generation after it, and checks both in every delete transaction, so a session staged by another process after its merge, which its reads miss (the mark moves), or a merge that changes a session (the generation moves) stops it before it deletes (`TestPruneSessionsAndStaging`). The cleanup's own lookups by access key and session ARN name the 8-character suffix next to the full value, so they use the shortened indexes (`TestPruneLookupPlans`).

Merges have their own telemetry: `ingest.session_merges` and `ingest.session_merge_us_sum` count them and their time, and they are not counted as store batches; `store.sqlite_session_merges`, `store.sqlite_sessions_merged` and `store.sqlite_sessions_changed` count what the store moved.

## Evidence

Harness: a deterministic generator of that hour (seed 1) and scripts that ingest one run per hour and record wall time, the store's batch telemetry, `/proc/<pid>/io` and peak RSS, plus the WAL probe; all on one machine (16 CPUs, 28 GiB, Linux 6.1, NVMe), `GOMAXPROCS=4`, `--workers 2`, session cleanup skipped. `write_bytes` is the ingest process's own, from `/proc`. "Before" is the parent commit; the 4.6 GB file is the one the parent built over hours 0 to 29, copied, then migrated by this change.

| | Bytes written by the hour | Store batch time | Wall | Peak RSS |
|---|---|---|---|---|
| Empty database, before | 1.62 GB | 7.75 s | 10.0 s | 385 MB |
| Empty database, after | 0.60 GB | 6.12 s | 9.4 s | 453 MB |
| 4.6 GB database, before | 9.52 GB | 27.68 s | 30.6 s | 626 MB |
| 4.4 GB (same file migrated), after | 2.97 GB | 12.84 s | 16.2 s | 621 MB |
| 4.7 to 5.8 GB, after (hours 32, 35, 37, 40) | 3.05 to 3.34 GB | 13.5 to 18.3 s | 17 to 22 s | 620 to 643 MB |
| 1.2 GB, grown from empty: before / after (hour 7) | 7.45 / 1.70 GB | 25.01 / 9.22 s | | |
| 4.4 GB, grown from empty by this change (hour 30) | 2.90 GB | 12.67 s | 16.3 s | 631 MB |

The WAL probe of the next hour on the migrated file: 357,226 frames (1.46 GB, from 5.06 GB), 218,280 distinct pages. The session indexes now take 26% of the frames (`sc_sessions_arn` 13.2%, `sc_sessions_access_key` 11.2%, the unique key 1.3%); the timeline rows' primary key (20.7%), the raw records' primary key (17.6%) and the subject index (17.4%) are now the largest part.

Sizes on the 30-hour file (7,042,946 sessions), before and after the migration:

| b-tree | Before | After |
|---|---|---|
| `sc_sessions_arn` | 356.4 MB | 218.5 MB |
| `sc_sessions_access_key` | 314.7 MB | 134.3 MB |
| `sc_sessions` unique key | 299.4 MB | 291.7 MB |
| `sc_sessions_time` | 146.7 MB | 134.3 MB |
| `sc_raw_records_event` | 73.8 MB | dropped |
| `sc_raw_records` primary key | 116.2 MB | 116.2 MB |
| File | 4,592 MB | 4,176 MB |

`TestDatabaseSizeBudget`: 283 bytes per session before, 235 after (`sessionBudget` lowered from 300 to 250).

The migration took 77 s on that file and `db migrate` 99 s with the vacuum.

Attribution is unchanged:

- `timeline attribute` over the 1,290,000 events of the 30-hour file is byte-identical before (parent binary, parent schema) and after (this binary, migrated file): sha256 `1eaede30f9478070…`.
- On `simple-events generate --seed 1 --sources aws=1 -n 300000 --scenarios all` (228 scenario events from 17 scenarios), `timeline attribute` gives the same 53,045 lines (sha256 `95e2f76cfb5783f0…`) for: the parent; this change at session batches 0, 1, 100, 5,000 and the default; the parent's database migrated by this change; and the input split in five files ingested newest-first in shuffled order, on both binaries.
- After rebasing onto the session cleanup change (e45e77e): the corpus, generated again, gives 53,051 identical lines (sha256 `ce0f8e95a1a6f26f…`; the generator and the cleanup change moved the count and hash) for that commit; this change at session batches 0, 1 and the default; and a database built by that commit, at schema 20261227051500, then migrated by this change. The cleanup scale test (`SIMPLE_CHANGE_PRUNE_SCALE=5000000,1000000 go test -run 'TestPruneScale$'`), run once on each build on the same machine: nothing expired 3 ms on both; a full pass the hour after the first, with one day of changes, 25.3 s here and 25.7 s on e45e77e; with three days, 37.3 s and 36.6 s. That is within run-to-run noise. The test writes sessions directly, so it measures the cleanup's lookups on the new indexes, not staging.
- Re-ingesting that input on the rebased build writes no row (53,105 deduplicated), merges its staged sessions as no change (0 of 2,363 changed), and moves the generation 0 times, as the parent does (`TestReingestWithStagingMovesNoGeneration`).

## Consequences

- Against the targets set for this work, an hour on a 4 GB database now writes about 3 GB, not under 2 GB, and its batch time is about twice the empty database's, not within 25%. What remains is the timeline rows' and raw records' indexes: their keys hold the event id and subject as text (about 175 bytes per entry in the rows' primary key), so each new row rewrites a leaf page, often with a split. Compact keys for rows, like ADR-0020's for sessions, are the next step.
- While a run is staging, another process (`serve`, `timeline attribute`) does not see that run's newest sessions until they are merged: at most `--sqlite-session-batch` sessions later while the run goes on, always before it claims coverage, and, if the run was killed or stopped on a store error, when the next command opens the store. A process already running (a `serve` started earlier) sees them only after that next open or the next ingest.
- Session names that share their last 8 characters lose the index's selectivity. The common case is SSO and SAML sessions named after the user's email address, which all end in the domain (`mple.com` for `@example.com`). A lookup by session ARN then reads every session of that role (the same ARN prefix) issued in the lookup's time window, and compares each full name in the row. Results stay correct (`TestSessionLookupsCompareFullValues` covers shared suffixes); the cost is one row read per such session: for a permission set that 2,000 people use, a lookup over a 12-hour window may read about 2,000 rows instead of a handful. That figure is an estimate, not a measurement. Access keys are random to their last character, so lookups by key are not affected.
- Peak RSS on the empty database rose from 385 MB to 453 MB; from a few hours in, both binaries sit at about 620 to 640 MB. The cause was not investigated.
- `db migrate` needs free disk space while it runs, because the rebuilt tables pass through the WAL before the old pages are freed. Measured on a 762 MB file built by the parent (5 hours, 483 MB of `sc_sessions` and `sc_raw_records` with their indexes): the file and WAL together peaked 666 MB above the starting size, 1.4 times those tables, and the file ended at 693 MB. Plan for up to twice the size of the two tables with their indexes.
