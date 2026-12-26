# ADR-0006 (SimpleChange): read and store through adapters; SQLite is the default store

## Status

accepted (2026-12-19). This file records what SimpleChange builds and the dependencies it adds. It supersedes one part of [ADR-0005](0005-postgres-store.md): the choice of default store. ADR-0005 stays the design of the Postgres adapter.

## Context

Ingest reads files and stdin, and keeps one JSONL snapshot loaded whole into memory. [ADR-0005](0005-postgres-store.md) measured that at about 41 MB per million events and fixed it with Postgres, but only for users who run a Postgres server. Users also keep their logs in more places than files, and wiring each one into ingest by hand does not scale.

SQLite fits the default better: it runs inside the binary with no server, it pages data from disk, and it has one writer per database file, which matches ADR-0005's one writer per organisation.

## Options

- **(a) Keep ADR-0005 as is.** Postgres when a URL is set, JSONL otherwise. Nothing to build. Memory still grows with history for anyone without Postgres.
- **(b) Adapters on both sides, SQLite as the default store.** One source interface, one store interface. SQLite by default, Postgres when configured; any other backend would sit behind the same interface. Cost: several backends must give identical results.
- **(c) Embed one database only.** SQLite alone has no shared database for several machines writing one store; Postgres alone makes a trial user run a server first.

## Decision

Option (b).

- **Source adapters** yield raw records with a resumable position. File, directory, stdin and CloudTrail `LookupEvents` are sources; others such as S3 or a queue would be further adapters. A position is saved in the same transaction as the batch read up to it, or the message is acknowledged only after its batch commits.
- **Store adapters** implement today's `store.Store`, plus `ReplaceEvents`, `SessionsByKey` and `SessionRoles` in place of `Sessions`, cursors, the organisation generation and connected accounts. The interface is composed of small parts (`Timeline`, `Sessions`, `Coverage`, `Cursors`, `Accounts`, `Generation`), and no driver type appears in it.
- **The backend is chosen by URL scheme** in `SIMPLE_CHANGE_DATABASE_URL` or `--db`: `sqlite:///path.db` or `postgres://...`. With neither set, the default is a SQLite file at `.simple-change/simplechange.db`.
- **JSONL** stays as the in-memory reference for tests and the conformance suite, plus a one-shot import of an existing `timeline.jsonl`. It is not a user-facing store once the baseline numbers are recorded.
- **SQLite adapter:** WAL journal mode, one writer per file taken with `BEGIN IMMEDIATE`, the same tables and keys as ADR-0005, `db prune` by time range with `PRAGMA incremental_vacuum`, and goose migrations with one directory per dialect. The file must be on a local disk.
- **Conformance suite:** one backend-agnostic suite that every store must pass, starting from `internal/store/storetest`.

## Dependencies

- **`modernc.org/sqlite`** (BSD-3-Clause; SQLite itself is public domain): a pure-Go translation of SQLite, so the binary stays static with no cgo. It has not been measured here against the cgo driver.
- **goose** (MIT), already a dependency, with its `sqlite3` dialect.

## Consequences

- A first-time user gets bounded memory with no server and still one static binary. A team with Postgres sets one URL.
- New inputs become adapters with their own tests, not changes to ingest.
- Two SQL dialects and their migrations must be kept in step. The conformance suite and a CI job per backend are what keep them identical.
- The existing Postgres store becomes the Postgres adapter, and `backfill`'s `LookupEvents` reader becomes a source adapter.
- **Revisit when** SQLite ingest at 10M events is clearly slower than JSONL on the same machine, when its peak memory grows with history, or when a deployment needs several ingest hosts writing one store (use Postgres).

## Implementation

- **Step 1, store interface split (landed):** `store.Store` is composed of `Timeline`, `Sessions` and `Coverage`, the parts every store implements. `Cursors`, `Accounts` and `Generation` are separate interfaces, with the `Cursor` and `Account` types moved into `internal/store`, because only a database store keeps them so far; the Postgres store implements all six. Read-only callers that need only rows take `store.Timeline`. The session time-window, ordering and `SessionRoles` cases moved into `internal/store/storetest`, and the suite runs on Memory, on the JSONL snapshot (every read through a save and load) and on Postgres. No behaviour changed, except that `%#v` of an account now prints the type as `store.Account`.
- **Step 2, the SQLite adapter (opt-in):** `internal/sqlitestore` implements all six interfaces and session pruning, and passes `storetest.Run` with no options plus the shared cursor, account and generation suites, which also run on Postgres. It is chosen only by a `sqlite:` URL in `--db` or `SIMPLE_CHANGE_DATABASE_URL`; with no URL the JSONL snapshot stays the default. One file in WAL mode with `synchronous=NORMAL`, every write in a `BEGIN IMMEDIATE` transaction, writes in one process queued on a mutex, `SQLITE_BUSY` from another process retried up to 3 times. The ADR-0005 tables and keys are STRICT tables without partitions, plus `(org_id, time)` indexes. Times are integer Unix nanoseconds, and text sorts with `BINARY` collation. The file is created with `auto_vacuum=INCREMENTAL` by `db migrate` only, mode 0600. `db prune` deletes by time, then runs `PRAGMA incremental_vacuum` and checkpoints the WAL. New telemetry: `store.sqlite_write_txs`, `sqlite_busy_retries`, `sqlite_db_bytes`, `sqlite_vacuumed_pages`. The end-to-end test and the harness run on SQLite, and CI runs the harness on JSONL and on SQLite. Measured on the same synthetic input ([docs/sqlite.md](../sqlite.md#measurements), outputs byte-identical across the three stores):

  | Store | Ingest wall | Ingest CPU | Ingest peak RSS | Attribute (wall / peak) | Export (wall / peak) | Store size |
  |---|---|---|---|---|---|---|
  | JSONL, 1M | 9.9 s | 11.3 s | 173 MiB | 0.27 s / 73 MiB | 0.24 s / 72 MiB | 36 MiB |
  | SQLite, 1M | 14.2 s | 16.2 s | 51 MiB | 0.51 s / 74 MiB | 0.28 s / 68 MiB | 69 MiB |
  | Postgres, 1M | 14.4 s | 14.2 s | 42 MiB | 1.42 s / 65 MiB | 0.64 s / 47 MiB | 73 MiB |
  | JSONL, 10M | 106.1 s | 125.9 s | 710 MiB | 0.42 s / 169 MiB | 0.41 s / 182 MiB | 53 MiB |
  | SQLite, 10M | 134.0 s | 141.5 s | 61 MiB | 0.79 s / 102 MiB | 0.58 s / 73 MiB | 292 MiB |
  | Postgres, 10M | 129.6 s | 125.3 s | 48 MiB | 2.65 s / 83 MiB | 1.73 s / 75 MiB | 323 MiB |

  Input: `simple-events generate -n N --seed 6002 --start 2025-12-01T00:00:00Z --end 2026-12-01T00:00:00Z --sources aws=1 --per-scenario 3` with the 25 AWS scenarios of the attribution harness (1M: 149.6 MB gzip, sha256 `cc72fa8cce9077e4…`; 10M: 1.46 GB, `9495aef8db4c788c…`), then `timeline ingest`, `timeline attribute` and `timeline export` on each store, one after another on one machine (16 CPUs, 28 GiB, Linux 6.1). CPU and peak RSS are the `simple-change` process's own; Postgres's server CPU is not counted, and the server was a local test container with `fsync=off`. The JSONL snapshot and the SQLite file were on a local NVMe disk. Store size is the snapshot file, the SQLite file (WAL checkpointed at close), or `pg_database_size`. Binary: commit d2ae015 plus this change (binary sha256 `be8a29be18afb1f9`); the URL and file-mode checks added after the runs do not touch these paths.

  Against the revisit condition above: SQLite ingest peak memory stays flat (51 MiB at 1M, 61 MiB at 10M), but ingest at 10M is 26% slower than JSONL (134 s against 106 s), about the same as Postgres. Step 3 has to weigh that before switching the default.
- **Step 2b, ingest speed:** a CPU profile showed two causes of the gap: store writes ran on the reading goroutine, and the small heap of a database-backed ingest made the garbage collector run five times as often as on the JSONL store (519 collections against 104 at 1M), slowing the parse by about a third. Ingest now writes one batch while it reads the next, and a database-backed ingest sets `GOGC=400` for the run unless `GOGC` is set. Same machine, same input, before against after: SQLite ingest 17.08 s to 10.59 s at 1M (median of 3; JSONL 10.31 s), 144.9 s to 96.2 s at 10M (JSONL 107.3 s). Peak memory went from 48 to 70 MiB at 1M and from 59 to 103 MiB at 10M, against 710 MiB for JSONL at 10M. Outputs stayed byte-identical on all three stores. The revisit condition on ingest speed no longer holds ([docs/sqlite.md](../sqlite.md#ingest-speed)).
- **Step 3, SQLite as the default and the JSONL import:** with no URL, every command uses `simplechange.db` in the state directory (the directory of `--state`, `.simple-change/` by default). Writing commands (`timeline ingest`, `serve`) create it, mode 0600 in a directory created 0700, and migrate it, under a file lock beside it so that concurrent first ingests do not apply the same migration twice; reading commands refuse a missing default store with a hint to ingest; a store named by URL still needs `db migrate` first. `backfill` without a URL stays in pipe mode, so the documented `backfill --out - | timeline ingest --in -` fills the default store. `simple-change db import --from timeline.jsonl` copies a snapshot into the store (rows with raw records, dropped writes, sessions, coverage last; one transaction per batch; a re-run writes nothing). While a snapshot exists at `--state` and the default store does not, commands stop with a one-line hint to run it instead of starting an empty store beside the old history; nothing is imported automatically. One departure from the decision above: JSONL stays selectable as `--db jsonl` (or `SIMPLE_CHANGE_DATABASE_URL=jsonl`), for scripts that read the file and as the reference store of the tests and the harness; removing it is left for a later change. CI runs the harness on the default store and on JSONL, and the end-to-end test also runs the default path (backfill piped into ingest, no `db migrate`). New telemetry: `store.default_store` and `store.import.*`. Measured on the step 2 inputs ([docs/sqlite.md](../sqlite.md#moving-from-the-jsonl-snapshot)): `db import` took 0.85 s at 1M events (37.8 MB snapshot, median of 3) and 1.40 s at 10M (55.1 MB), a re-run wrote 0 rows, and export and attribution on the imported store were byte-identical to the snapshot's, with the same sha256 as every store in step 2.
