# SQLite store

SimpleChange keeps its state in a single SQLite file by default ([ADR-0006](adr/0006-adapters-sqlite-default.md)): the same tables, keys and results as the [Postgres store](postgres.md), with no server to run. With no `--db` and no `SIMPLE_CHANGE_DATABASE_URL`, the store is `simplechange.db` in the state directory (the directory of `--state`, `.simple-change/` unless you pass another), beside the fingerprint key and the onboarding log.

The store implements every part of the store interface (timeline rows, STS sessions, coverage, ingest cursors, connected accounts and the store generation). It passes the same shared store tests as the in-memory store and Postgres, concurrency tests included, and a test checks that `timeline export` and `timeline attribute` give byte-identical output on JSONL, SQLite and Postgres.

The driver is [modernc.org/sqlite](https://gitlab.com/cznic/sqlite) (BSD-3-Clause), a pure-Go build of SQLite, so the `simple-change` binary stays a single static file with no C library to install.

## The default store

The first command that writes, `timeline ingest` or `serve`, creates `.simple-change/simplechange.db` (directory mode 0700 when it creates it, file mode 0600) and applies the migrations built into the binary. Every later writing command brings the schema up to date the same way, so an upgrade needs no `db migrate` on the default store. Creating and migrating take an exclusive lock on `simplechange.db.lock` beside the file, held only for that step, so two first ingests started at once do not both apply the same migration; the lock file stays, empty. A command that only reads (`timeline show`, `export`, `attribute`, `find`, `raw`, `db prune`) on a state directory with no store yet stops and says how to ingest, instead of showing an empty timeline. `backfill` with no database URL stays in pipe mode, writing JSONL to `--out`, so `simple-change backfill ... --out - | simple-change timeline ingest --in -` fills the default store; with a URL it writes that database directly (store mode).

```bash
simple-change timeline ingest --in AWSLogs/    # creates .simple-change/simplechange.db
simple-change serve
```

`--db jsonl` (or `SIMPLE_CHANGE_DATABASE_URL=jsonl`) keeps the timeline in the JSONL snapshot at `--state` instead, the store of earlier versions. It holds the whole timeline in memory and is rewritten on every ingest, so it suits small stores ([ADR-0015](adr/0015-prune-unused-sessions.md#jsonl-size-limit)); the tests also use it as their reference store.

## Moving from the JSONL snapshot

Versions up to v0.2.1 kept the timeline in `.simple-change/timeline.jsonl`. While that file exists and `simplechange.db` next to it does not, every command that uses the store stops with a one-line hint instead of starting an empty store beside your history:

```text
.simple-change/timeline.jsonl holds a JSONL timeline from an earlier version and .simple-change/simplechange.db does not exist yet: run `simple-change db import --from .simple-change/timeline.jsonl` once to move it into the SQLite store, or pass --db jsonl to keep using the JSONL file
```

Nothing is imported automatically. `simple-change db import --from .simple-change/timeline.jsonl` reads the snapshot and writes everything it holds into the store: rows with their raw CloudTrail records, dropped writes, STS sessions and coverage, one batch per transaction (`--batch-size`, default 1000 entries), coverage last, so an import that stops part-way claims no coverage for rows it did not write. With `--db` or `SIMPLE_CHANGE_DATABASE_URL` it writes that database instead (migrated first, as for any command). It is safe to run again: rows already stored with the same content count as unchanged, sessions are replaced by their key, and coverage merges, so a second run changes nothing. An event the store already holds from a newer rule set is left as stored. The snapshot is only read; keep it as a backup, or delete it once the import is checked. The import loads the snapshot into memory, as every command on the JSONL store did, so it needs about as much memory as an ingest into that snapshot did.

Measured on the 1M- and 10M-event inputs of [Measurements](#measurements) on the same machine: `timeline ingest --db jsonl`, then `db import`, then `timeline export` and `timeline attribute` on both stores. The snapshot and the SQLite file were on a local NVMe disk. Binary: commit d210bbf plus this change before review (sha256 `4c34c66ad3aa95a1`).

| | 1M events | 10M events |
|---|---|---|
| Snapshot | 37.8 MB: 10,544 rows and raw records, 3,067 sessions, 530 coverage intervals | 55.1 MB: 19,331 rows and raw records, 4,045 sessions, 530 coverage intervals |
| `db import` into a new store | 0.85 s wall, 1.0 s CPU, 137 MiB peak (median of 3) | 1.40 s wall, 1.7 s CPU, 204 MiB peak (1 run) |
| Re-run onto the filled store | 0.54 s; 0 rows written, 10,544 unchanged | 0.82 s; 0 rows written, 19,331 unchanged |
| SQLite file after the import | 48.2 MB | 67.1 MB |
| Export and attribution | byte-identical to the snapshot's | byte-identical to the snapshot's |

The output hashes are the ones every store gave in the table below (1M `b8644aa1…` and `4fe32db8…`, 10M `c85f1305…` and `cdaa1982…`). The imported file is much smaller than the files ingest wrote in the table below (69 MiB at 1M, 292 MiB at 10M). The likely reason, not measured: ingest stores every STS session and prunes the unused ones at the end of the run, and SQLite keeps the freed pages in the file until `db prune` runs its incremental vacuum; `db import` writes only what the snapshot kept. These inputs have no dropped writes; the tests cover those.

`store.import.*` in the run's telemetry line records what was copied and how long it took ([docs/telemetry.md](telemetry.md)), and `store.default_store` says whether a command used the default file.

## The database URL

Another SQLite file is selected by the URL's scheme, through the same `SIMPLE_CHANGE_DATABASE_URL` variable or `--db` flag as Postgres:

| URL | File |
|---|---|
| `sqlite:///var/lib/simplechange/simplechange.db` | an absolute path: the URL's path |
| `sqlite:data/simplechange.db` | a path relative to the working directory |
| `sqlite:./simplechange.db` | the same, spelled explicitly |

`sqlite://host/...` is refused, since the host part would otherwise be dropped silently, and so is a query string (`?mode=ro`): the connection settings are fixed (below). Any other URL is Postgres (`postgres://...`, or a libpq `key=value` string).

```bash
export SIMPLE_CHANGE_DATABASE_URL=sqlite:///var/lib/simplechange/simplechange.db
simple-change db migrate             # creates the file (mode 0600) and its tables
simple-change timeline ingest --in AWSLogs/
simple-change serve
```

**The file must be on a local disk.** SQLite's locking relies on the file system, and network file systems (NFS, SMB, most container volume drivers backed by them) do not provide it reliably; WAL mode also needs shared memory between the processes that open the file. On a network file system two writers can corrupt the database. Use Postgres when several machines must share one store.

`db migrate` creates the file and any missing parent directory (mode 0700), owner-readable only (mode 0600). SQLite's `-wal` and `-shm` files next to it take the same mode. Every other command refuses a missing file named by URL with a hint to run `db migrate`, so a mistyped path leaves nothing behind (only the default store is created on first use). Run on a file that already exists, `db migrate` sets it and its `-wal` and `-shm` files to mode 0600. A path containing `?` or `#` is refused.

## Tables

The schema is the Postgres one ([docs/postgres.md](postgres.md#tables)), table for table and key for key, in `internal/sqlitestore/migrations/` (goose, `sqlite3` dialect, a directory of its own). The differences change no result:

- **Sessions stored compactly.** STS sessions live in `sc_sessions`, with each repeated string (organisation, account, kind, role ARN, the session ARN up to its name, identity provider, and the caller of a non-chained session) stored once in `sc_session_strings` and referenced by a small integer, and a canonical lowercase UUID event id kept as its 16 bytes ([ADR-0020](adr/0020-sqlite-session-strings.md)). `sc_sts_sessions` is a view with the old columns, so reads, and `sqlite3` queries, see the same values as before. On the synthetic test a session now takes 279 bytes, indexes included, down from 595. The upgrade copies the sessions into the new table before it drops the old one, so `db migrate` needs free disk space of about twice the session data while it runs; it hands the freed pages back to the file system when it finishes.
- **Short index keys, staged session writes.** The session indexes by access key and by session ARN hold the last 8 characters of the key or name, not the whole string; a lookup checks the full value in the row, so a shared suffix costs a row read, never a wrong answer. The sessions' unique key leads with the issue time instead of the event id, and the raw records' primary key with the event id, which replaces their separate event index. During `timeline ingest` the sessions of credential-issuing calls are appended to `sc_sessions_staged` and moved into `sc_sessions` in one transaction every `--sqlite-session-batch` sessions (250,000 by default) and before the run claims coverage or ends, so their randomly keyed indexes are written once per merge instead of once per 5,000-event batch ([ADR-0021](adr/0021-sqlite-index-writes.md)). A run that is killed, or stops on a store error, leaves its staged sessions in the table; the next command that opens the store merges them first (`timeline export` stops with an error if it cannot, rather than leave out actor links), and `db prune` merges before it deletes. The upgrade rebuilds `sc_sessions` and `sc_raw_records`, so `db migrate` needs free disk space of up to twice the size of those two tables, indexes included, while it runs (1.4 times, measured).
- **No partitions.** `sc_timeline_rows` and the sessions get a time index each, `(org_id, occurred_at)` and `(org_id, issued_at)`, and retention deletes by time range instead of dropping months.
- **Times are integers:** Unix nanoseconds, UTC. They round-trip exactly (Postgres keeps microseconds) and sort as numbers. That covers the years 1678 to 2262; a time outside that range is refused with an error rather than stored wrong.
- **JSON is text.** `changed`, `actor`, `caller`, `related` and an account's `regions` hold the bytes Go's encoder wrote, so a recorded value such as `1e5` is returned unchanged.
- **Strict tables.** Every table is `STRICT`, so a value of the wrong type is an error, as in Postgres.
- **Bytewise order.** Text compares with SQLite's default `BINARY` collation, the order Go's `strings.Compare` gives, so ties between sessions (issue time, then event id, then tenant) and the role list sort the same as in the other stores.
- **`sc_coverage`** keeps the order intervals were added in an `AUTOINCREMENT` column; the Postgres primary key is a unique key here.
- **No foreign keys**, as in Postgres.

## Connections and writes

Every connection runs with `journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000` and `foreign_keys=OFF`; the file is created with `auto_vacuum=INCREMENTAL`. Every write transaction starts with `BEGIN IMMEDIATE`, so it takes the database's one write lock before it reads, and two writers queue instead of failing when one tries to upgrade a read lock. Inside one process writes also queue on a mutex, so they never wait in SQLite's busy handler. Readers run in parallel with the writer (WAL). `database.max_conns` in the [config file](config.md) sets the pool size (reads only: there is one writer whatever the pool).

A write batch works as on Postgres: one transaction per batch (`--batch-size`, 5,000 events by default), reading the stored version and facts hash of its events, skipping events a newer rule set wrote, upserting rows whose facts changed, deleting rows the new set no longer has, storing sessions, bumping the generation only when something changed, and, for store-mode `backfill`, saving the stream's cursor in the same transaction (an empty page still advances it). A transaction that finds the write lock held by another process for longer than the busy timeout is run again, up to 3 times, and each retry is counted in `store.sqlite_busy_retries`.

With `synchronous=NORMAL` in WAL mode a commit is durable against a crash of SimpleChange but the last transactions can be lost if the machine loses power before the next checkpoint; the database itself stays consistent. A rerun of ingest or backfill reads them again.

`timeline ingest` tunes its SQLite connections for a bulk write: `cache_size(-262144)` (a 256 MiB page cache) and `wal_autocheckpoint(65536)` (a checkpoint every 256 MiB of WAL), against SQLite's defaults of 2 MiB and about 4 MiB. `--sqlite-cache-mb` lowers the cache on a small machine (the default is 256). When the run ends it checkpoints and truncates the WAL, so a large `-wal` file is not left beside the database.

## Retention

`simple-change db prune` applies the same retention as on Postgres and the JSONL snapshot (`retention.months`, `--months`, dry run unless `--yes`; [docs/postgres.md](postgres.md#retention)). On SQLite, in one write transaction, it deletes the rows, dropped writes and raw records that occurred before the window start and the sessions issued before the month before it, organisation by organisation through the time indexes; merges and trims coverage; and bumps every organisation's generation. After the commit it runs `PRAGMA incremental_vacuum`, which hands the freed pages back to the file system, and checkpoints the WAL, so the file shrinks at once. `store.sqlite_vacuumed_pages` counts the pages returned. There is no role split on SQLite: `db prune` and `db migrate` need write access to the file, as every command that writes does.

Unused STS sessions are pruned at the end of every `timeline ingest` and store-mode `backfill`, by the rules of [ADR-0015](adr/0015-prune-unused-sessions.md), as on the other stores. It returns at once, through the issue-time index, when no session was issued and expired more than the grace before the newest event (a database younger than a day), it skips its full pass until the organisation has gained a quarter as many sessions as the last full pass kept (the rowid high-water mark in `sc_session_prune`; it is the table's, so other organisations' sessions can only bring a full pass sooner, and `db prune --yes` resets it), and until a tenth of the organisation's sessions can be deleted (`retention.session_prune_min_expired`, counted on the issue-time index). The full pass reads the changes and the recent sessions only as the distinct keys and ARNs they point at, outside any write transaction and on one connection with a 32 MiB page cache (not the ingest's 256 MiB), walks only the old sessions those can reach (plus the newest old session of each role) keeping nothing of each but its rowid, and deletes the rest in write transactions of at most 20,000 sessions, each of which first checks that nothing was written since the reads; another writer never waits for more than one batch ([ADR-0015](adr/0015-prune-unused-sessions.md#cost-on-a-long-lived-database)). A test checks it against the in-memory store, which hands every session to the same planner, on random session graphs.

## Telemetry

The run's telemetry line has `store.backend: "sqlite"`, the counters shared with Postgres (`migrations_applied`, `schema_version`, `account_upserts`, `cursor_saves`, `generation_bumps`), and four of its own: `sqlite_write_txs` (write transactions committed), `sqlite_busy_retries`, `sqlite_db_bytes`, the size of the database file (plus its `-wal` file if one is left) when the command closed the store, and `sqlite_vacuumed_pages`, the pages `db prune` handed back. They are in-memory counters; the file size is read once, at the end ([telemetry.md](telemetry.md)).

## Measurements

The same synthetic CloudTrail input ingested, attributed and exported on each store. Attribution and export outputs were byte-identical on all three stores at both sizes (1M: 10,544 attributions, 10,541 predictions; 10M: 19,331 and 19,328), and the harness score passed on the SQLite output.

| Store | Ingest wall | Ingest CPU | Ingest peak RSS | Attribute (wall / peak) | Export (wall / peak) | Store size |
|---|---|---|---|---|---|---|
| JSONL, 1M | 9.9 s | 11.3 s | 173 MiB | 0.27 s / 73 MiB | 0.24 s / 72 MiB | 36 MiB |
| SQLite, 1M | 14.2 s | 16.2 s | 51 MiB | 0.51 s / 74 MiB | 0.28 s / 68 MiB | 69 MiB |
| Postgres, 1M | 14.4 s | 14.2 s | 42 MiB | 1.42 s / 65 MiB | 0.64 s / 47 MiB | 73 MiB |
| JSONL, 10M | 106.1 s | 125.9 s | 710 MiB | 0.42 s / 169 MiB | 0.41 s / 182 MiB | 53 MiB |
| SQLite, 10M | 134.0 s | 141.5 s | 61 MiB | 0.79 s / 102 MiB | 0.58 s / 73 MiB | 292 MiB |
| Postgres, 10M | 129.6 s | 125.3 s | 48 MiB | 2.65 s / 83 MiB | 1.73 s / 75 MiB | 323 MiB |

Input: `simple-events generate -n N --seed 6002 --start 2025-12-01T00:00:00Z --end 2026-12-01T00:00:00Z --sources aws=1 --per-scenario 3` with the 25 AWS scenarios of the attribution harness (1M: 149.6 MB gzip, sha256 `cc72fa8cce9077e4…`; 10M: 1.46 GB, `9495aef8db4c788c…`), then `timeline ingest`, `timeline attribute` and `timeline export` on each store, one after another on one machine (16 CPUs, 28 GiB, Linux 6.1). CPU and peak RSS are the `simple-change` process's own; Postgres's server CPU is not counted, and the server was a local test container with `fsync=off`. The JSONL snapshot and the SQLite file were on a local NVMe disk. Store size is the snapshot file, the SQLite file (WAL checkpointed at close), or `pg_database_size`. Binary: commit d2ae015 plus this change (binary sha256 `be8a29be18afb1f9`); the URL and file-mode checks added after the runs do not touch these paths.

- **Memory stays flat on SQLite**: ingest peak 51 MiB at 1M and 61 MiB at 10M, against 173 and 710 MiB for the JSONL snapshot, which holds everything in memory.
- **Ingest was slower than JSONL** in these runs: 43% at 1M, 26% at 10M, about the same as Postgres. The change below removed the gap; see [Ingest speed](#ingest-speed).
- **The file is larger than the snapshot**: indexes, and pages kept as free space for the next writes. Sessions are pruned at the end of each run, as on the other stores (330,728 of 334,773 at 10M, in 5.8 s).
- **Telemetry costs nothing measurable**: six 1M SQLite ingests with telemetry on and six with it off had the same median wall time, 17.38 s against 17.39 s.
- **On a slow disk a checkpoint can stall**: on a loaded spinning disk one WAL checkpoint `fsync` held a 1M ingest for minutes. Keep the file on a local SSD.

## Ingest speed

A CPU profile of a 1M SQLite ingest showed where the extra time went, against the same ingest on the JSONL store:

- **Store writes ran on the reading goroutine**: about 2.4 s of a 16.7 s run, of which 0.8 s was commits (0.4 s of it WAL checkpoints), 1.2 s statements, and 0.6 s the session prune at the end. Reading and normalizing waited for every batch.
- **The garbage collector ran five times as often**: 519 collections against 104. A database-backed ingest keeps a batch or two in memory, so its heap is small and the Go default (`GOGC=100`) collects it often; the JSONL store holds the whole timeline in memory, so its heap is large and collected rarely. The collector's work slowed the parse itself by about a third (JSON decoding 9.8 s against 7.3 s).

Two changes, on every database store:

- **One batch is written while the next is read.** At most one batch is in flight, so batches reach the store in read order. It is waited for before anything else touches the store (coverage, checkpoints, the end of each input, the end of the run) and before a failed read returns, and after a failed batch nothing more is written.
- **A database-backed ingest sets the collector target to 400** for the run, unless the `GOGC` variable is set, which then wins. The run's telemetry records it as `store.gc_percent`, with the run's collections as `store.gc_cycles`.

On the same machine and input, the 1M runs alternating the step-2 binary ("before") and this one ("after"), three times each:

| Ingest | Before, median wall | After, median wall | Before, peak RSS | After, peak RSS |
|---|---|---|---|---|
| SQLite, 1M (3 runs each) | 17.08 s | **10.59 s** | 48 MiB | 70 MiB |
| JSONL, 1M (3 runs each) | 10.55 s | 10.31 s | 173 MiB | 177 MiB |
| SQLite, 10M (1 run each) | 144.9 s | **96.2 s** | 59 MiB | 103 MiB |
| JSONL, 10M (1 run, after) | | 107.3 s | | 710 MiB |
| Postgres, 10M (1 run each) | 129.6 s | 92.1 s | 48 MiB | 86 MiB |

- SQLite ingest is now as fast as JSONL at 1M (10.59 s against 10.31 s) and 10% faster at 10M (96.2 s against 107.3 s). Peak memory stays far below the JSONL store's, but grows by about 20 MiB at 1M and 40 MiB at 10M for the less frequent collections.
- Each change alone, one 1M SQLite run each: the overlapped write gave 13.0 s, the collector target alone 13.5 s, both together 10.5 s.
- Postgres gains from the same two changes. Its "before" figure is from the step-2 run on an earlier day, and its test container runs with `fsync=off`.
- Attribution and export outputs stay byte-identical on all three stores at 1M and 10M, with the same sha256 as before the change (1M `b8644aa1…` and `4fe32db8…`, 10M `c85f1305…` and `cdaa1982…`).
- The before and after runs used one input (seed 6002 as above). The machine was slower that day than for the table above: the step-2 binary took 17.1 s at 1M, not 14.2 s. Binaries: step 2 at 7d98340 (sha256 `d170b3bb8c6d2601`) and this change (`7c6ac42e57410185`). The two review fixes made after the runs only change when the first-row time and `gc_cycles` are read.

## Tests

The SQLite tests need nothing installed and always run: `go test ./internal/sqlitestore ./internal/cli ./e2e-tests` covers the shared store suites, `db migrate`, `db prune`, `db import` (export and attribution byte-identical to the snapshot it read, and a re-run that writes nothing), the byte-identical comparison with JSONL, and the end-to-end flow (fake AWS API, attribution, API) on the default store, with `backfill` writing JSONL that `timeline ingest` reads, and on a SQLite file named by URL with store-mode `backfill`. The ground-truth harness runs on the default store when no database URL is set, each ingest in its own state directory, and CI runs it that way and with `SIMPLE_CHANGE_DATABASE_URL=jsonl`:

```bash
make harness SIMPLE_EVENTS_BIN=/path/to/simple-events                                  # default SQLite store
SIMPLE_CHANGE_DATABASE_URL=jsonl make harness SIMPLE_EVENTS_BIN=/path/to/simple-events # JSONL snapshot
```
