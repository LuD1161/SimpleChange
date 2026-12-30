# Postgres store

SimpleChange can keep its state in Postgres ([ADR-0005](adr/0005-postgres-store.md)): connected AWS accounts, per-stream ingest cursors, the per-organisation store generation, and the timeline itself (rows, STS sessions and coverage). When a database URL is set, `timeline ingest`, `show`, `export`, `attribute`, `find`, `raw` and `serve`, store-mode `backfill` and `db import` read and write the timeline in Postgres; without one they use the default store, a SQLite file (`.simple-change/simplechange.db`, [docs/sqlite.md](sqlite.md)), and `--db jsonl` selects the JSONL snapshot (`.simple-change/timeline.jsonl`) of earlier versions. All three give the same results for the same inputs: the store tests run against both, and a test checks that exports and attribution are byte-identical. Postgres 15 or later is expected. A single-file alternative with the same tables and results is the [SQLite store](sqlite.md), selected by a `sqlite:` URL.

## The database URL

SimpleChange reads the URL from `SIMPLE_CHANGE_DATABASE_URL`, or from `--db` on a command that takes it (`--db` wins when both are set). Prefer the environment variable: a password on the command line shows in the process list and the shell history.

```bash
export SIMPLE_CHANGE_DATABASE_URL='postgres://simplechange_migrate:<password>@db.example.com:5432/simplechange?sslmode=verify-full'
```

The URL is never logged and never written to telemetry: the value of `--db` is recorded as `[redacted]` in `run.args`, and every error SimpleChange prints has the password replaced by `xxxxx`. Errors keep the host, port, user and database name, so a failed connection can still be diagnosed. A password can also come from `~/.pgpass` or `PGPASSWORD`, as with any libpq client, and then never appears in the URL at all.

## Tables

Every table starts with `org_id`, and every key starts with it, so each query is scoped to one organisation.

| Table | Key | Holds |
|---|---|---|
| `sc_aws_accounts` | (org_id, account_id) | the read-only role ARN to assume, its external ID, the regions to read, and when the account was first connected |
| `sc_ingest_cursors` | (org_id, source, scope) | where a reader of one stream stopped: `scope` is `<account>/<region>/<event class>`, `cursor` is opaque to the store, plus `updated_at` and the last error |
| `sc_org_generation` | (org_id) | a counter every committed write batch (and every new coverage interval) bumps, so a reader can tell whether its cached view is stale; `serve` reads it on each request |
| `sc_timeline_rows` | (org_id, source, source_tenant, source_event_id, subject, occurred_at) | one row per entity changed by one event: the fields of a timeline row, `changed` as `json` (not `jsonb`, which would rewrite numbers such as `1e5` in recorded values), `actor` as `jsonb`, the normalizer version and a facts hash. Indexes (org_id, subject, occurred_at) and (org_id, occurred_at). Partitioned by month on `occurred_at` |
| `sc_sessions` | (org_id, tenant, event_key, issued_at) | STS calls that issued temporary credentials, for attribution. Repeated strings (account, kind, role, session ARN up to its name, provider, callers of non-chained sessions) are ids into `sc_session_strings`; the event id is stored compactly ([ADR-0020](adr/0020-sqlite-session-strings.md#postgres)). Indexes (org_id, access_key_id, issued_at), (org_id, issued_at), (org_id, role, provider) for web identity sessions and, partial, (org_id, arn_prefix, arn_tail, issued_at) for the session-ARN join ([ADR-0013](adr/0013-session-arn-fallback-join.md)). Partitioned by month on `issued_at`. The view `sc_sts_sessions` shows it with the old columns (source_tenant, source_event_id, kind, role_arn, session_arn, caller, ...) |
| `sc_session_strings` | (org_id, id) | each organisation's repeated session strings, once; unique on (org_id, value). Never pruned: it grows with roles and accounts, not with sessions. The runtime role may only read and add to it (`SELECT, INSERT`): ids never change once committed |
| `sc_session_prune` | (org_id) | for each organisation, how many sessions the last full session cleanup kept, the newest event it saw, and how many full passes in a row another writer interrupted, so the cleanup at the end of an ingest can skip its full pass until the organisation has gained a quarter more sessions ([Unused sessions](#unused-sessions)). a `db prune --yes` that drops or trims anything empties it; losing a row only makes the next cleanup run in full |
| `sc_coverage` | (org_id, source, source_tenant, region, event_class, from_ts, to_ts, status) | which streams were read for which span; not partitioned |
| `sc_dropped_writes` | (org_id, source, source_tenant, source_event_id) | write records that produced no timeline row (a failed call, a record without a `readOnly` flag, an AWS service event, a call no row could be built from), one per event with its call name, reason and time, so the classic Unexplained page can show them beside its headline ([ADR-0012](adr/0012-show-writes-that-made-no-change.md)). Indexes (org_id, event_source, event_name) and (org_id, occurred_at). Not partitioned |
| `sc_raw_records` | (org_id, source, source_tenant, source_event_id) | the redacted summary (`summary` true) or full copy of the CloudTrail record of each event that has timeline rows, compressed in `record_z` (`record` holds records stored before compression), with where it was read (`raw_ref`) and its size, for the raw view (`GET /sec/change/events/{id}/raw`). Secrets are replaced before a record is stored. One per event; deleted with the event's last row ([ADR-0016](adr/0016-raw-cloudtrail-record-per-change.md), [ADR-0017](adr/0017-record-summary-and-pointer.md)). Indexes (org_id, source_event_id) and (org_id, occurred_at). Not partitioned |
| `schema_migrations` | id | the applied migration versions, owned by the migration tool ([goose](https://github.com/pressly/goose)) |

A re-delivered event is recognised by its key and a SHA-256 hash of the row without `observed_at`, `raw_ref` and `ingest_mode`, the same fields the JSONL store compares, so a re-delivery is counted as deduplicated and writes nothing. Two details differ from the JSONL store and change no result: `observed_at` is kept to the microsecond (Postgres `timestamptz`), and a text value with a NUL byte cannot be stored (Postgres rejects it, so the batch fails with the event named).

The SQL is in `internal/pgstore/migrations/` and is built into the binary. Files are named with goose's timestamp prefix (`YYYYMMDDHHMMSS_name.sql`), which is also the schema version, so migrations written on parallel branches never collide on a number.

## Two roles

Changing the schema and using it need different rights, so run them as different roles:

- **Migrate role** (for example `simplechange_migrate`): owns the tables and runs `simple-change db migrate`. It needs DDL rights in the schema SimpleChange uses.
- **Runtime role** (for example `simplechange_runtime`): what every other command connects as. It needs only `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the `sc_*` tables, `SELECT` on `schema_migrations` and on the two `DEFAULT` partitions, and `EXECUTE` on the function `sc_ensure_month` (see [Monthly partitions](#monthly-partitions)). It can create, alter, drop or truncate nothing.

No command other than `db migrate` changes the schema, and none migrates on start, so the runtime role never needs DDL. A test checks that the runtime role can read and write the tables, and that `CREATE TABLE`, `ALTER TABLE`, `DROP TABLE`, `CREATE INDEX`, `TRUNCATE`, creating or detaching a partition, writing to a `DEFAULT` partition, replacing `sc_ensure_month` and writes to `schema_migrations` all fail for it with `permission denied`.

One way to set them up, run once by an administrator:

```sql
CREATE ROLE simplechange_migrate LOGIN PASSWORD '<from your secret manager>';
CREATE ROLE simplechange_runtime LOGIN PASSWORD '<from your secret manager>';
CREATE DATABASE simplechange OWNER simplechange_migrate;
GRANT CONNECT ON DATABASE simplechange TO simplechange_runtime;
-- Postgres 14 and older let every role create tables in schema public;
-- take that away so the runtime role cannot (Postgres 15 already does).
\c simplechange
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
```

Then name the runtime role in the config file, so `db migrate` grants it the rights it needs on every table it creates:

```json
{"database": {"runtime_role": "simplechange_runtime"}}
```

and migrate as the migrate role:

```bash
SIMPLE_CHANGE_DATABASE_URL='postgres://simplechange_migrate@db.example.com/simplechange' simple-change db migrate
```

`db migrate` applies only the migrations the database lacks, each in its own transaction, so a re-run prints `schema is up to date` and changes nothing. Two runs at once are safe: they take a Postgres advisory lock and the second waits (up to `database.migrate_lock_timeout`). Without `database.runtime_role`, grant by hand after each migrate:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON sc_aws_accounts, sc_coverage, sc_dropped_writes, sc_ingest_cursors, sc_org_generation, sc_raw_records, sc_session_prune, sc_sessions, sc_timeline_rows TO simplechange_runtime;
GRANT SELECT, INSERT ON sc_session_strings TO simplechange_runtime;
GRANT SELECT ON schema_migrations, sc_sts_sessions, sc_timeline_rows_default, sc_sessions_default TO simplechange_runtime;
GRANT EXECUTE ON FUNCTION sc_ensure_month(date) TO simplechange_runtime;
```

## Monthly partitions

`sc_timeline_rows` and `sc_sessions` are partitioned by month (on the record's own `eventTime` and the session's issue time), so retention can drop a whole month at once. Postgres requires the partition column in every unique key, so both keys end with it; it is fixed for a given event, so deduplication is unchanged.

Creating a partition is DDL, which the runtime role does not have. The migration therefore adds one function, `sc_ensure_month(month date)`, owned by the migrate role and run with its rights (`SECURITY DEFINER`). It does one thing: given the first day of a month (anything else is refused), it creates that month's partition of both tables if it is missing (`sc_timeline_rows_YYYY_MM`, `sc_sessions_YYYY_MM`; `sc_sts_sessions_YYYY_MM` before migration `20261227030000`). Its `search_path` is pinned to `pg_catalog, public`, so no object a caller creates can be picked up in its place, and only roles granted `EXECUTE` may call it (it is revoked from `PUBLIC`). The tables therefore live in schema `public`.

Ingest calls it inside its write transaction, before the first row or session of a month the process has not seen yet, for any month, so a backfill of 2023 records gets 2023 partitions. A partition created by a batch that then fails is rolled back with it. Two organisations can reach a new month at once: the function takes a transaction-level advisory lock per month first, so the second waits for the first and then finds the partitions, instead of failing and rolling back its batch.

Each table also has a `DEFAULT` partition, which should stay empty. At the end of every Postgres ingest SimpleChange counts what it holds and records it as `store.default_partition_rows`, with a warning when it is not 0. A row there has a month with no partition, and a later `sc_ensure_month` for that month fails until the row is moved by hand.

Dropping old months (retention, below) is `DROP TABLE`, which is DDL too, so it runs as the migrate role.

## Writes

Ingest sends events to the store in batches (`--batch-size`, 5,000 by default), one transaction per batch. Each batch takes a transaction-level advisory lock on the organisation first, so there is one writer per organisation; reads the stored version and facts hash of its events; skips events a newer rule set wrote; upserts rows whose facts changed (`ON CONFLICT ... DO UPDATE ... WHERE facts_hash IS DISTINCT FROM`); deletes the event rows the new set no longer has; stores the sessions; bumps the generation if the batch changed anything (a re-delivery of stored rows and sessions bumps nothing, so `serve` keeps its cached pages); and commits. A batch is all-or-nothing, and the error names the event that failed. A transaction that hits a serialization failure or a deadlock is run again, up to 3 times (`store.tx_retries`). Batches committed before a failure stay: a rerun deduplicates them, and coverage is claimed only for inputs read in full.

There are no down migrations: undoing a migration drops data, and SimpleChange ships no command that destroys data without approval.

Every command that opens the database (`db migrate`, `db prune`, `db import`, `timeline ingest`, `show`, `export`, `attribute`, `find`, `raw`, `serve` and store-mode `backfill`) tunes its connection with the `database` keys of the [config file](config.md) named by `--config`. Each run's telemetry line records `store.backend`, the migrations applied and the schema version, and for timeline commands the write batches and their latency, entity reads and their latency, transaction retries, partitions ensured, rows in the `DEFAULT` partitions and the run's peak memory ([telemetry.md](telemetry.md)).

## Retention

`simple-change db prune` keeps `retention.months` whole months of history (default 13; 0 turns retention off; `--months` overrides it for one run), counted back from the current month in UTC: 13 on 2026-12-19 keeps everything from 2025-11-01. It is meant for a nightly schedule. It prints what it would drop and changes nothing unless given `--yes`, since destructive actions need approval:

```bash
SIMPLE_CHANGE_DATABASE_URL=postgres://simplechange_migrate@db.example.com/simplechange simple-change db prune        # dry run
SIMPLE_CHANGE_DATABASE_URL=postgres://simplechange_migrate@db.example.com/simplechange simple-change db prune --yes  # drop
```

- **Whole months.** It drops the monthly partitions of `sc_timeline_rows` that end on or before the window start (`DROP TABLE`, instant, nothing left for vacuum). Rows are never deleted one by one, and the `DEFAULT` partitions are never dropped: only tables named as `sc_ensure_month` names them, with a monthly bound, are candidates.
- **Sessions lag one month.** A session issued on the last day of a month can sign calls early in the next, so a month of `sc_sessions` is dropped only together with the row month after it.
- **Dropped writes go by time.** Rows of `sc_dropped_writes` that occurred before the window start are deleted in the same transaction; the table is small (one row per dropped event), so it is not partitioned.
- **Raw records go with their rows.** Rows of `sc_raw_records` whose event occurred before the window start, the events of the dropped row months, are deleted in the same transaction.
- **Coverage is merged and trimmed.** Intervals that end before the window start are deleted; a backfilled interval that crosses it is cut there, its tail kept; backfilled intervals of one stream that overlap or meet within a second are merged. A resource created in a dropped month then reads as existing before the log, never as created on a later date. Other statuses that cross the start are kept as they are: they claim no coverage, and the trail-stop check reads their end points.
- **Every organisation.** A monthly partition holds every organisation's rows of that month, so the window applies to the whole database. A window per organisation would need partitions per organisation.
- **One transaction.** With `--yes` it takes every organisation's writer lock first, in the order ingest takes them (so it waits for a running ingest and cannot deadlock with it; `database.migrate_lock_timeout` bounds the wait for table locks), drops, rewrites the changed coverage, bumps every organisation's generation so `serve` rebuilds its pages, and commits. A failure changes nothing.
- **The migrate role.** `DROP TABLE` is DDL and the partitions belong to the migrate role, so `--yes` as the runtime role is refused with a hint to use the migrate role, and nothing changes. The dry run only reads and works as either role.

A later write to a dropped month creates its partition again. A process that ran while its month was dropped (a long `serve` or ingest) still believes that month exists and would write the row to the `DEFAULT` partition, which `store.default_partition_rows` reports; ingest does not normally write months older than the window.

### Unused sessions

Apart from `db prune`, every `timeline ingest` and store-mode `backfill` that finishes deletes, for its organisation, the rows of `sc_sessions` that no stored change can use and that expired more than `--session-grace` (default 24h, config `retention.session_grace`) before the organisation's newest event. It first checks, on the `(org_id, issued_at)` index, whether any session was issued and expired that long before; if none was it returns at once. It then runs its full pass only once the organisation has gained a quarter as many sessions as the last full pass kept (recorded in `sc_session_prune`), so a store fed every hour pays for a full pass a few times a day, not every hour, and also waits until a tenth of the organisation's sessions can be deleted (`retention.session_prune_min_expired`; the sessions issued before the cutoff, counted on the same index, less the old sessions the last full pass kept, recorded in `sc_session_prune.kept_old` by migration `20261230010000_session_prune_kept_old.sql`). The full pass reads in one read-only transaction that takes no lock, then deletes in transactions of at most 2,000 sessions each under the organisation's writer lock, as the runtime role; each checks first that no batch wrote to the organisation since the reads (its generation is unchanged), stops if one did, and bumps the generation when it deleted anything. The migration `20261227051500_session_prune_state.sql` adds the `(org_id, issued_at)` index on `sc_sessions`, an `(org_id, occurred_at)` index on `sc_timeline_rows` for the newest event, and `sc_session_prune`; building the indexes holds writes to those tables while `db migrate` runs. **Upgrade note:** on a large database plan `db migrate` for a quiet moment, with no ingest or backfill running: each index is built over every month of its table in one statement, and ingest and backfill writes wait until it finishes (reads go on). The build time was not measured; it grows with the number of stored sessions and changes. A `db prune --yes` that drops or trims anything empties `sc_session_prune`, so the next ingest after it runs a full session prune. Which sessions are kept, and why, is in [ADR-0015](adr/0015-prune-unused-sessions.md); the counts are in telemetry under `store.session_prune`. The sessions are derived from the trail, so reading the same files again restores them.

Without a database URL, `db prune` applies the same retention to the default SQLite store ([docs/sqlite.md](sqlite.md#retention)); with `--db jsonl`, to the JSONL snapshot at `--state` (same window, same session lag, same coverage trim), under the state lock.

The run's telemetry line has a `prune` object: whether it applied, the window, row and session months dropped, rows, sessions, dropped writes and raw records removed, coverage intervals before and after with how many were merged, cut and dropped, and its duration ([telemetry.md](telemetry.md)).

## Running the integration tests

The Postgres tests need a server they may create databases and roles on. Point `SIMPLE_CHANGE_TEST_DATABASE_URL` at a throwaway server, as a role with `CREATEDB` and `CREATEROLE` (a superuser of a local test server is simplest):

```bash
docker run -d --rm --name sc-test-pg -e POSTGRES_PASSWORD=<local password> -p 127.0.0.1:55432:5432 postgres:15
export SIMPLE_CHANGE_TEST_DATABASE_URL='postgres://postgres:<local password>@127.0.0.1:55432/postgres?sslmode=disable'
go test -p 1 -race -cover ./...
docker stop sc-test-pg
```

Each run creates its own roles and one database per test, with random names, and drops them when it ends. Without the variable those tests are skipped, so `go test ./...` passes with no database. CI runs them against a Postgres service container.
