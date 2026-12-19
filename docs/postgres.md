# Postgres store

SimpleChange can keep its state in Postgres ([ADR-0005](adr/0005-postgres-store.md)). This first step adds the tables for connected AWS accounts, per-stream ingest cursors and the per-organisation store generation, and the command that creates them. The timeline itself still lives in the JSONL snapshot (`.simple-change/timeline.jsonl`); it moves to Postgres in a later change. Postgres 15 or later is expected.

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
| `sc_org_generation` | (org_id) | a counter every committed write batch bumps, so a reader can tell whether its cached view is stale |
| `schema_migrations` | id | the applied migration versions, owned by the migration tool ([goose](https://github.com/pressly/goose)) |

The SQL is in `internal/pgstore/migrations/` and is built into the binary. Files are named with goose's timestamp prefix (`YYYYMMDDHHMMSS_name.sql`), which is also the schema version, so migrations written on parallel branches never collide on a number.

## Two roles

Changing the schema and using it need different rights, so run them as different roles:

- **Migrate role** (for example `simplechange_migrate`): owns the tables and runs `simple-change db migrate`. It needs DDL rights in the schema SimpleChange uses.
- **Runtime role** (for example `simplechange_runtime`): what every other command connects as. It needs only `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the `sc_*` tables and `SELECT` on `schema_migrations`. It can create, alter, drop or truncate nothing.

No command other than `db migrate` changes the schema, and none migrates on start, so the runtime role never needs DDL. A test checks that the runtime role can read and write the tables, and that `CREATE TABLE`, `ALTER TABLE`, `DROP TABLE`, `CREATE INDEX`, `TRUNCATE` and writes to `schema_migrations` all fail for it with `permission denied`.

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
GRANT SELECT, INSERT, UPDATE, DELETE ON sc_aws_accounts, sc_ingest_cursors, sc_org_generation TO simplechange_runtime;
GRANT SELECT ON schema_migrations TO simplechange_runtime;
```

There are no down migrations: undoing a migration drops data, and SimpleChange ships no command that destroys data without approval.

The connection is tuned with the `database` keys of the [config file](config.md). Each run's telemetry line records `store.backend`, the migrations applied and the schema version ([telemetry.md](telemetry.md)).

## Running the integration tests

The Postgres tests need a server they may create databases and roles on. Point `SIMPLE_CHANGE_TEST_DATABASE_URL` at a throwaway server, as a role with `CREATEDB` and `CREATEROLE` (a superuser of a local test server is simplest):

```bash
docker run -d --rm --name sc-test-pg -e POSTGRES_PASSWORD=<local password> -p 127.0.0.1:55432:5432 postgres:15
export SIMPLE_CHANGE_TEST_DATABASE_URL='postgres://postgres:<local password>@127.0.0.1:55432/postgres?sslmode=disable'
go test -p 1 -race -cover ./...
docker stop sc-test-pg
```

Each run creates its own roles and one database per test, with random names, and drops them when it ends. Without the variable those tests are skipped, so `go test ./...` passes with no database. CI runs them against a Postgres service container.
