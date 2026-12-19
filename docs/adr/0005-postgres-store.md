# ADR-0005 (SimpleChange): keep state in Postgres, behind the existing store interface

## Status

accepted (2026-12-19). This repo's copy of the platform decision; this file records what SimpleChange builds and the dependencies it adds.

## Context

SimpleChange keeps all of its state in memory and saves it as one JSONL snapshot. That fits a trial on a laptop, but connected accounts need more: a read-only role and regions per AWS account, a resumable cursor per account, region and event class, ingest memory that does not grow with history, and idempotent re-ingest without loading everything. Ingest memory today is about 41 MB per million events, almost all of it STS sessions (610 MB peak at 10M events, 2,238 MB at 50M, from the scale test's per-run `peak_mb`).

## Options

- **Keep JSONL only.** Nothing to run, but memory stays proportional to history, every run rewrites the file, and per-account cursors do not fit the format.
- **Embedded SQLite.** One file and real indexes, but one writer at a time, and either a slower pure-Go driver or cgo, which breaks the single static binary. The hosted product would still need a server database.
- **Postgres.** Already part of the platform's `change-lite` profile (the binary, Postgres and one page). Unique keys give idempotent upserts, transactions give all-or-nothing batches. Costs: a server to run past the trial, a migration tool, and a CI job with a database.
- **ClickHouse.** Cheapest for years of CloudTrail, but significant new infrastructure that is not approved, and its eventual deduplication complicates exact counts. More than this milestone needs.

## Decision

Postgres, used whenever a database URL is configured (`SIMPLE_CHANGE_DATABASE_URL`, or `--db`); the JSONL snapshot stays the no-database path for trials, tests and pipes. Every table and key leads with `org_id`. The schema is changed only by `simple-change db migrate`, run as a migrate role with DDL rights; every other command runs as a runtime role with DML on the `sc_*` tables only, and nothing migrates on start. The URL is never logged or written to telemetry, and its password is redacted from errors. Setup: [docs/postgres.md](../postgres.md).

The first change adds the accounts, cursors and generation tables (`internal/pgstore`). The second adds the timeline rows, coverage and STS sessions behind the `store.Store` interface, with monthly partitions created through one `SECURITY DEFINER` function so the runtime role keeps no DDL, and a `ReplaceEvents` batch method (one transaction per batch). The retention window follows.

## Dependencies

- **pgx v5** (`github.com/jackc/pgx/v5`, MIT): the Postgres driver and connection pool, with batched inserts and `COPY` for the timeline. It brings `jackc/pgpassfile`, `jackc/pgservicefile` and `jackc/puddle/v2` (MIT) and `golang.org/x/sync` and `golang.org/x/text` (BSD-3-Clause).
- **goose v3** (`github.com/pressly/goose/v3`, MIT): plain SQL migrations embedded in the binary (`embed.FS`), applied as a library with a Postgres advisory lock so two runs cannot race. It brings `mfridman/interpolate` and `go.uber.org/multierr` (MIT). golang-migrate (MIT) was the close alternative; goose needs less setup to run from an embedded filesystem. A TypeScript tool such as Drizzle would need a Node runtime next to a Go binary.

All are compatible with this repo's Apache 2.0 licence. The `simple-change` binary grows from 28,365,065 to 35,033,362 bytes (linux/amd64, `go build -trimpath ./cmd/simple-change`, go1.27.4).

## Consequences

- `change-lite` becomes the binary plus Postgres; trials and CI pipes keep working with no database.
- CI gains a Postgres service container so the integration tests run there; without `SIMPLE_CHANGE_TEST_DATABASE_URL` they skip, so `go test ./...` still passes with no database.
- Two backends must give identical results once the timeline moves; the store tests will run against both.
- Revisit when one organisation passes about 50M timeline rows, or a ClickHouse store is approved.
