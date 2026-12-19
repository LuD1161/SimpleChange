# ADR-0006 (SimpleChange): read and store through adapters; SQLite is the default store

## Status

accepted (2026-12-19). This repo's copy of the platform decision, [ADR-0006 in the SimpleSecurity hub](https://github.com/SimplifiedSecurity/SimpleSecurity/blob/main/docs/adr/0006-simplechange-adapters-sqlite-default.md); this file records what SimpleChange builds and the dependencies it adds. It supersedes one part of [ADR-0005](0005-postgres-store.md): the choice of default store. ADR-0005 stays the design of the Postgres adapter.

## Context

Ingest reads files and stdin, and keeps one JSONL snapshot loaded whole into memory. [ADR-0005](0005-postgres-store.md) measured that at about 41 MB per million events and fixed it with Postgres, but only for users who run a Postgres server. Customers also keep their logs in more places than files, and wiring each one into ingest by hand does not scale.

SQLite fits the default better: it runs inside the binary with no server, it pages data from disk, and it has one writer per database file, which matches ADR-0005's one writer per organisation.

## Options

- **(a) Keep ADR-0005 as is.** Postgres when a URL is set, JSONL otherwise. Nothing to build. Memory still grows with history for anyone without Postgres.
- **(b) Adapters on both sides, SQLite as the default store.** One source interface, one store interface. SQLite by default, Postgres when configured, ClickHouse later behind the same interface. Cost: several backends must give identical results.
- **(c) Embed one database only.** SQLite alone has no shared database for a hosted deployment; Postgres alone makes a trial user run a server first.

## Decision

Option (b).

- **Source adapters** yield raw records with a resumable position. File, directory and stdin come first; S3, SQS, Kafka and CloudTrail `LookupEvents` follow. A position is saved in the same transaction as the batch read up to it, or the message is acknowledged only after its batch commits.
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
- T021 is the Postgres adapter's first part. T025 continues on Postgres behind the store interface. T022 becomes the `LookupEvents` source adapter. T105 lands in the interface as above.
- Nothing here is built yet. It is the workstream after M1.
- **Revisit when** SQLite ingest at 10M events is clearly slower than JSONL on the same machine, when its peak memory grows with history, or when a deployment needs several ingest hosts writing one store (use Postgres).
