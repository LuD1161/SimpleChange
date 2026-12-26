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
- **Step 2, the SQLite adapter:** next.
