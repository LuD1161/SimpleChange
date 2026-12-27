# ADR-0020 (SimpleChange): store repeated session strings once in the SQLite store

## Status

accepted (2026-12-27).

## Context

On a busy account, STS sessions are the largest part of the SQLite store: every service and scheduler assumes roles all day, and ADR-0015 keeps every session for 24 hours after it expires, because a late or out-of-order record may still need it. A session took 595 bytes on the synthetic budget test (`TestDatabaseSizeBudget`), indexes included, after `ec964c1` stopped storing the session name twice. Most of those bytes repeat from session to session: the organisation, the account, the kind, the role ARN, the session ARN up to the session name, the identity provider, and the caller of a service's `AssumeRole`. The event id, a UUID, took 36 bytes in the table and again in the primary key index, and the session ARN took 80 bytes in the table and again in its index.

## Options

1. **Keep the schema; compress the row.** SQLite has no column compression, and compressing in Go would make every indexed lookup decode.
2. **A dictionary of repeated strings, referenced by integer id** (chosen).
3. **Keep only a stub for sessions no change uses yet** (full detail only for sessions a change references). Attribution can reach any session inside the grace window, by access key, by session ARN or as the parent of a chained role, including from a record that arrives later and out of order. A stub that still answers all of those joins byte-identically holds every field attribution reads, so it saves little; sessions outside the window that nothing uses are already deleted (ADR-0015). Not done.

## Decision

- `sc_session_strings (id, value UNIQUE)` holds each repeated string once. Ids never change once committed, so the store caches them; an id a transaction adds is cached only after the commit.
- `sc_sessions` holds the rows with integer ids for the organisation, account, kind, role ARN, session ARN prefix and provider. The session ARN is split at its last slash: the prefix (shared by every session of the role) is an id, the session name stays in the row. A caller that carries an access key (a chained session) is unique to its session and stays inline as text; any other caller is an id. An event id in the canonical lowercase UUID form is stored as its 16 bytes; any other id as text.
- The kinds have fixed ids, so the roles index stays partial on `web_identity`.
- `sc_sts_sessions` becomes a view that decodes the old columns, so every read, and anyone querying the file with `sqlite3`, sees exactly the values stored before. Writes go to `sc_sessions`.
- The migration converts an existing file in place with the same encoding rules as the Go writer (`internal/sqlitestore/sessiondict.go`); `TestSessionStringsUpgrade` and `TestEncodingMatchesMigration` check the two agree on the edge cases (UUIDs not in canonical lowercase form, ARNs with no slash or ending in one, empty ARNs, chained and service callers).
- The upgrade writes the new table before it drops the old one, so it needs free disk space of about twice the session data while it runs. `db migrate` runs `PRAGMA incremental_vacuum` after the migrations, so the file shrinks at once.
- Postgres is unchanged in this step: its schema is partitioned by month and has its own size profile. The two stores keep giving the same answers (the shared store tests run against both).

## Evidence

- `TestDatabaseSizeBudget`: 595 bytes per session before, 279 after (`sessionBudget` lowered from 620 to 300).
- `simple-events generate --seed 1 --sources aws=1 -n 300000 --scenarios all`, ingested by SimpleChange: `timeline attribute` output is byte-identical (433 events, sha256 `0ab661e7f29bb4dc…`) for a fresh database on this change, a database built by the previous commit and then migrated, and the previous commit on its own database. The previous binary also reads a migrated file correctly, through the view.
- Multi-run loading: the same input split into five files (`split -n l/5`), each ingested as its own run, newest file first and in shuffled order (3rd, 1st, 5th, 2nd, 4th), gives the same `attribute` hash as one in-order run, on this change and on the previous commit.
- Ingest wall time for that input, three alternating runs per build, `GOMAXPROCS=2`, on a shared machine with a load average of 17–20: previous commit median 18.6 s (11.6–20.5 s), this change median 7.2 s (7.2–10.8 s). The load makes the spread wide; the numbers show no slowdown, and should not be read as a speed-up. The SQLite file after ingest: 1.55 MB before, 1.25 MB after.

## Consequences

- Strings are never removed from `sc_session_strings`. They are bounded by the number of roles, accounts, providers and non-chained callers, not by the number of sessions.
- Follow-ups: the same layout for Postgres; shorter keys in the access-key index.
