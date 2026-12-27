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
- Postgres follows in a second step, below ([Postgres](#postgres)). The two stores keep giving the same answers (the shared store tests run against both).

## Evidence

- `TestDatabaseSizeBudget`: 595 bytes per session before, 279 after (`sessionBudget` lowered from 620 to 300).
- `simple-events generate --seed 1 --sources aws=1 -n 300000 --scenarios all`, ingested by SimpleChange: `timeline attribute` output is byte-identical (433 events, sha256 `0ab661e7f29bb4dc…`) for a fresh database on this change, a database built by the previous commit and then migrated, and the previous commit on its own database. The previous binary also reads a migrated file correctly, through the view.
- Multi-run loading: the same input split into five files (`split -n l/5`), each ingested as its own run, newest file first and in shuffled order (3rd, 1st, 5th, 2nd, 4th), gives the same `attribute` hash as one in-order run, on this change and on the previous commit.
- Ingest wall time for that input, three alternating runs per build, `GOMAXPROCS=2`, on a shared machine with a load average of 17–20: previous commit median 18.6 s (11.6–20.5 s), this change median 7.2 s (7.2–10.8 s). The load makes the spread wide; the numbers show no slowdown, and should not be read as a speed-up. The SQLite file after ingest: 1.55 MB before, 1.25 MB after.

## Consequences

- Strings are never removed from `sc_session_strings`. They are bounded by the number of roles, accounts, providers and non-chained callers, not by the number of sessions.
- Follow-up: shorter keys in the access-key index.
- The session prune over this layout (an early check on the issue-time index, a growth gate, reads outside the write lock, short delete batches) is recorded with the prune itself: [ADR-0015, Cost on a long-lived database](0015-prune-unused-sessions.md#cost-on-a-long-lived-database).

## Postgres

Added 2026-12-27. The Postgres store takes the same layout (migration `20261227030000_session_strings.sql`, writer `internal/pgstore/sessiondict.go`), with these differences:

- **One dictionary per organisation.** Every Postgres table and key leads with `org_id` (ADR-0005), so `sc_session_strings` is keyed `(org_id, id)` and `(org_id, value)`, and `sc_sessions` keeps `org_id` as text. A string two organisations share is stored once for each.
- **No rows for the fixed values.** Id 0 is the empty string, and the seven session kinds attribution knows have fixed negative ids (`-2` is `web_identity`, which the roles index is partial on); neither has a row. Any other kind is a string.
- **Event ids** are one `bytea` column: the 16 bytes of a canonical lowercase UUID, else the id's UTF-8 bytes, with a zero byte added when that is 16 bytes long. Text never holds a zero byte, so the length tells the two apart, and the view prints every id back exactly (uppercase, mixed case and other ids included). Postgres' `uuid` type was not used because it lowercases.
- **Callers** are kept in `jsonb`'s text form, by the migration and by the writer (`$n::jsonb::text`), so one caller is one string, and re-delivering a session stored before the upgrade changes nothing (no generation bump).
- **The view decodes with scalar subqueries, and hot paths read `sc_sessions`.** Each string in `sc_sts_sessions` is a subquery on the dictionary's primary key, evaluated only for the columns a query reads. A first version joined the dictionary six times; with no statistics on a new monthly partition, the planner chose nested loops that scanned the dictionary once per session, and the session prune of 60,000 sessions took 1.6 s instead of 0.4 s. The prune now groups recent sessions and finds each role's newest session on the stored ids, decoding once per group, and `SessionRoles` takes the distinct ids before decoding. Lookups by access key or session ARN filter on stored columns, so only the rows they return are decoded.
- **Lookups go through the stored form.** A lookup by session ARN splits the ARN and matches the prefix's id and the tail, so the partial `(org_id, arn_prefix, arn_tail, issued_at)` index serves it; a prefix the dictionary lacks matches nothing. The session prune deletes from `sc_sessions` by tenant id and event key.
- **Partitions.** `sc_sessions` is partitioned by month like the table it replaces; the migration creates the same months, and `sc_ensure_month` now creates `sc_sessions_YYYY_MM`. `db prune` drops those.
- **Concurrent writers.** A batch reads the ids of the strings its cache lacks, adds the missing ones (`INSERT ... ON CONFLICT DO NOTHING`, sorted) and reads them again, in its transaction. The organisation's writer lock already serialises writers of one organisation; without it, a second writer waits on the first's uncommitted row and then reads the committed id (`TestResolveStringsRace`, both commit and rollback). Ids join the per-process cache after the commit. New telemetry: `store.session_strings_added`.
- **Grants.** The runtime role gets DML on `sc_sessions`, only `SELECT, INSERT` on `sc_session_strings` (ids never change once committed, and nothing deletes strings), and `SELECT` on the `sc_sts_sessions` view (`db migrate` now grants `SELECT` on `sc_*` views). Inserting into the identity column needs no sequence grant.
- **Upgrade.** The migration first takes `LOCK TABLE sc_sts_sessions IN EXCLUSIVE MODE`, so a session written by a process still running the previous version waits for the upgrade instead of landing between the copy and the drop and being lost (`TestSessionStringsUpgradeWaitsForWriters` fails without the lock). Reads go on.
- No foreign keys from `sc_sessions` to the dictionary: ids 0 and the fixed kinds have no row, and the checks would cost every insert.

Evidence, Postgres 15 in Docker (`-c fsync=off`), `GOMAXPROCS=3`, the same input as above (`simple-events generate --seed 1 --sources aws=1 -n 300000 --scenarios all`, 10,247 STS sessions), the previous commit (`9ba8892`) against this change; scripts and raw output were kept outside the repository:

- **Size.** `pg_total_relation_size` summed over every partition of the session table and its indexes, plus `sc_session_strings`, after `VACUUM ANALYZE`, with every session kept (`--session-grace 100000h`): 8,134,656 bytes before, 4,358,144 after. Less the same relations empty (81,920 and 106,496 bytes): 786 bytes per session before, 415 after. A database built by the previous commit and then migrated: 350 bytes per session (the upgrade writes the rows packed). The migration took 0.2 s.
- **Attribution.** `timeline attribute` output is byte-identical (433 events, sha256 `0ab661e7f29bb4dc…`, the same as on SQLite) for: the previous commit; a fresh database on this change; a database built by the previous commit and migrated, with the default grace and with every session kept; and the input split into five files (`split -n l/5`), each ingested as its own run, newest file first and shuffled (3rd, 1st, 5th, 2nd, 4th).
- **Ingest time**, the whole input, default grace, three alternating runs per build: previous commit median 2.90 s (2.89–3.50 s), this change median 2.86 s (2.83–2.86 s). No slowdown.
- **Session prune**, `go test -run '^$' -bench PruneSessions60k -benchtime 3x ./internal/pgstore/` (60,000 sessions over three days from 50 roles, one in ten used by a change, grace 24h; the benchmark file copied onto the previous commit), three alternating rounds: previous commit median 0.42 s (0.41–0.42 s), this change median 0.25 s (0.24–0.30 s). With the joined view it was 1.57 s.
- Tests: `TestSessionStringsUpgrade` (old-schema rows of every edge case, migrated, compared through the view, against the Go writer's encoding, and re-delivered), `TestSessionStringsUpgradeWaitsForWriters`, `TestEncodingRules`, `TestSessionStringsConcurrentWriters` (six writers, two organisations, every string shared), `TestResolveStringsRace`, `TestCallerStringIsJSONBText`.
