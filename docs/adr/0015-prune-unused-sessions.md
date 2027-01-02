# ADR-0015 (SimpleChange): prune STS sessions no stored change can use, and a size limit for the JSONL store

## Status

proposed (2026-12-24).

## Context

Attribution joins a change to the STS call that issued its credentials
(`AssumeRole`, `AssumeRoleWithSAML`, `AssumeRoleWithWebIdentity`,
`GetSessionToken`, `GetFederationToken`) by access key, and since
ADR-0013 by exact session ARN. It also joins an IAM Identity Center session
to the management account's `Federate` or `GetRoleCredentials`
(ADR-0009). Both stores, the JSONL snapshot and Postgres, therefore keep
every STS call they read as a session.

Most STS calls never sign a write. Services, schedulers and CI assume roles
all day just to read. In the synthetic week measured below (350,000
`AssumeRole` calls, 28 changes, 3 of them signed by those sessions), the
sessions are nearly all of a 162 MB state file. The store grew with read-only
traffic, not with changes.

The JSONL store also has a cost of its own: an ingest loads the whole file
and writes it back, so adding a handful of records costs time and memory in
proportion to everything stored.

## Decision

### Which sessions are kept

At the end of every `timeline ingest` and store-mode `backfill` that
finishes, for the run's org, a session is kept when any of these holds; every
other session is deleted:

1. **Referenced.** A stored change's actor names it: by the access key that
   signed the change, by the Identity Center sign-in key the SSO join looks
   up (`timeline.SSOSignInKeyOf`, the same function attribution uses), or by
   the exact session ARN. Every session of a referenced ARN is kept, not only
   one, so ADR-0013's ambiguity check (more than one session with that ARN)
   gives the same answer after the prune.
2. **Up the chain.** It issued a kept session (its key, sign-in key or ARN
   is a kept session's caller), directly or further up a role chain.
3. **Recent.** It expired less than the grace window before the newest event
   the store holds for the org (the newest change time or session issue
   time, not the clock). A session with no recorded expiry is taken to expire
   36 hours after issue, the longest any STS credential lives
   (`GetSessionToken` and `GetFederationToken` for an IAM user), so a missing
   expiry never shortens its life. The grace is `--session-grace` on both
   commands, else `retention.session_grace` in the config file, default 24h.
4. **Role marker.** It is the newest session of a (kind, role, identity
   provider) that no session kept by rules 1 to 3 names. Attribution lists
   the roles assumed through an OIDC provider to recognise CI roles; this rule
   keeps that list identical.

The rules are evaluated by one planner, `store.PlanSessionPrune`, that both
stores call, so the stores keep the same sessions and report the same counts
(the shared store suite checks this).

### Out-of-order ingest

A change and its `AssumeRole` can arrive in either order:

- **Session first** (a forward ingest, or a backfill that reads the older
  file first): the session is recent until the newest event is more than the
  grace past its expiry. A change that arrives within that window joins it,
  and from then on rule 1 keeps it.
- **Change first** (a trail backfill reads newest day first): the change is
  stored, then the session arrives, possibly days older than the newest
  event. Rule 1 keeps it at the end of that run, because the change already
  references it.

What is lost: a change whose record arrives more than the grace after its
session expired, when nothing else references that session, finds no
session. It is then unattributed with its caller ARN shown, as when the
`AssumeRole` was never read; it never gets another actor. CloudTrail
delivers within minutes, so the 24h default covers normal delivery; a user
who ingests out of order by more (several trails read in separate runs
days apart) raises `--session-grace`.

### Cost

The prune runs once per run, never per record.

- **Memory:** one pass over the org's rows and sessions, in the process.
- **Postgres:** (as first built; see the next section for how it reads and
  deletes now) one transaction under the org's write lock. It reads the
  distinct actor references of the org's rows (proportional to stored
  changes, which are the small side), groups the recent sessions in SQL,
  and reads whole only the old sessions the planner could keep: those
  reachable from the references by access key or session ARN, following
  callers (index lookups), and the newest old session of each role. The
  planner decides on that subset, and one `DELETE` removes every other old
  session on the server, so the sessions being deleted are never sent to the
  client. A first version read every old session into the process; on the
  synthetic week in Postgres that prune took 1,170 s, almost all of it
  moving about 300,000 rows to the client.

Postgres prune timings, same machine, Postgres 15 in a local container,
350,000 synthetic sessions inserted by one
`INSERT ... SELECT ... FROM generate_series(0, 349999)` (account
111111111111, one every 1.728 s over 7 days, 1-hour expiry, 40 roles), then
one `timeline ingest` of one change: the first prune, deleting 297,916
sessions, 0.97 s; the next run, nothing to delete, 0.07 s. With 200,000
stored changes and the synthetic week, a run that adds 100 records spent
0.26 to 0.60 s in the prune (first version; the reference scan is unchanged).

### Cost on a long-lived database

Added 2026-12-27. The prune above runs at the end of every ingest and, before
it can tell whether anything is old, reads every stored change's actor and
groups every recent session. On a database that ingests every hour that work
grows with the database, and on a database younger than the grace it is all
for nothing: no session can be old yet. On a synthetic SQLite database of
5 million sessions issued over one day, the prune deleted nothing and took
25.7 s; with three days of changes stored, each hourly prune took 15
minutes, against 75 s with one day.

The prune now does, in order:

1. **An early check.** A session is old (rule 3 fails) when it was issued
   and expired more than the grace before the newest event. A session
   cannot expire before it was issued, so "issued before the cutoff" is a
   necessary condition, and the `(org, issued_at)` index answers
   `EXISTS (old session)` by reading at most the index range before the
   cutoff. If there is none, the prune returns (`skipped: nothing_expired`).
   The newest event comes from the same index and from the timeline rows'
   time index. On SQLite both indexes already existed; on Postgres the
   migration `20261227051500_session_prune_state.sql` adds
   `sc_sessions (org_id, issued_at)` and `sc_timeline_rows (org_id,
   occurred_at)`.
2. **A growth gate.** After the first day the early check almost always
   finds an old session, because rule 1 and 2 keep old sessions for good.
   So the full pass runs only once the organisation has gained a quarter as
   many sessions as the last full pass kept (`SessionPruneOptions.Growth`,
   0.25 from the CLI; `skipped: too_soon` otherwise). SQLite counts the
   sessions added by the rowid high-water mark recorded after the last
   pass's deletes; Postgres compares the organisation's session count with
   the count the last pass kept. Both are kept in a new table,
   `sc_session_prune`. SQLite's high-water mark is the table's, not the
   organisation's, so other organisations' sessions advance it too: that
   can only bring a full pass sooner, never later, and a per-organisation
   count would walk the organisation's index entries on every run.
   `db prune` deletes every `sc_session_prune` row (in its own transaction,
   after its own), because the sessions it deletes would skew the count:
   on Postgres a dropped month lowers it and would hold the gate shut far
   longer, and on SQLite deleting the highest rowids lowers the mark. Both
   stores also run the full pass when the count is below what the last
   pass left (a deletion they were not told about). The gate makes the
   cost per ingested hour follow what
   is new: a full pass costs about one grace window of sessions (what it
   keeps), and it runs once per a quarter of that window's worth of new
   sessions, so an hour costs about the same on a 1-day and on a 3-day
   database. A run that adds nothing is never charged a full pass.
3. **Reads outside the write lock.** The full pass reads, as before, the
   distinct references of the stored changes, the recent sessions grouped
   in SQL, and only the old sessions the planner could keep. SQLite reads
   outside any write transaction; Postgres reads in one `REPEATABLE READ
   READ ONLY` transaction, which takes no lock. The chained callers of
   recent sessions (stored inline, one per session) are no longer all sent
   to the process: only their access keys and session ARNs that some old
   session carries are, plus the few callers that carry an Identity Center
   sign-in, because the planner uses those seeds only to reach old
   sessions.
4. **Short delete batches.** The old sessions are deleted in issue-time
   order, about 2,000 per write transaction (SQLite by rowid, Postgres by
   issue-time slice and primary key, under the organisation's writer
   lock). Every transaction first checks that the organisation's generation
   is the one read before the reads. Every write batch that stores a change
   or a session bumps it, so an unchanged generation means nothing was
   stored since the plan was made, and every planned session is still
   unused; a changed generation stops the deletes (`interrupted`), and the
   next run plans again. A deleted session is always still old: the cutoff
   only moves forward. An interrupted pass records nothing for the gate,
   so the next run tries the full pass again and repeats its reads; a
   writer that commits during every pass can starve the cleanup. Each
   interruption is counted in `sc_session_prune.interrupted` (reset by a
   finished pass) and reported as `consecutive_interrupted`, so a count
   that keeps growing shows up in telemetry. Ingest runs write from one
   process and prune at their end, so this needs a second writer
   ingesting into the same organisation at the same time; deleting
   without the check would risk removing a session a just-stored change
   uses, so the check stays and the counter makes the cost visible.

**What "old" means.** Rule 3 used to read "expired less than the grace
before the newest event". It now also keeps a session issued less than the
grace before the newest event. The two differ only for a session whose
recorded expiry is earlier than its issue time, which a well-formed trail
never has; such a session is now kept one grace window longer. The
in-memory store (`store.SessionRecent`) and both SQL stores use the same
definition, and the shared store tests compare them.

**Correctness.** The rules and the planner are unchanged, so the sessions a
full pass keeps are the ones it kept before. The gate only postpones
deletes: a session kept by rule 1, 2 or 3 at any moment is never deleted
while it is, because every full pass applies all four rules to everything
stored. The shared store tests (Memory, JSONL, SQLite, Postgres) add: a
four-day steady state fed one hour at a time with the gate on, with role
chains, changes naming a session by ARN, an Identity Center sign-in and
late files (a day-old change arriving with its session and that session's
parent); every needed and every recent session must survive every hour,
and a final full pass must leave exactly what pruning in full every hour
leaves. A random-graph test (40 seeds, delete batches of 3) checks the SQL
stores against the in-memory store with chained callers, ARNs and sign-ins
in recent sessions. Others store a change, or only a session assumed with
an old session's key, between the reads and the deletes (before the first
delete transaction and between two) and check the prune stops before
deleting a session the write made needed. Another checks that a gated
prune after `db prune` runs its full pass. Failure-path tests check that
every step reports a failing read or write.

**Not chosen.**

- *Run on event time* (for example once per 24 hours of newest event): a
  backfill that reads newest day first never moves the newest event, so it
  would never prune, and sessions would pile up run after run.
- *Fully incremental* (look only at what is new or newly expired): rules 1
  and 2 need reverse lookups, from a session to the changes and the
  sessions that name it, that no index serves, and a session's status
  changes when a later change references it or a chain above it is kept.
  An exact incremental prune would need a reference index written on the
  ingest path; the gate gives the same steady-state cost without it.
- *One long transaction* (as before): it held the writer lock for the
  whole prune, so a concurrent ingest waited minutes.

**Measurements.** The harness is `TestPruneScale` in
`internal/sqlitestore/sessionprune_scale_test.go` and
`internal/pgstore/sessionprune_scale_test.go`, skipped unless its variable
is set. It builds the database with bulk SQL (synthetic: account
111111111111, 300 roles, one session in five chained from another, one in
fifty used by ten changes), then times the prune at the end of an ingest:

- `nothing-expired`: one day of sessions, so nothing can be deleted.
- `steady-1day`: the window a database holds after hourly prunes (26 hours of
  sessions) and one day of changes, then the next hour added and pruned
  again: what every hourly ingest pays.
- `steady-3day`: the same, plus two earlier days of changes and the sessions
  they use.

"Before" is origin/main `12ca9a3` with the same harness files. Every run
went one after another on one machine (AMD Ryzen 7 8845HS, 16 threads,
28 GB, Linux 6.1, go1.27.4, `GOMAXPROCS=4`), SQLite files on an NVMe disk,
Postgres 15 in Docker (`-c fsync=off`). Commands:

```
SIMPLE_CHANGE_PRUNE_SCALE=5000000,1000000 SIMPLE_CHANGE_PRUNE_SCALE_DIR=<dir> \
  [SIMPLE_CHANGE_PRUNE_SCALE_GROWTH=0.25] go test -run 'TestPruneScale$' -v -timeout 6h ./internal/sqlitestore/
SIMPLE_CHANGE_TEST_DATABASE_URL=<url> SIMPLE_CHANGE_PRUNE_SCALE_PG=500000,100000 \
  [SIMPLE_CHANGE_PRUNE_SCALE_GROWTH=0.25] go test -run 'TestPruneScale$' -v -timeout 6h ./internal/pgstore/
```

SQLite, 5 million sessions a day, 1 million changes a day (prune time, and
for "after" the split into reads and deletes):

| Scenario | Stored | Before | After, full pass | After, gated (0.25) |
|---|---|---:|---:|---:|
| nothing-expired | 5.0 M sessions, 1.0 M changes | 25.7 s | 0.003 s (skipped) | 0.003 s |
| steady-1day, first prune | 5.4 M, 1.1 M | 75.1 s | 26.7 s (reads 19.6 s, deletes 7.1 s in 101 transactions) | 25.9 s (full pass) |
| steady-1day, next hour | 5.5 M, 1.1 M | 84.4 s | 25.6 s | 0.0002 s (skipped) |
| steady-3day, first prune | 5.6 M, 3.1 M | 917.5 s | 35.5 s (29.3 s, 6.2 s) | 36.6 s (full pass) |
| steady-3day, next hour | 5.7 M, 3.1 M | 918.3 s | 37.1 s | 0.0003 s (skipped) |

Every pass deleted as many sessions before as after (173,772, then
160,429; which ones is what the random-graph and steady-state tests check).
Peak RSS of the harness process by the end of the scenario (one process
runs the scenarios in order, builds included): 1.99 GB before and 1.24 GB
after by the end of steady-1day, 2.31 GB and 1.66 GB by the end of
steady-3day.

With the gate, a full pass runs after about a quarter of a day's sessions,
so at this rate about every six hours: about 4.4 s per ingested hour on the
1-day database and 6.1 s on the 3-day one, against 84 s and 918 s before.
The 15 minutes before were mostly one query: the lookup of old sessions by
session ARN matched every old session against an automatic index on the
ARN prefix alone, comparing it with every ARN of its role; the list now
drives the join, one ARN-index lookup per ARN. The full pass still grows
with stored changes (it reads every change's distinct references): 26.7 s
with one day of changes, 35.5 s with three.

Postgres, 500,000 sessions a day, 100,000 changes a day:

| Scenario | Before | After, full pass | After, gated (0.25) |
|---|---:|---:|---:|
| nothing-expired | 1.92 s | 0.002 s (skipped) | |
| steady-1day, first prune | 3.81 s | 3.34 s (reads 3.27 s, deletes 0.07 s in 11 transactions) | 3.37 s |
| steady-1day, next hour | 2.41 s | 3.45 s | 0.055 s (skipped) |
| steady-3day, first prune | 2.88 s | 4.19 s | 4.82 s |
| steady-3day, next hour | 3.08 s | 3.59 s | 0.032 s (skipped) |

On Postgres a full pass costs about what it did (it was not the slow part
at this size), now without holding the organisation's writer lock for its
reads; the gains are the early check and the gate. The gate's check counts
the organisation's sessions, so it grows with them: 32 to 55 ms at half a
million.

### Few expired, memory and delete batches

Added 2026-12-30. Three costs remained on a large SQLite store fed every
hour, all measured on a synthetic database (below):

1. **A full pass that can delete almost nothing.** The growth gate counts
   sessions added, not sessions that can go: a store that gained many
   sessions in the last hours passes the gate while almost all of them are
   still recent, and the full pass reads every change's references and
   every recent session to delete a sliver. A second gate,
   `SessionPruneOptions.MinExpired` (config
   `retention.session_prune_min_expired`, default 0.1), skips the full pass
   (`skipped: few_expired`) until the sessions that could be deleted are at
   least that share of the organisation's sessions. They are estimated
   without reading a session: the sessions issued before the cutoff,
   counted on the `(org, issued_at)` index, less the old sessions the last
   full pass kept, recorded as `kept_old` in `sc_session_prune` (migration
   `20261230010000_session_prune_kept_old.sql` on both stores; 0 when
   unknown). A kept old session stays old and stays kept as long as the
   change that uses it is stored, so subtracting it is what keeps the
   estimate from growing with the database. The estimate counts sessions
   issued before the cutoff that have not expired yet, so it can only run
   the pass sooner; it can run it later only by the old sessions the last
   pass kept as their role's newest (rule 4, at most one per role) that a
   newer session has since replaced. Like the growth gate it only
   postpones deletes. Why a tenth: the reads cost about the same whatever
   the pass deletes, so a pass is worth running once it can delete a share
   of the table comparable to the share it reads to find out. 0 turns the
   gate off.
2. **Memory.** Peak RSS of a full pass was about 1.6 GB, two thirds of it
   outside the Go heap. `cache_size` is per connection, and ingest sets it
   to 256 MiB for its writes; the pass's reads are scans that read each
   page about once, yet they filled every connection they ran on to that
   size. The reads now run on one connection whose cache is set to 32 MiB
   for the reads and set back before the deletes. In the Go heap, every
   old session the planner could keep was held as a whole
   `timeline.Session` with its caller decoded; those are mostly the
   sessions stored changes use, which grow with the database. The SQLite
   pass now keeps only the rowids: everything reachable from the changes'
   and the recent sessions' references is kept (the planner's rules 1 and
   2 are that closure), so it counts each kept session as referenced or
   chain as it reads it, reads the callers already reduced in SQL to the
   fields `SessionRefs.AddActor` reads, and applies rule 4 to the one
   newest old session per role. The random-graph and steady-state tests
   check it against the in-memory store's planner. Postgres still hands
   whole sessions to `store.PlanSessionPrune` (its deletes need each kept
   session's key, not a rowid).
3. **Delete transactions.** Deleting a session removes entries from the
   access-key and ARN indexes at random pages, and every commit writes all
   the pages it dirtied to the WAL. SQLite now deletes up to 20,000
   sessions per transaction instead of 2,000 (Postgres keeps 2,000).

Measured with `TestPruneScaleFile`
(`internal/sqlitestore/sessionprune_file_test.go`): a copy of a database
built by `TestPruneScale`'s `backlog` scenario (a day and nine hours of
sessions, one day of changes) is pruned once, with ingest's 256 MiB cache
and a pool of 4 connections. The database: 7,533,000 sessions, 2,375,000
changes, 1,400,399 sessions deletable. Files on tmpfs, so the numbers are
CPU and SQLite, not disk; same machine as above, `GOMAXPROCS=16`, load
average 0.8 to 2.6 during the runs. Before is origin/main `4d2517d` with
the same harness files.

```
SIMPLE_CHANGE_PRUNE_SCALE=5400000,1000000 SIMPLE_CHANGE_PRUNE_SCALE_DIR=<dir> SIMPLE_CHANGE_PRUNE_SCALE_ONLY=backlog \
  SIMPLE_CHANGE_PRUNE_SCALE_BUILD_ONLY=1 SIMPLE_CHANGE_PRUNE_SCALE_KEEP=1 go test -run 'TestPruneScale$' -timeout 2h ./internal/sqlitestore/
SIMPLE_CHANGE_PRUNE_SCALE_FILE=<copy of backlog.db> [SIMPLE_CHANGE_PRUNE_SCALE_MIN_EXPIRED=0.1] \
  go test -run 'TestPruneScaleFile$' -timeout 2h ./internal/sqlitestore/
```

| Step | Pass | Reads | Deletes | Transactions | Peak RSS | Peak Go heap |
|---|---:|---:|---:|---:|---:|---:|
| Before | 62.8 s | 43.6 s | 19.2 s | 810 | 1,593 MB | 502 MB |
| Rowids only, no whole sessions | 57.2 s | 38.1 s | 19.1 s | 810 | 1,393 MB | 180 MB |
| Plus 32 MiB read cache | 58.1 s | 39.2 s | 18.9 s | 810 | 798 MB | 259 MB |
| Plus 20,000 per transaction | 56.5 s | 38.8 s | 17.1 s | 82 | 770 MB | 235 MB |
| Plus recent sessions grouped in Go (after) | 51.5 s | 33.8 s | 17.2 s | 82 | 757 MB | 185 MB |

Every run deleted the same 1,400,399 sessions; before, run again at the
end, took 61.2 s (42.2 s, 19.0 s) and 1,593 MB. With 64 MiB of cache for
the whole run the pass took 58.0 s, as with 256 MiB: the cache was not
buying time. Bytes the process wrote (`wchar`, WAL and temporary sort
files): 12.3 GB with 2,000 per transaction, 10.8 GB with 20,000; the
reads alone write 1.3 GB of sort files. The recent sessions (5.8 million) were grouped by role and caller with
`GROUP BY`, which SQLite does by sorting them all, for a few hundred
groups; they are now scanned once and grouped in a Go map, 13.2 s instead
of 18.1 s. After, the reads split into 7.6 s for the changes'
references, 13.2 s for the recent sessions and 13.0 s for the 470,885
old sessions the plan walks.

A second prune of the pruned file, with nothing left to delete:

| | Pass | Peak RSS |
|---|---:|---:|
| Before (full pass, deletes nothing) | 31.6 s | 1,551 MB |
| After (`skipped: few_expired`) | 0.38 s | 283 MB |

### Which removal path (SQLite)

Added 2027-01-01. A SQLite full pass removes its sessions in one of two
ways. The batched `DELETE` transactions cost more as more sessions are
removed. The other way is one transaction that copies every other row of
`sc_sessions` into a new table and swaps that table in. Its cost grows
with the rows left. The copy takes every org's rows, not only the pruned
org's. The first rule looked only at the org: swap when more than half of
its sessions went (and at least 1,000). Two cases went wrong:

- A small org in a store shared with a large one copied the large org's
  rows.
- A large org that removed a third of its sessions kept the slower
  delete.

The path is now chosen by the rows the swap would copy. The swap is used
when two conditions hold:

- The sessions removed are at least half the rows left in the table,
  counting every org. So at least a third of the table's rows go.
- At least 1,000 sessions are removed.

The org's own kept sessions are a lower bound of the rows left. When they
already rule the swap out, the table is not counted. Otherwise one
`count(*)` of `sc_sessions` gives every org's rows.

Why a half: the stores measured were synthetic, with 2 to 6.6 million
rows.

- Deleting cost 15 to 21 µs per removed session.
- The swap cost about 7 µs per row copied, plus its share of freeing
  the old table's pages.
- The delete was faster at 0.25 and 0.41 removed sessions per row left.
  The swap was faster at 0.51 and above.

Below a few hundred thousand rows, a delete costs 6 to 8 µs per session
and the crossover is nearer 1. There, both paths take well under a
second. So the threshold follows the large stores, where a wrong choice
costs tens of seconds. Two stores had sessions removed beside 1.5 million of another org's.
With 1.5 million removed (0.99 removed per row left), the two paths took
the same time (26.1 s and 25.5 s). With 1 million removed (0.66), the
swap was 7% slower (20.1 s against 18.7 s). Both rules choose the swap
there. In these stores the crossover is nearer 1. The harness builds the
other org by repeating the first org's recent rows, which may favour the
delete, so a single ratio is kept.

The swap's single transaction costs more than time. On the
3-million-row stores, the swap path's costs compared with the delete
path's were:

- Peak RSS: about 1.15 GB, against 0.63 GB.
- WAL size: about 1 GB, against 50 MB.
- Writers wait for the whole copy (18 s at 0.51 removed per row left),
  not for one 20,000-session batch.

The old rule swapped only when the removed sessions outnumbered the
org's kept ones (a ratio of 1). The new ratio of 0.5 adds the band from
0.5 to 1, where those costs now apply. That is the price of 13% to 38%
less time in that band.

Measured with two tests:

- `TestPrunePathBuild` builds a store with a chosen number of kept and
  removed sessions, optionally beside a second org.
- `TestPruneScaleFile` runs with `SIMPLE_CHANGE_PRUNE_SCALE_PATH=delete|swap`.

Each run used a fresh copy of the store. Each path ran 3 times, in
alternating order. Every run of a case left the same store. The check is
a SHA-256 of every `sc_sessions` row with its rowid, the table's schema
and the prune state. Raw output and the driver:
[docs/benchmarks/sqlite-session-prune-paths.txt](../benchmarks/sqlite-session-prune-paths.txt).

| Store (org kept / removed / other org) | Removed per row left | Delete | Swap | Before chose | Now chooses |
|---|---:|---:|---:|---|---|
| 10,000 / 100,000 / 3,000,000 | 0.03 | **1.2 s** | 28.9 s | swap | delete |
| 3,030,000 / 270,000 / 0 | 0.09 | **15.9 s** | 36.2 s | delete | delete |
| 2,056,000 / 504,000 / 0 | 0.25 | **16.9 s** | 23.3 s | delete | delete |
| 2,095,000 / 855,000 / 0 | 0.41 | **23.5 s** | 25.4 s | delete | delete |
| 3,180,000 / 1,620,000 / 0 | 0.51 | 48.5 s | **42.3 s** | delete | swap |
| 2,135,000 / 1,215,000 / 0 | 0.57 | 41.8 s | **28.8 s** | delete | swap |
| 1,100,000 / 900,000 / 0 | 0.82 | 23.4 s | **16.9 s** | delete | swap |
| 3,360,000 / 3,240,000 / 0 | 0.96 | 93.6 s | **75.0 s** | delete | swap |
| 13,001 / 996,999 / 1,500,000 | 0.66 | **18.7 s** | 20.1 s | swap | swap |
| 15,001 / 1,494,999 / 1,500,000 | 0.99 | 26.1 s | 25.5 s | swap | swap |
| 1,300,000 / 2,700,000 / 0 | 2.08 | 75.4 s | **41.6 s** | swap | swap |
| 600,000 / 2,700,000 / 0 | 4.50 | 66.4 s | **32.9 s** | swap | swap |
| 5,000 / 50,000 / 0 | 10.0 | 0.61 s | **0.31 s** | swap | swap |
| 50,000 / 25,000 / 0 | 0.50 | **0.39 s** | 0.53 s | delete | swap |
| 50,000 / 50,000 / 0 | 1.00 | 0.74 s | **0.66 s** | delete | swap |

The times are the whole pass, as medians of 3 runs. A pass is the
planning reads (the same for both paths), then the removal, then the
vacuum after it.

### Telemetry

`store.session_prune`: `before`, `pruned`, `kept`, `kept_recent`,
`kept_referenced`, `kept_sso`, `kept_chain`, `kept_roles`,
`grace_seconds`, `duration_us`, and since 2026-12-27
`skipped_nothing_expired` and `skipped_too_soon` (1 when the run skipped the
full pass for that reason; `before` is then 0), `interrupted`,
`consecutive_interrupted`, `read_us`,
`delete_us` and `delete_batches`, and since 2026-12-30
`skipped_few_expired`, `expired_estimate`, `read_changes_us`,
`read_recent_us`, `read_candidates_us` and `candidates`, and since
2026-12-31 `path` (`delete` or `swap`, SQLite), and since 2027-01-01
`path_retained`, the rows left in the sessions table that `path` was
chosen on. Stderr gets one line with the same counts;
while the prune runs, the progress line reads `cleaning up sessions…` with
the time spent, and it ends with what the prune did and how long it took.

### JSONL size limit

The JSONL store is for one account or a small organisation. Above about
100,000 stored changes (an 84 MB state file of changes, plus sessions)
adding even 100 records takes more than 2 seconds and about 350 MB of memory,
growing linearly; use Postgres (`docs/postgres.md`) above that.

Measured on the synthetic store below, 3 runs each, `rl6-storage` on
origin/main `aa8e5ee`, AMD Ryzen 7 8845HS (16 threads), 28 GB RAM, Linux
6.1, go1.27.4; time and peak RSS from each run's own telemetry line:

| Stored changes | State file | Add 100 records | Peak RSS |
|---:|---:|---:|---:|
| 50,000 | 42 MB | 1.07–1.49 s | 182–186 MB |
| 100,000 | 84 MB | 2.16–2.28 s | 350–359 MB |
| 200,000 | 167 MB | 4.25–4.59 s | 669–686 MB |

origin/main at 200,000 changes: 4.28–4.29 s, 668–696 MB, so the prune adds
nothing measurable when there are no sessions. Rewriting the file in place
or appending was not chosen: the snapshot is rewritten so that an
interrupted run never leaves a half-written state, and Postgres already
answers the large case.

## Measurements

Synthetic week, account 111111111111, written by a small generator (random
seed 7): 350,000 `AssumeRole` calls by `ecs-tasks.amazonaws.com` into 40
service roles, at uniformly random times over 2026-10-01 to 2026-10-08, each
issuing 1-hour credentials with a unique key; 3 `PutBucketTagging` changes
signed with the keys of 3 of those calls, 5 minutes after them; 25 more
changes signed with keys no stored call issued. 263.8 MB of JSONL in one
file. One `timeline ingest`, same machine as above:

| | origin/main `aa8e5ee` | this change |
|---|---:|---:|
| State file | 162.4 MB | 24.3 MB |
| Sessions stored | 350,000 | 52,154 (52,151 recent, 3 referenced) |
| Ingest time | 5.5–5.7 s | 4.0–4.5 s (prune 0.87 s) |
| Peak RSS | 485–509 MB | 532 MB |

What stays is the last day of traffic (rule 3) plus what changes use. A
second ingest a day later keeps the next day's window, not the sum: the file
stays proportional to one grace window of STS traffic plus the changes, not
to the history.

Attribution is unchanged: `make harness`, `harness-attribution`,
`harness-crosscheck` and `harness-sweep` give the same scores on
origin/main and on this change (the timeline harness now prunes 278 of 361
sessions). The attribution harness corpus (`simple-events generate -n 20000
--seed 3 ...`, its 23 scenarios) prunes 655 of 779 sessions and gives
byte-identical `timeline attribute` output, both read in one run and read
newest first in four runs; so do the fixtures and the 2,000-event corpus.

### Size per session (2026-12-26)

On SQLite one session takes about 595 bytes, indexes included, down from 733
(`TestDatabaseSizeBudget`): `session_name` is left empty when the session ARN
ends with it, and the roles index holds web identity sessions only, the one
kind attribution lists roles for. After a prune that leaves at least a
quarter of the file free, the free pages go back to the file system.

The grace stays at 24 hours. A shorter default would store fewer sessions,
but it is measured from the newest event, so reading two regions' or
accounts' logs for one day in separate runs would drop the sessions the
second run's changes need. Checked on 60,000 synthetic events (893 changes),
read in one run, in four runs newest first, and on a database the earlier
version wrote and this one upgraded: `timeline attribute` output is
byte-identical.

## Consequences

- The state file and the Postgres session table stop growing with read-only
  STS traffic.
- A change that arrives more than the grace after its session expired, with
  nothing else keeping that session, stays unattributed instead of joining.
  The grace is a flag and a config key.
- Sessions deleted by a prune are gone; reading the same trail again
  restores them (ingest is idempotent). The prune deletes only these derived
  copies of trail records, never a change, coverage or anything the trail
  cannot give back, which is why it runs without a confirmation step.
- The JSONL store has a documented limit; above it, Postgres.

## Alternatives considered

- **Expire by age only** (rule 3 alone): simple, but a backfill that reads
  newest first would delete the session an already-stored change needs.
- **Keep sessions referenced by changes only** (rules 1, 2): breaks
  forward ingest, since the `AssumeRole` arrives before its change.
- **Drop sessions at ingest when no change uses them yet**: same problem,
  and puts work on the per-record path.
- **A 12-hour assumed expiry when none is recorded** (the longest
  `AssumeRole` session): shorter than `GetSessionToken`'s 36 hours, so it
  could delete a live session.
