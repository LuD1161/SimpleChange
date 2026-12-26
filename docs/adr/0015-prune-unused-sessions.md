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
- **Postgres:** one transaction under the org's write lock. It reads the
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

### Telemetry

`store.session_prune`: `before`, `pruned`, `kept`, `kept_recent`,
`kept_referenced`, `kept_sso`, `kept_chain`, `kept_roles`,
`grace_seconds`, `duration_us`. Stderr gets one line with the same counts.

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
