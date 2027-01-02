# ADR-0022 (SimpleChange): attribute each change once, store the answer, and let people correct actors

## Status

accepted (2026-12-30). Being built; a prototype on synthetic stores matched a full run byte for byte.

## Context

`timeline attribute` runs the whole rule engine on every stored change, on
every run (`attrib.EachEvent` reads every event of the org; there is no time
filter). `timeline show` and `timeline export` do the same for each entity
they print. A store holding 30 days of changes redoes 30 days of work on each
run; a store holding 365 days redoes 365. Most of those answers have not
changed since the last run.

Each single lookup is already narrow. To join a call to the session that
issued its access key, the engine asks for sessions issued in the 36 hours
before the call (`store.MaxSessionLifetime`: no STS credentials live longer).
Only when that finds nothing does it ask again with no lower bound, to find an
expired session and say so. On a 7-day synthetic store (115,194 changes,
commit 8620da2) the no-bound lookup ran 299 times out of 115,723 session
lookups. The waste is the shape of the run, not the width of a lookup.

The records also can't say everything. A shared IAM user may have been used
by one person for two weeks. Another account may be a known vendor. A person
should be able to record that, by principal and date range, and have every
matching change follow it.

### What a profile of today's run shows

`timeline attribute` on the same 7-day synthetic store (AMD Ryzen 7 8845HS,
16 CPUs; raw profiles and telemetry kept beside the measurement):

| Part of the run | Share of time |
|---|---|
| session lookups by access key | 58.7% (37.1 points of it SQLite parsing the same query again on each call) |
| reading the stored changes | 14.6% |
| garbage collection | 7.4% |
| writing the output | 5.8% |
| walking role chains | 2.0% |
| session lookups by session ARN | 1.5% |

There were 2,573 chain hops for 115,194 changes (0.022 per change), and the
engine already reads each access key's sessions once per run and serves every
later hop from memory (`attrib.keyCache`). An earlier draft of this ADR
stored one row per session hop. On these numbers that would save 0 to 5% of a
run: it is dropped (see Options).

Preparing the session query once per database handle, instead of on each
call, halves today's run (7.61 s to 3.71 s, output byte-identical). That is a
separate, constant-factor change. It does not change how the run grows with
the store, which is what this ADR fixes.

## Words used here

| Word | Meaning |
|---|---|
| change | one stored event that `timeline attribute` prints a line for |
| principal | what the record says signed the call: an IAM user, a role, a role session (its access key, or its session ARN), an account |
| actor | who `timeline attribute` says made the change: a person, a repo, a service account, an AWS service, a platform role, or nobody (unattributed) |
| stored answer | the part of a change's result that depends on the records and configuration, not on the Terraform state given to the run (section 2) |
| link | one input an answer read, or looked for and did not find: an access key, a session ARN, a role (issuer) ARN, an IAM user, or an Identity Center sign-in key |
| reopen | mark a stored answer to be computed again by the next step of the run |
| manual row | a person's statement: "principal P, from A to B, was actor X" |

## Decision (proposed)

### 1. Each run attributes only what is new or reopened

Every stored event row and every stored session gets a monotonic **ingest
sequence number** from the store's single writer. The store keeps, per org,
the **mark**: the highest sequence number whose effects are in the stored
answers.

Whether a web identity session changes the role set is decided at ingest, by
one index lookup on (org, role, provider) in the session table before the
insert: if the role already had such a session, the new one records no role
trigger. A busy CI role that logs in many times a day therefore reopens
nothing after its first session, and the cost of a run does not grow with
the number of CI sessions.

**Allocating the sequence.** One counter per store covers event rows,
sessions and deletion records. On SQLite it is a single-row counter table,
bumped inside the same `BEGIN IMMEDIATE` transaction as the write, so numbers
follow commit order. On Postgres it is one `bigint` sequence, drawn only
while the per-org ingest lock below is held. Every insert or replacement of
an event row or session must carry a number: the column is `NOT NULL`, with
no default, so a writer that does not set it fails instead of writing a row
the run would skip. The migration that adds the column fills existing rows
with one number per row in ingest order, sets the mark to zero, and records
a **writer schema version** in the meta row. An older binary would not set the
column, so its insert fails on `NOT NULL` rather than writing a row the run
would skip. No store checks this today, so this decision adds the check:
every binary reads the writer schema version when it opens a store, and one
that knows a lower version refuses to write, telling the user to upgrade. A
row without a number therefore cannot appear, and no scan is needed to
detect one.

A run of `timeline attribute` (or the attribution step at the end of ingest):

1. Reads the current top sequence number, S. Everything at or below S is
   handled by this run; anything written after is handled by the next.
2. Collects the **new changes**: events with a row whose sequence is in
   (mark, S]. This uses the sequence, not the event time, so a file delivered
   late, holding old events, is still picked up. A row replaced under the same
   event identity is written with a new sequence number, so a changed event
   is picked up the same way and its answer replaced. An event whose rows are
   deleted (retention) has its answer and links deleted in the same
   transaction.
3. Collects the **reopened changes**: each input that arrived or changed in
   (mark, S] is mapped to the link it carries, and the answers that recorded
   that link are found by an index lookup on it (section 3). Nothing is
   scanned.
4. Runs today's engine, unchanged, on exactly those changes, and stores each
   answer with its links.
5. Writes the answers, their links and the new mark S in one transaction. An
   interrupted run leaves the old mark and answers; the next run redoes the
   same set.

Old changes that nothing reopened are never read again. The run's cost grows
with the new logs and the answers they reopen, not with the stored history.

**Ordering on Postgres.** A Postgres sequence is not handed out in commit
order: a transaction holding a lower number can commit after a higher one is
visible, and a run could pass the mark over it. So:

- Every transaction that allocates a sequence number (ingest's writes, and
  session cleanup's deletion records, section 4) takes a per-org
  transaction-level advisory lock (the *ingest lock*) **before** it allocates
  one, and holds it until it commits.
- Step 1 runs in its own short transaction: take the ingest lock, read S,
  commit. Holding the lock means no writer was mid-transaction, so every
  sequence number at or below S belongs to a committed transaction and is
  visible to every later read of the run. Rows above S are filtered out.
- Only one attribution run per org writes at a time: the run holds a second
  per-org advisory lock (the *attribution lock*) from step 1 to step 5, and
  step 5 checks that the stored mark is still the one the run started from,
  in the same transaction that advances it; if not, it rolls back and the
  run starts over.

SQLite has one writer: ingest and step 5 each run in a `BEGIN IMMEDIATE`
transaction, and step 5 makes the same mark check.

**Reads never serve a stale answer.** A per-org meta row holds the mark, the
engine version and the configuration (section 4) the answers were computed
under. Every command that prints attribution (`timeline attribute`, `show`,
`export`) first compares that row with its own binary and flags:

- the mark is below the top sequence number: it runs steps 1 to 5 first (the
  attribution step also runs at the end of every ingest, so this is normally
  a no-op);
- its configuration differs: `timeline attribute` reopens through trigger 10
  and stores the result; `show` and `export`, which may be run with one-off
  flags, attribute what they print with the full engine, as today, and leave
  the stored answers alone;
- its engine version differs: section 4.

Each case is reported on stderr and in telemetry.

### 2. What is stored, and what is worked out at read

The stored answer is keyed by the change's identity (org, source, tenant,
source event ID: the key of the event rows) and holds:

- actor kind and ID, rule, confidence, unattributed reason, via, invoked-by,
  platform-role marker;
- the engine's evidence sentences, in order, and its walk counts;
- the Identity Center sign-in the change's session was joined to, if any (its
  kind and its evidence sentence);
- the **engine version** (the binary's attribution rule set) and the
  **configuration version** (section 4) it was computed under.

Worked out **at read time**, by today's `flags()` code, unchanged:

- path (console, CI, API, AWS service);
- ClickOps and its confidence;
- managed in code, code address, planned in code;
- the flag evidence sentences, appended after the stored ones in today's
  order.

Why this split reproduces today's output: `Attribute` (`engine.go`) computes
the actor part from only the record's actor and the event time (`actor`,
`viaService`, `ssoSignIn`), plus store inputs and configuration. Every row of
one event shares that actor and time (`InputOf`). The rest of `attrib.Input`
(the subjects, whether the call succeeded, the tenant, the console signal)
is read only by `flags()`. So one stored answer per event is the same answer
whichever rows a consumer groups: `timeline attribute` groups all rows of an
event (`EachEvent`), and `timeline show` attributes one row per event of an
entity (`attributeEntity`). Each consumer keeps building its own
`attrib.Input` from the rows exactly as today, takes the actor part from the
stored answer, and runs `flags()` on it with that input. Keeping flags at
read also means a new Terraform state file (`--state`, read into memory, not
part of the store) changes no stored answer and needs no trigger.

The IAM lifetime ARNs (`lifetimeARNs`, through `view.Build`), which rename
the subjects of IAM roles, users and groups, are worked out at read exactly as
today. Subjects feed only `flags()` and the printed subject list, never the
stored part, so a row that moves a lifetime boundary (a late create or
delete) changes what is printed without reopening anything. Telemetry
counters of the engine (`walk` counts, lookup histograms) describe the work a
run did, so they differ between a full and an incremental run by design;
the printed output does not.

The ServiceAccount link in `timeline export` stays as it is: it reads the
call's own web identity session and the pod-role facts at export time.

### 3. Stored links: the reverse index

Each stored answer records every link its walk used **or looked for and did
not find**, at every hop of a role chain, taken at the engine's own lookup
points:

| Lookup point (today's code) | Link recorded |
|---|---|
| `session()` / `lookupSessions`, both windows | the access key ID of that hop (the call's own key at hop 0, then each caller's key up the chain) |
| `sessionByARN` / `lookupByARN` | the session ARN |
| `isPlatform` (each hop's session issuer) | the role (issuer) ARN |
| `noSession`'s CI-role check | the role (issuer) ARN |
| `iamUser` (owner tag, also for federated users) | the IAM user ARN, name only |
| `ssoSignIn` | the Identity Center sign-in key |

The links are kept in a side table, (org, kind, value, change), with an index
on (org, kind, value). "Which answers read access key K, or looked for it and
found nothing?" is one index range. A walk stops at 5 hops, and each hop
records at most four links, so an answer has a small, bounded number of links
(usually one or two: 0.022 hops per change on the 7-day store).

Every lookup records its link whatever it returned: a join, nothing, only
sessions of another role (the other-role evidence), one or several ARN
candidates (joined, agreed, ambiguous or rejected as expired), and an
Identity Center sign-in lookup that joined, found both kinds, or found
nothing. Each hop that has a session issuer records that role ARN, whether
or not any platform role is configured, so a later configuration change can
find it. Recording a missing link matters as much as a found one. A call whose
`AssumeRole` record has not arrived yet records its access key with "nothing
found"; when the record arrives, that link is what reopens the call.

**Triggers.** Each input that can change an answer is mapped to the link it
carries:

| # | Input (arrived or changed since the mark) | Link it carries | Index used | Answers reopened |
|---|---|---|---|---|
| 1 | a session (an `AssumeRole` record arriving after the calls it signed, a later session reusing a key, a second record claiming the key) | its access key ID | links by (org, access key) | every answer that read or missed that key, at any hop |
| 2 | a session with a session ARN | its session ARN | links by (org, session ARN) | answers that took the session-ARN fallback for that ARN |
| 3 | a session continuing a chain, arriving after the calls above it | its access key ID | links by (org, access key) | as 1: the hop that missed recorded the key |
| 4 | a session replaced (same unique key, newer content) | its access key ID and session ARN | as 1 and 2 | as 1 and 2 |
| 5 | a web identity session that changes the CI role set: the **first** GitHub OIDC session of a role (it becomes a CI role; `SessionRoles`), or a replacement or deletion record that removes a role's last such session. Further sessions of a role already in the set change no role fact and reopen nothing; their own access keys still go through trigger 1 | its role ARN, and the old role ARN if a replaced session named another | links by (org, role) | answers that checked those roles as CI roles (only calls with no session do) |
| 6 | a web identity session from a cluster's OIDC that changes the pod role set (the first such session of a role, or the removal of its last), as 5 | its role ARN, as 5 | as 5 | as 5 for the CI check; the export ServiceAccount link reads pod roles at export time, as today |
| 7 | an owner tag added, replaced or removed (an IAM user row with a `tags` change, or the user deleted) | the IAM user ARN | links by (org, IAM user) | answers that resolved to that user, including role chains that started at it |
| 8 | an Identity Center sign-in (`Federate` or `GetRoleCredentials`) stored or replaced | its sign-in key (`timeline.SSOSignInKeyOf`) | links by (org, sign-in key) | answers whose session looked that key up, whatever the time window; a sign-in outside an answer's window reopens it and gives the same answer |
| 8a | an event row stored or replaced | its own event identity | the sequence column (step 2) | that event's answer |
| 9 | a Terraform state given, changed or removed | none | none | none: managed and planned in code are worked out at read |
| 10 | configuration: `--platform-role` or `--owners` changed | each role or IAM user that differs between the old and new configuration | links by (org, role) and (org, IAM user) | answers that checked those roles or users |
| 11 | the engine version changed (a new binary with different rules) | none | none | every answer: the one full rebuild |

**Unattributed answers: what they store and what can reopen them.** Every
reason the engine gives (`attrib.Reasons`, `result.go`) is listed. A "no
person" answer still stores every link its walk recorded, including the
role (issuer) ARN of each hop, so it is found like any other answer. Manual
rows are not in this table: they apply at read (section 5), over any
reason, and need no reopening.

| Unattributed reason | Set where | Links it stores | Can later evidence reopen it? |
|---|---|---|---|
| `self_asserted_session_name` | `noSession`: a role session whose access key no session issued | the call's access key (missed), the issuer role | yes: the `AssumeRole` record for the key arriving late (trigger 1), or the role becoming a CI role (trigger 5) |
| `ambiguous_session_arn` | `sessionByARN`: several sessions share the call's session ARN and disagree | the access key (missed), the session ARN, the issuer role | yes: the key's own session arriving (trigger 1), or a session with that ARN stored or replaced (trigger 2) |
| `chain_origin_unattributed` | `fromSession`: the walk reached a caller that is itself unattributed | the links of every hop walked, including the origin's (its key, ARN, role or IAM user) | yes: any hop's or the origin's input changing, such as the origin's `AssumeRole` arriving or its owner tag set (triggers 1, 2, 5, 7) |
| `iam_user_no_owner` | `iamUser`: an IAM user, or a federated user it issued, with no owner tag | the IAM user ARN, plus any hop links above it | yes: an owner tag added or the `--owners` file naming the user (triggers 7, 10) |
| `chain_too_deep` | `fromSession`: more than 5 hops | the links of the 5 hops walked; nothing past the limit is looked up | only if one of those 5 hops changes; evidence beyond the limit cannot reopen it |
| `cross_account_caller` | `awsAccount`: identity type `AWSAccount` with no service | none: today's rule looks nothing up | no: loading that account's own records attributes that account's calls as their own changes; joining the two would be a rule change (trigger 11) |
| `aws_service_for_account` | `awsAccount`: identity type `AWSAccount` with `invokedBy` naming a service | none | no |
| `no_identity` | `noSession`: the record carries no identity type | none | no, unless the event row itself is replaced (trigger 8a) |
| `no_rule` | `noSession`: an identity type no rule covers | the access key (missed) if the record has one | only through trigger 1 if it has a key; otherwise only through 8a or 11 |

There is no separate "no session" reason: a role session whose key no
stored session issued ends in `self_asserted_session_name` (when the record
has a session name) or in a rule that needs no session.

**Why the reopening terminates in one round.** An answer reads only stored
inputs (sessions, IAM user rows, configuration), never another stored
answer. A change's walk follows its own chain, hop by hop, at read time of
the engine, and records the links of **every** hop it visited. So when a
session deep in a chain changes, every change whose walk passed through that
hop has that hop's key among its own links and is reopened directly, by the
same index lookup. Re-attributing one answer cannot change an input of
another, so it reopens nothing further: the set reopened in step 3 is already
closed. The recomputed walk may now visit different hops (a key that used to
miss now joins, and the walk goes one hop further); those new links are
recorded with the new answer and old ones dropped, so the next input change
finds it. The 5-hop limit bounds every walk, so each recompute is bounded,
and each run reopens a finite set once.

The property this rests on, that every input the walk reads is recorded as a
link, is what the equality tests in "How to verify" check, one trigger kind
at a time.

### 4. Configuration, engine versions, cleanup and the expired-session cap

The store keeps the last configuration it attributed under (the platform role
ARNs and the owner map read from `--owners`). A run diffs it against the new
one, turns the difference into role and IAM user links, and reopens through
the index as in trigger 10.

**Engine version change.** It is explicit. A command whose binary's engine
version differs from the meta row's never prints a stored answer.
`timeline attribute` and ingest rebuild every answer (the fill of section 6,
under the attribution lock) and say so on stderr and in telemetry; until that
rebuild commits, the meta row keeps the old version, so `show` and `export`
see the mismatch and attribute what they print with the full engine, as
today, and say why. An older binary reading a store a newer one filled sees
the same mismatch.

**Session cleanup is unchanged** (ADR-0015). Its rules keep every session
any stored change can read: every session of an access key, Identity Center
sign-in key or session ARN that a stored change's actor names (rule 1), every
session up those chains, by the same three keys (rule 2), and the newest
session of each web identity role and provider (rule 4). Those are exactly
the link kinds of section 3, so cleanup changes no answer. As a check, not a
mechanism, each cleanup maps the sessions it deleted to their links and
looks them up in the index. For every hit it writes, in the same transaction
as the deletes and holding the ingest lock (section 1) from before it
allocates the sequence number until it commits, a deletion record carrying that session's links and a new
ingest sequence number. A deletion record is an input change like a stored
session (it reopens through triggers 1, 2, 5 and 8), so the mark is now
below the top sequence number and the next command that prints attribution
runs the step before it reads (section 1): no stale answer is served. Hits
are counted in telemetry; the count is expected to stay 0, and a non-zero
count is a bug in one of the two rule sets.

**Expired-session fallback.** The second, no-bound session lookup is capped
at 7 days before the call. A record signed by credentials more than 7 days
past their session's issue points at broken clocks or data, and 299 of 115,723
lookups on the 7-day store took that path. The cap is a rule change: it
bumps the engine version, and its output difference is listed in the change
that makes it.

### 5. Manual rows

```
simple-change actor set --by admin@example.com \
  --principal arn:aws:iam::111111111111:user/build-bot \
  --actor person:carol@example.com --from 2026-11-01 --to 2026-11-15 --reason "covering for bob"
simple-change actor set --by admin@example.com --principal 222222222222 \
  --actor service:backup --reason "our backup vendor"
simple-change actor list [--all] | simple-change actor revoke --by admin@example.com <id>
```

- **Which principals can be named:** an IAM user ARN, an account ID, a role
  ARN, a session ARN or an access key ID. A role matches with `sameRole`.
  Naming a role covers every session of it in the range, so the CLI warns
  that the row is for a role only one actor uses.
- **What a row is matched against:** the principals in the change's own
  record, and the IAM user a role chain started at, if the walk reached one
  (it is among the stored links). The change's time decides the range:
  inclusive at the start, exclusive at the end; no range means all of time. A
  revoked row never matches.
- **Which row wins** when several match:
  1. the most specific principal (access key, then session ARN, then IAM
     user, then role, then account);
  2. then the newest `set at`;
  3. then the higher row ID.
- **Applied at read, over the stored answer.** Manual rows are a small table,
  read into memory once per run. Setting or revoking one reopens nothing; the
  next read shows it.
  1. The stored answer is read.
  2. If a manual row matches, the actor kind and ID come from the row, the
     rule becomes `manual`, the confidence `high`, the unattributed reason is
     cleared, and `via` is cleared. This applies over any stored answer:
     attributed, unattributed or ambiguous.
  3. The flags are then worked out from that result **exactly as for an
     engine result**. A manual repo actor counts as CI for path and planned
     in code; a manual person over a CI role's call does not.
  4. Evidence: the first line names who set the row, when, its ID and its
     reason. Then the flag sentences for the manual result. Then "the records
     alone said: ..." with the stored actor, rule, confidence and evidence.
- **Audit:** rows are never updated or deleted. `revoke` records who revoked
  and when. `actor list --all` shows every row ever set, and `--by` is
  required on every write.

### 6. Filling the store, and older binaries

- **First run of this version** on a store: one full pass fills the answers
  and links, in batches of changes in event order. Each batch commits its
  answers with the last change done, so an interrupted fill resumes there.
  The fill records the top sequence number at its start as the mark;
  everything ingested during the fill is above it and is handled by the next
  run, through section 1.
- **A large catch-up refills.** When a `timeline attribute` run finds at
  least 100,000 answers to work out (new changes and reopened answers) and
  they are a fifth or more of the store's answers after the run (a
  `db merge` of a second part, or a long ingest between runs), it rebuilds
  every answer with this fill instead of replacing them one by one (mode
  `refill`, SQLite only: the store must count its answers). The one-by-one
  path looks each event up by key and keeps the random-keyed event index up
  to date per answer; the fill streams events in order and builds that
  index once. Both store the same answers. Ingest never refills. When the
  new changes alone reach the threshold, the run refills before it looks
  up the answers that changed sessions reopen (one lookup per key and
  session ARN of every session stored since the last run). On a synthetic
  busy day, 2.5 million new sessions made about 5 million such lookups, and
  the update took 38 s longer than on the same changes without those
  sessions (80.7 s against 42.6 s); without the lookups it took 16.6 s
  against 15.4 s.
- **How the fill spends its time.** One goroutine reads the events in
  order, several (one per CPU the process may use, at most 8) work the
  answers out, each with its own engine over one shared session cache, and
  one commits them, in order, while the next batch is worked out. Working
  an answer out (session lookups, the rules, JSON and DEFLATE with the
  org's dictionary) depends only on the event and the store, so the stored
  bytes are the same whichever goroutine does it
  (`TestParallelFillMatchesSerial`). A fill commits 20,000 answers at a
  time (an incremental run 2,000), inserts answers and links with
  multi-row statements, interns a batch's links in a few statements, and a
  reset of the only organisation in the store empties the answer tables
  instead of deleting row by row. Before this, one goroutine did all of it:
  on a synthetic store (`TestAttrScale`, 500,000 filled changes and 500,000
  more, UUID event ids, GOMAXPROCS 4) a refill's CPU profile was 40% the
  store's writes, 18% compressing answers (two thirds of that priming the
  DEFLATE dictionary again for each answer) and 10% the rules. That
  refill now takes 15.4 s instead of 42.6 s (3 alternating runs, medians),
  and the single writer is the limit: about 14 s of it are the store's
  writes, mostly SQLite B-tree inserts for the answer, its three links
  and their indexes. On a synthetic busy day (the same changes, plus
  2,450,000 sessions per part that no change uses: 5 million sessions in
  all) it takes 16.6 s instead of 80.7 s; reading every answer back, as
  `timeline attribute` does next, takes about 10 s on either store and
  either binary. With the refill that much cheaper the threshold moved
  from two fifths to a fifth: on that store the incremental path costs
  about five times the fill per answer (a refill 12.8 s against 16.4 s
  with a quarter of the store pending, 12.2 s against 9.6 s with a sixth).
- **A refill stays within a first fill's memory.** The changed rows and
  sessions stream in pages, and a session's link query runs as the session
  is read; link fingerprints (keyed per run, deduplicated in one pass up to
  300,000 changed sessions and two hash-bucket passes above) and
  pending-answer keys replace the full per-session and per-link maps. Once
  the pending count meets the refill rule, pending keys become 128-bit
  fingerprints, because a refill needs only the counts; those structures
  are dropped before the fill allocates its own. On the synthetic harness of
  `TestRefillMemoryScale` (150,000 changes filled, then 20,000 more, 300,000
  extra sessions and a Reopens hook reopening 150,000 answers) the refill
  peak heap was 89.9 MB instead of 506.3 MB, with the same answers and
  counts; the first fill peaked at 81-84 MB, so the refill went from about
  6.2x to 1.07x the first fill. Wall time on that 302,000-session fixture
  was 9.0 s against 8.1 s with the two bucket passes; the reset and the
  fill were about 25 ms and 2.5 s in both.
- **Until the fill completes**, reads run today's full engine and say so.
- **Older binaries.** The tables are new and additive. An older binary ignores
  them and runs its full pass; that is safe because session cleanup is
  unchanged. An older binary cannot ingest: it does not set the sequence
  column, so its insert fails on `NOT NULL` and the error tells the operator
  to upgrade (binaries from this decision on also refuse up front, through the
  writer schema version). A row without a sequence number therefore never
  exists, and nothing has to scan for one. Manual rows have no effect on an
  older binary.

## Options considered

1. **Full run on every call (today).** Always correct; the cost grows with the
   store, every run.
2. **Prepare the session query once (constant factor only).** About 2x on
   today's run, no design change. Worth doing on its own; it does not stop the
   growth.
3. **One stored row per session hop** (the previous draft of this ADR). The
   engine already serves hops from a per-run cache, and hops are 0.022 per
   change, so the gain is 0 to 5% of a run while still re-running every
   change. Rejected.
4. **Store each change's answer with the links it read, attribute only new
   changes, reopen answers by an index lookup on the link a new input
   carries, and apply manual rows at read (decision).** Run cost follows new
   logs; reads are lookups plus in-memory flags; people can correct what the
   records can't say.

## How to verify

- **Equality after each trigger kind.** For each SimpleEvents corpus below,
  after every ingest step, the incremental store's `timeline attribute` and
  `timeline export` output (with no manual rows) must be byte-identical to a
  full run of today's engine on the same store. Each of triggers 1 to 10 has
  at least one corpus step that fires it, and 11 is checked by a rebuild.
  The corpora cover:
  - `AssumeRole` records delivered late, and files ingested in shuffled order;
  - a chain hop arriving after the calls above it, and the same session
    reached at different depths, including at the 5-hop limit;
  - one role assumed by different callers, and an access key reused across
    roles and role paths;
  - one session ARN shared by several sessions;
  - a CI role's first OIDC assumption arriving after its calls;
  - an owner tag added, replaced and removed after the user's calls, and an
    `--owners` file changed between runs;
  - `--platform-role` added and removed between runs;
  - Identity Center `Federate` and `GetRoleCredentials` sign-ins arriving
    after the sessions they started;
  - a Terraform state given, changed and removed between runs;
  - an ingest that runs while an attribution run or the first fill is under
    way (on SQLite and Postgres).
- **`--verify`** runs the stored path and the full engine on a real store and
  prints every difference. It stays available after the stored path becomes
  the default.
- **Manual rows:**
  - a range inside an attributed answer, and over an unattributed and an
    ambiguous one;
  - a row on an IAM user matching a role chain that started at that user;
  - a CI actor overridden to a person, and a person overridden to a repo, with
    the flags checked;
  - overlapping rows, one case for each tie-break, and revoke;
  - an engine rebuild that leaves manual rows alone.
- **Speed, measured, not assumed.** On synthetic 7-day and 30-day stores, with
  one more day of logs appended: the incremental run's time and peak memory
  against today's full run, 3 runs each. Records the command, commit, engine
  version, SimpleEvents seed and arguments, data set size and machine; raw
  output kept as JSONL beside the result.
- **Telemetry in the first PR**, written once at the end of a run, with an on
  versus off benchmark to show it costs nothing measurable:
  - per run: the mark before and after; new changes attributed; answers
    reopened, per trigger kind (1 to 11) and per unattributed reason they
    held before; answers whose reason changed; link index lookups and their time;
    links written and dropped; answers read; manual matches by principal
    kind; whether the run used stored answers, filled, or rebuilt, and why;
    time per phase;
  - per fill or rebuild: changes written, batches, resumes, time.
