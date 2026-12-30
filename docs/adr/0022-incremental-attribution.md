# ADR-0022 (SimpleChange): attribute only what a new ingest can change

## Status

proposed (2026-12-30). Design only; nothing here is built yet.

## Context

`timeline attribute` reads every stored change of an org and attributes
each one again on every run. The cost grows with the whole store, not with
what arrived since the last run. A store that takes a day of a busy account
every day pays for every earlier day again each time.

Attributing only the changes that arrived since the last run is not
correct on its own. Records arrive out of order (CloudTrail delivers late,
a backfill reads older files after newer ones). An answer given to an older
change can be wrong, or no longer the best one, once a later ingest stores
something that change depends on. These are the inputs an attribution reads
besides the change itself:

| Input the engine reads | How a later ingest changes an older answer |
|---|---|
| The session that issued the call's access key (`session()`, role-matched since 4d2517d) | The issuing `AssumeRole*` record arrives after the call: a change with no session gets one, and its confidence rises. |
| The sessions with the call's session ARN (`sessionByARN`) | A second session with the same ARN, valid at the call's time, arrives: a low-confidence match becomes ambiguous and is withdrawn. |
| The caller of each hop of a role chain (`fromSession` walks `s.Caller`) | The record that issued a hop's key arrives: an "unattributed chain" becomes attributed, or a deeper hop changes the person. |
| `ciRoles` and `podRoles`: every role a web identity ever assumed (`SessionRoles`) | The first GitHub OIDC assumption of a role arrives: every older call by that role that had no session switches to the CI rule. The same applies to the service-account link in `timeline export`. |
| IAM user owner tags read from the timeline (`OwnersFromTimeline`) | A later `TagUser` names an owner: older calls by that user gain a person. |
| Identity Center sign-ins (the SSO session's sign-in record) | The sign-in record arrives after the calls of that session. |
| Configuration: `--owners`, `--platform-role`, Terraform states (managed in code), the rule set and engine version | Any change alters answers anywhere in the store. |
| Session cleanup (deletes unused expired sessions) | Since 4d2517d, a removed session no longer changes who a call is attributed to (a session of another role is never joined). Cleanup keeps every session a stored change uses, so it does not remove an input of a stored answer. |

## Options

1. **Keep the full run (today).** Always correct and simple; the cost grows
   with the whole store.
2. **Watermark: attribute only changes ingested since the last run.**
   Cheap, but wrong in every row of the table above: an older answer is
   never revisited.
3. **Time window: re-attribute changes from the earliest issue time of the
   newly ingested sessions onward.** It catches late session records for
   key joins, but not the store-wide inputs (`ciRoles`, owner tags), and a
   backfill of an old day re-attributes everything after it.
4. **Dependency-keyed invalidation.** Store each answer with the inputs it
   read. Every ingest records which inputs it touched. A run re-attributes
   the new changes, plus the stored changes whose inputs were touched:
   - the access key IDs and session ARNs of newly stored sessions;
   - the roles that newly became CI or pod roles;
   - the IAM users that gained owner tags;
   - the SSO sessions whose sign-in arrived.

   A configuration, rule-set or engine-version change re-attributes
   everything.

## Decision (proposed)

Option 4, with a full run as the fallback whenever the stored state cannot
show what changed.

- **Stored answers.** A table of attribution results per change, with the
  engine version, the configuration hash and the dependency keys of each
  answer:
  - the access key ID;
  - the session ARN;
  - the issuer role;
  - the chain's keys;
  - the IAM user;
  - the SSO session.

  Each key is indexed so "which answers read key K" is one lookup.
- **A touched set per ingest.** Ingest appends to a small table the
  dependency keys it stored, for every session record and every owner-tag
  write. It already writes these sessions, so this adds one row per key, not
  a scan.
- **The run.** It attributes the changes with no stored answer, then the
  changes whose dependency keys meet the touched set since the last run,
  then clears the set it consumed. If the engine version or configuration
  hash differs from the stored one, it falls back to a full run.
- **Role sets are a dependency key like any other.** A role that becomes a
  CI or pod role touches the key `role:<arn>`, so the calls by that role
  are re-attributed.
- **Correct before fast.** If the touched set is missing or was written by
  an older version, the run is a full run, and it says so.

## How to verify it

- **Equality with the full run** is the acceptance test: incremental output
  must be byte-identical to a full run on the same store. Run it in CI on
  SimpleEvents corpora that:
  - deliver late;
  - are ingested in shuffled file order (a backfill of an earlier day after
    a later one);
  - assume a CI role for the first time after its calls;
  - tag a user's owner after the user's calls;
  - include reused access key IDs.
- **A `--verify` mode** runs both and reports any difference, for use on
  real stores before the incremental path becomes the default.
- **Telemetry** records, per run: changes attributed, changes
  re-attributed for each kind of dependency key, whether the run fell back
  to full and why, and the time saved against the last full run.

## Consequences

- **More stored state.** A results table and a touched-keys table. Both are
  bounded by the number of changes and are written on paths that already
  write.
- **A new correctness surface.** A missed dependency kind gives a stale
  answer that no test catches unless the equality test covers it. The table
  above is the checklist: each row needs a corpus case before this ships.
- **Unchanged for small stores.** The full run stays available and stays
  the fallback.
