# ADR-0013 (SimpleChange): join a call to its session by exact session ARN when its access key has no session

## Status

proposed (2026-12-24).

## Context

Attribution joins a call to the STS call that issued its credentials by
access key id (`docs/attribution.md`, "Sessions are joined by access key").
STS access key ids are unique, so that join cannot pick the wrong session.

It misses one case. Within one CloudFormation StackSet operation, `DeleteStack` and
`DeleteRole` carried the same assumed-role session ARN
(`arn:aws:sts::<account>:assumed-role/<execution role>/<session name>`) but
different access keys, and only the `AssumeRole` that issued `DeleteStack`'s
key was in the data read. `DeleteStack` was linked to its session;
`DeleteRole` ended as `self_asserted_session_name`, as if nothing were known
about it.

The session ARN is weaker evidence than the key: the session name is chosen
by whoever assumes the role, so two `AssumeRole` calls can produce the same
ARN, at the same time or hours apart.

## Options

1. **Keep joining by key only.** No wrong join is possible, but calls of a
   session whose other keys are known stay unlinked, and the reader cannot
   see that the two calls belong to one operation.
2. **Join by session ARN whenever the key misses.** Links the StackSet case,
   but a reused session name would link a call to whichever session was
   found, and the result would look as certain as a key join.
3. **Join by exact session ARN only when exactly one session with that ARN
   could have signed the call, say so, and cap the confidence.**

## Decision

Option 3, as rule `session_arn_match`:

- It runs only for a role session (identity type `AssumedRole`) whose access
  key no stored session issued, and only when no other rule named an actor
  (a GitHub OIDC CI role, for example, keeps its own result).
- Candidates are the stored sessions with the call's exact ARN that were
  issued no later than the call (with the engine's 5 minutes of clock skew)
  and had not expired at its time by their recorded expiration. A session
  whose record gives neither `credentials.expiration` nor `durationSeconds`
  has no known expiry: it is never joined, but it counts as a candidate.
- With exactly one candidate the call is joined to it and attributed as a
  key join would be, walking the chain. The evidence says the match is by
  ARN and names the session's event and key. An attributed result takes
  rule `session_arn_match` and is capped at **low**: below `role_chain`
  (medium), because the link itself rests on a name a caller chose. An
  unattributed result stays unattributed (in the StackSet case, CloudFormation
  acting for the administrator account), now with the session's evidence.
- With two or more candidates the call stays unattributed with the new
  reason `ambiguous_session_arn`, and the evidence says how many sessions
  matched.

The join happens when the timeline is read, like the key join, so the order
in which records arrive does not matter. The store gains
`SessionsByARN(org, sessionARN, from, to)`, served in Postgres by a partial
`(org_id, session_arn, issued_at)` index (migration
`20261224010000_sessions_by_arn.sql`) and in memory by an index beside the
one by key.

## Consequences

- The StackSet case is linked and explained; a reused session name never
  produces a guess.
- A low-confidence result is below the Unexplained page's default threshold,
  so a change joined this way still shows as unexplained, with its evidence.
- Any future pruning of stored sessions must keep the sessions this join can
  reach, not only those reached by key: a session is needed while a stored
  change carries its access key or its session ARN within its lifetime.
- Telemetry: `attribution.totals.session_arn_lookups`, `session_arn_joins`
  and `session_arn_ambiguous`.
