# ADR-0014 (SimpleChange): show the ARNs first, and follow every principal by one identity key

## Status

proposed (2026-12-24).

## Context

The Unexplained page led with attribution: who SimpleChange thinks started
a change. When attribution links nobody, which is most of what the page
lists, a change looked empty, although the CloudTrail record always names
the resource and the caller by ARN. That information is the source of
truth. The person behind a caller may be found in another system (an
identity provider, a ticket, a CI log), and a reader can only take it
there if SimpleChange strings every change by the same principal together.

Two things made that hard:

- A role session's caller ARN (`arn:aws:sts::<account>:assumed-role/<role>/<session>`)
  differs for every session, so changes by one role did not line up.
- The session ARN never carries the role's IAM path, so the role ARN cannot
  be rebuilt from it exactly.

## Options

1. **Link by the caller ARN as logged.** Exact, but every session is a
   different string, so a role's activity splits into one list per session.
2. **Link by attribution's actor.** Empty for unattributed changes, which is
   the case this is for, and it mixes inference into a fact.
3. **Derive one key per principal from the record, and keep the exact
   caller ARN beside it.** For a role session the key is the role's; for an
   IAM user, the user's; and so on.

## Decision

Option 3, in a new package `internal/identity`, which reads only the record:

- **IAM role sessions:** the key is the role's entity key, name-only like
  every IAM key the timeline builds (`aws:arn:aws:iam::<account>:role/<name>`),
  so every session of the role shares it, and it equals the key of the
  role's own timeline. The role ARN shown takes its path from the record's
  `sessionContext.sessionIssuer.arn` when that names the same role;
  otherwise it is built from the session ARN and marked
  `role_path_unknown`. A role name in another account is another key.
- **IAM users and the root user:** their entity key (users name-only, as
  the timeline keys them). **Federated users:** the federated-user ARN.
- **AWS services:** `aws-service:<partition>:<account>:<service principal>`,
  scoped to the account whose CloudTrail logged the call, since the record
  gives the service no account of its own.
- **`AWSAccount` callers:** `aws-account:<partition>:<account>`. Account
  ids are unique only within a partition, so both of these keys carry the
  partition, taken from the caller's ARN or else the resource's (`aws` when
  neither is an ARN). The stored
  `source_identity` of such a caller is the invoking service's principal
  (for example `cloudformation.amazonaws.com`). That stored fact is kept as
  is, so attribution inputs and stored rows do not change; the key and the
  page use the account instead, and name the service separately as the
  service that made the call.
- **Anything else:** the identity string the record gives, as `source:<text>`.

Every change carries `resource_arn`, and its actor carries `caller_arn`,
`role_arn`, `identity` and `identity_kind`. A new read-only endpoint,
`GET /sec/change/changes?identity=…&resource=…`, and a page at `/changes`
list every change, explained or not, by one identity or to one resource.
`identity` accepts the key or any ARN of the principal: a role or user ARN
with or without its path selects the principal, a session ARN selects that
one session. The pages show the resource ARN and caller ARN first, with
links to these lists, and put attribution in a block labelled "Attribution:
who we think started it". The CLI's `show` prints the role after a session's
caller ARN.

The lists are answered from the per-org index the server already holds in
memory (built once per store generation), so no store query, schema change
or migration is needed. An identity or resource lookup is a map lookup; the
unfiltered list scans the index, as the unexplained list already does.

## Consequences

- A role that is deleted and created again under the same name shares one
  key, as its entity key does; the timeline's lifetimes tell them apart.
- IAM names are case-preserving and keys keep that case, so two spellings of
  one name are two keys (the same known limit as entity keys).
- Attribution is unchanged and stays a separate layer: nothing here raises or
  lowers confidence, names a person, or replaces the ARN.
