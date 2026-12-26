# ADR-0011 (SimpleChange): keep writes that have no rule as no-rule rows, minus a reviewed ignore list

## Status

proposed (2026-12-23).

## Context

The rule set (`internal/rules/aws_cloudtrail.json`) lists the calls that are
changes. Until rule set version 13 a write it did not list was counted as
unclassified in telemetry and never written (ADR-0003, "Which calls are
changes"). That has a cost: console changes made by a person
(`AssociateIamInstanceProfile`, `ModifyNetworkInterfaceAttribute`,
`RebootInstances`) produced no row, and of a synthetic set of 33 sensitive
writes, 32 produced none. The only trace was a count in the ingest summary and telemetry, which
the timeline, the Unexplained page and its API never show.

Adding rules fixes the calls we know about, but AWS has thousands of write
calls, and a rule set will always trail them. Some unlisted writes are also
pure noise: the SSM Agent reports a heartbeat, association status, inventory
and compliance for every managed instance every few minutes.

## Options

1. **Rules only.** Add rules for the calls seen missing and keep dropping the
   rest. The next missing call is again invisible.
2. **Store every unlisted write in full.** Guessing what changed from an
   unknown request shape would put wrong values on timelines, which ADR-0003
   rules out: a gap must never look like a known change.
3. **Rules, plus a generic row that admits it has no rule, plus a reviewed
   ignore list.** The generic row keeps only facts every record carries
   (time, caller, call name, the resources it lists) and claims nothing about
   what changed.

## Decision

Option 3.

- Rule set version 14 adds rules for every call named above (45 calls in
  all, with their obvious counterparts) and the entity types they need.
- A successful (no `errorCode`) management write with `readOnly` false and no
  rule becomes one row per resource ARN in the record's `resources` list, or,
  when it names none, one row on
  `arn:<partition>:simplechange:<region>:<account>:no-rule/<eventSource>/<eventName>`.
  `simplechange` is not an AWS service, so such a subject never shares a key
  with a real resource. The row has entity type `no_rule`, action `update`
  and the path `*` ("something changed, the log does not say what"), and the
  actor and attribution every row gets. An IAM role, user or group ARN from
  `resources` is keyed by name with its path kept, as rules key them, so the
  row joins that role's timeline. When a no-rule row names a resource that
  also has rows with rules, the entity keeps the type from those rows.
- A successful write whose rule cannot name its subject from the record (a
  field missing, or a shape the rule does not expect) is kept the same way
  rather than dropped.
- Not kept as timeline rows: failed calls (they changed nothing), data
  events (object reads and writes, function invokes are not configuration,
  and their volume would swamp the timeline), AWS service events, and records
  without a `readOnly` flag (older records: they are not presumed to be
  writes). Except for data events, each is stored once as a dropped write
  with its reason and shown beside the Unexplained headline (ADR-0012).
- `ignored_calls` in the rule set lists known noise, each with a why, reviewed
  like a rule. Ignored calls are counted (`ingest.events_ignored`), never
  written as rows or dropped writes, and named on the Unexplained page as not
  counted (ADR-0012). A call cannot have a rule and be ignored; loading fails.
- Telemetry: `ingest.events_unclassified` still counts every write with no
  rule, so the number stays comparable across versions; the new
  `ingest.events_no_rule` counts those kept as rows.

## Consequences

- A change no rule covers now shows on the timeline and, as an unexplained
  change, on the Unexplained page, with who made it. Its before and after
  values are unknown, and any later value on that resource is unknown until a
  rule sets it again (the `*` path), which is the honest reading.
- Unknown high-volume writes that are not on the ignore list become rows.
  The ignore list is expected to grow from the names in
  `unclassified_event_names`, one reviewed entry at a time.
- Some new rules read request shapes that have not been checked against a
  captured record (`ModifySecurityGroupRules`, `AssociateIamInstanceProfile`'s
  query shape, S3 account Block Public Access). Their `why` says so; if the
  shape differs, the call is still kept as a no-rule row rather than lost.
- Every added call has a test record shaped as the AWS API reference
  documents its request (CloudTrail logs the members in camelCase; EC2's
  newer calls a PascalCase `*Request` wrapper), including the forms with
  optional members left out or given the other documented way (stack
  instances by organizational unit, a stack or trail named by ARN, an IPv6
  or prefix-list route). Those records are synthetic: they check that a
  rule reads the documented shape, not that every service logs it so.

## Addendum: a deployment can change the ignore list

The reviewed list cannot know every account's traffic: a workflow engine's
task callbacks or a registry's layer uploads can be most of one account's
writes and none of another's. The config file's `ignored_calls.add` and
`ignored_calls.keep` (docs/config.md) add calls to the list or keep calls
on it, for that deployment only. A call with a detailed rule still cannot
be ignored. Each ignored call stays counted by name
(`ignored_event_names` in telemetry, and a line after the ingest summary),
so what the list leaves out is always visible. Rule set version 18 adds the
Step Functions task callbacks and the ECR layer-upload calls to the
reviewed list; the calls that start a workflow (`StartExecution`) and
publish an image (`PutImage`) are kept.
