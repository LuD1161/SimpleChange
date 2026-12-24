# ADR-0003 (SimpleChange): the entity change timeline stores facts and derives the rest when read

## Status

accepted (2026-12-10)

## Context

SimpleChange shows a **change timeline for each AWS entity** it sees in CloudTrail. Each row says when the change happened, which source reported it, who made it and what changed. For example: an S3 bucket is created, its policy is updated, a lifecycle rule is set, the policy is updated again, then the bucket is deleted.

The timeline is filled in two ways: **backfill** from log files the operator already has, and **live** from a stream of new events. Events arrive late, out of order and more than once. A backfill can bring in history that is older than rows already stored. The design must give the same answer whichever order the events arrive in.

## Options

- **A. Store each change with everything worked out at ingest:** the person behind it, which lifetime of a reused name it belongs to, and the value before the change. Reads are simple. But a late backfill page can make any of those answers wrong, and fixing them means rewriting stored rows.
- **B. Store only what the source record says, and work out everything a later event can change when the timeline is read.** Reads do more work. Stored rows are never wrong, and a late event fixes the view without a rewrite.
- **C. Store a full state snapshot of each entity per change.** This answers "what did it look like at time T" directly. But CloudTrail records actions, not full state, so most snapshots would be guesses.

## Decision

**Option B: store facts, derive interpretations.** A row stores only what the source record says. These are worked out when the timeline is read, never frozen at ingest:

- which lifetime of a reused name a row belongs to (incarnations);
- what the value was before a change;
- who the actor is, as a person or as a suggestion.

Full state snapshots (option C) are not built.

### The row

One row per entity changed by one source event (`internal/timeline`). Its main fields:

| Field | Meaning |
| --- | --- |
| `subject` | The entity that changed, as the source names it, such as an ARN. |
| `occurred_at` | Event time from the source. The timeline sorts on this. |
| `observed_at` | When SimpleChange read the event. |
| `source`, `source_tenant`, `source_event_id` | For example `aws.cloudtrail`, account `111111111111`, and the CloudTrail `eventID`. |
| row key | `(org_id, source, source_tenant, source_event_id, subject)`. One event can change several entities, and each gets its own row. The tenant guards against two accounts reusing an event ID. |
| `outcome` | `success` or `failure`. Failed calls are stored, because a run of denied attempts is worth seeing. They never move a value or start or end a lifetime. An `AccessDenied` record has no `requestParameters`; when its `errorMessage` has the standard form `User: <arn> is not authorized to perform: <action> on resource: <resource>` for the call's own action, the resource is the subject and the row says so in `subject_from` (`errorMessage`). No other error text is read. |
| `action` | A normalized verb such as `create`, `update` or `delete` (see "Actions"). |
| `source_action` | The source's own name for the call, such as `PutBucketPolicy`. |
| `changed` | A list of `{path, op, after, after_known}`. **No before value is stored.** `after_known` is false when the record does not carry the new value. |
| `actor` | Who made the call, exactly as the record states it: the source identity, any name the caller chose (such as an `AssumeRole` session name), and the record fields that support a link. **No person is stored.** |
| `related` | Other entities the change touches, such as the group a user was added to. |
| `normalizer_version` | The version of the rule set that wrote the row. Normalizing an event again replaces all of its rows at once. |
| `ingest_mode` | `backfill` or `live`. Both use one write path; the mode is kept only so the two can be measured apart. |

### Which calls are changes

A rule set in the repository (`internal/rules/aws_cloudtrail.json`, rendered in [aws-cloudtrail-rules.md](../aws-cloudtrail-rules.md)) says for each CloudTrail call whether it is a change, its action, and which fields give the subject, the related entities and the new values. Reads and logins are not changes. A write the rule set does not list is counted as unclassified in telemetry. Since [ADR-0011](0011-writes-with-no-rule.md), a successful management write among them is also kept as a `no_rule` row that names the time, the caller, the call and any resource the record lists, and says nothing of what changed, so a gap is visible on the timeline as well as in a number, never as a guessed change. A short, reviewed ignore list keeps agent heartbeats and inventory reports out.

### Actions

Every row is a sentence: the `subject` is the entity, and `action` says what happened to it. **Decision:** the action is one of three verbs, `create`, `update` and `delete`. What changed is carried by the row's paths (for example `attachedPolicies + <arn>` or `members - <user>`), not by a richer verb. There is no `read` verb, because reads change nothing.

The rule set is checked against these three verbs when it loads (`timeline.Actions`). Since rule set v12, the calls that once had richer verbs are updates on their parent with a path: a user's console password (`loginProfile`), an MFA device on a user (`mfaDevices`), group membership (`groups` on the user and `members` on the group), and a trail's logging switch (`logging`). A trail's stop windows are read from the value of its `logging` path (false for `StopLogging`, true for `StartLogging`) and from `DeleteTrail`, so rows stored by older rule sets, which carried `disable` and `enable`, read the same.

- A setting of an entity, such as a bucket policy, a role's attached policies or a security group's rules, is a path on that entity, not an entity of its own.
- A thing with its own ID and its own lifetime is an entity, even when it belongs to another. An IAM access key is one: `CreateAccessKey` is `create` on the key, `UpdateAccessKey` is `update` with path `status`, `DeleteAccessKey` is `delete`, and the user the key belongs to goes in `related`. A failed key call that names no key (a failed create, a denied record) is kept on the user as a failed `update` of `accessKeys`; like every failed row it changes nothing. `timeline show` for the user lists the key's rows too, marked with the key they are on; they are read at show time from `related` and are not the user's rows, so they never start or end its lifetimes, never give its before values, and export and attribution do not see them.
- Only `create` and `delete` drive lifetimes, so they must mean exactly "this entity began" and "this entity ended". A `create` on the wrong entity would split that entity's history in two.
- A call that links two entities, such as adding a user to a group, writes a row on each, each listing the other in `related`.

### Entity keys and IAM paths

An entity's key is `aws:` followed by its ARN, normalised so that every spelling of one resource gives one key (`internal/entitykey`). An IAM access key has no ARN, so its subject is its access key id and its key is `aws:` followed by that id; access key ids are unique across AWS. Two spellings that gave two keys would split one history in two. An IAM role, user or group is one entity per name per account, so **the IAM path is not part of the key**: the key is built from the name-only ARN, such as `arn:aws:iam::111111111111:role/<name>`. Only the `CreateRole`, `CreateUser` and `CreateGroup` responses carry the path; later calls name the role, user or group alone. The create row records the path as a fact (`subject_path`). When reading, each lifetime gets its full ARN from its own create. A role deleted and recreated under another path is one entity with two lifetimes, each with its own ARN. A lifetime whose create was not read is marked "path not known".

### Reused names: lifetimes (incarnations)

Some names can be reused after deletion: S3 buckets, and IAM roles, users and groups. Each entity's timeline is split into incarnations, one per lifetime, from a `create` to a `delete`.

- **Worked out when reading, never stored.** A stored sequence number breaks when a backfill lands after live data: a bucket deleted on day 20 and recreated on day 21, read live from day 30, would first be numbered as lifetime 1, and is really lifetime 2.
- A lifetime's ID is the `occurred_at` of its `create`. A lifetime that started before the oldest log read gets `unknown-start:<first row time>`. That ID moves when a backfill brings an earlier row, so links point at `(subject, time of a row)`, never at a lifetime ID.
- A successful row after a `delete`, with no `create` in between, starts a new lifetime. The create was missed, so the row is never added to the deleted lifetime.
- Only successful rows start or end a lifetime.
- A failed row belongs to the lifetime open at its time. When it shares its second with a successful create or delete of the entity, it goes in the lifetime that create starts or that delete ends, and it is flagged `order_ambiguous`, because the log cannot say whether it ran inside. A failed row with no lifetime around it is shown outside any lifetime.

### Ordering, and rows in the same second

- The order inside one source is `(occurred_at, source, source_event_id)`. Nothing depends on arrival order.
- **CloudTrail records whole seconds,** and Terraform can write the same bucket twice in one second. The `source_event_id` tie-break is arbitrary, so it is not used for anything that depends on order. Every successful row of one entity that shares a second with another is flagged `order_ambiguous`.
- Inside such a second, creates and deletes alternate, starting with a delete when a lifetime is open. That is the only possible order, because a name cannot be created while it exists or deleted while it does not.
- When two rows write one path in the same second, neither before value names a single row. Each before is reported as unknown, and the timeline export lists the possible earlier rows (`before_candidates`). Adds to one collection in one second commute, and so do removes, so they keep their before values; they are still flagged.

### The value before a change

- CloudTrail write events often carry the new value (`PutBucketPolicy` carries the policy). That is stored as `after`.
- **The before value is never stored.** It is derived when reading from the previous successful row in the same lifetime that wrote the same path, and only if the entity's streams are covered with no gap between the two rows. Across a gap the before value is unknown, with the reason `coverage_gap`, because a change inside the gap may have been missed. In a lifetime that began before the log, it is unknown with the reason `lifetime_start`.
- A write of a parent path sets the paths under it. `CreateLoginProfile` writes `loginProfile`, so a later `UpdateLoginProfile` of `loginProfile/credential` has that row as its before: set, value not in the log. A collection add or remove of one member sets only that member's paths (`accessKeys + <id>` sets `accessKeys/<id>/status`). The later of the path's own write and its parents' writes wins.
- When the record only says that something changed, the row has `changed: [{path: "*", after_known: false}]`.

### Coverage: what the logs read can claim

- Coverage is tracked as intervals per stream: source, account, region and event class (management or data events). Each interval is backfilled, not backfilled yet, or failed, with a reason.
- **Coverage is never claimed across a real gap.** Without a known window, a file claims each stream from its earliest to its latest event. Files read together join into one claim only when the next file starts no later than the previous one ends, allowing for the widest gap between events that the files already span inside. An October file and a December file say nothing about November. When the operator knows the window an export covers, they state it (`--window-from`, `--window-to`), and that window is claimed instead.
- **A stopped trail is a gap unless something shows the account was still recorded.** A stop window runs from a `StopLogging` or `DeleteTrail` to the next `StartLogging`, or stays open. The log does not say which trail feeds the store, so the window is a gap for every entity in the account unless:
  - another trail of the account was logging over the whole window; or
  - the stream delivered events of the account strictly inside the window (events in the stop's or the restart's own second do not count); or
  - the stopped trail's `CreateTrail` is in the log, and the stream delivered events of the account before that creation, so another trail fed it.

  When SimpleChange cannot tell, it warns: the window stays a gap. The evidence is stored as `events_seen` intervals, which claim no coverage themselves.

### Who the actor is

- **The record is the only proof.** SimpleChange links an actor to a person at high confidence only when an IAM Identity Center session carries both `onBehalfOf.userId` and the `identityStoreArn`. The person key is derived from those two values when reading, and is never stored in a row.
- **A role name is not proof.** Anyone allowed to create roles can name one `AWSReservedSSO_...`.
- **A self-asserted name never becomes a person.** An `AssumeRole` session name is chosen by the caller (`--role-session-name alice@example.com`). It is shown as a low-confidence suggestion labelled "self-asserted", and it is never merged with anything.
- Linking several identities (aliases) to one person is not done here.

Attribution (who made a change, through which path, and whether code planned it) builds on this with its own rules; see [attribution.md](../attribution.md).

### Secret values

A change whose value is a secret stores a hint (length, a few edge characters, and a keyed fingerprint), never the value. See [secret-hints.md](../secret-hints.md).

## Consequences

- **Easy:** a late backfill page or a late event fixes lifetimes and before values without rewriting a row. Backfill and live cannot drift apart, because they share one write path. The "Unexplained changes" page is a filter over the same rows.
- **Hard:** reads do more work: lifetime grouping, before values and coverage checks. That cost is measured by the benchmarks and the read telemetry.
- **Known limits:**
  - Coverage is only as good as the declared streams. If an entity type misses a stream that can write one of its paths, a before value can look continuous when it is not.
  - Rows in the same second cannot be ordered from the log; they are flagged, never silently ordered.
  - A stop window shorter than two seconds can only be cleared by the other-trail or trail-creation evidence. If the other trail that fed the stream stops without that stop being in the log, a window can be cleared wrongly.
  - CloudFormation calls that accept a bare stack name (`SetStackPolicy`, `DeleteStack`) do not carry the stack ID, so their rows name the stack without its ID.
- **Revisit if** users mostly ask "what did this look like at time T" (then add state snapshots), or read-time work cannot keep reads fast (then cache derived views and keep the stored rows as they are).
