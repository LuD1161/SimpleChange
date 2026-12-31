# Attribution: who made a change, through which path, and was it planned in code

Status: accepted. The rule table, generated from the code, is in [attribution-rules.md](attribution-rules.md).

## Context

A timeline row says what changed. A reviewer also needs to know who made the change, whether it came through the console, the API, CI or an AWS service, and whether code planned it. CloudTrail gives a caller identity. That identity is often a role session whose name the caller chose, and that name proves nothing.

The timeline keeps rows as facts, and people are resolved only when the timeline is read ([ADR-0003](adr/0003-entity-change-timeline.md)). Attribution follows the same rule: it is a read-time engine (`internal/attrib`) over stored rows and stored STS sessions. Nothing it decides is written back.

## Options

- **A. Score every signal and add up the weights.** Flexible, but a pile of weak signals (a session name, a tag, a console user agent) could add up to "high". The reason for a result would be hard to explain.
- **B. An ordered list of rules. The first rule that matches decides, and its confidence comes from the strength of its evidence.** Each result names one rule and lists the evidence that rule read.

Decision: **B**.

## How rules combine

Rules are tried in the order shown in the generated table. Proven identities come first: AWS services, root, your own remediation automation's role (registered with `--platform-role`), Identity Center sessions, and OIDC or SAML sessions whose issuing call was read. Weaker identities come after them: the session-name convention, a known CI role, IAM user owner tags. When nothing matches, the result is **unattributed**, with a reason.

- **Unattributed is a result, not a gap.** It always carries a reason (`self_asserted_session_name`, `iam_user_no_owner`, and so on) and the evidence that was there. The engine never turns weak evidence into a low-confidence name. The harness gate `guesses = 0` enforces this.
- **Sessions are joined by access key, at read time.** Ingest stores every successful STS credential call as a session fact. The fact holds the key, the issue and expiry times, the caller, and the OIDC or SAML subject; the session token is never stored. A later call's `accessKeyId` is joined to its session when the timeline is read. A call that arrived before its `AssumeRoleWithWebIdentity` record therefore resolves on the next read, with no reprocessing. A call dated before its session was issued is not joined. An AWS access key ID can appear again on a later, unrelated session, so the key alone does not decide: a session that assumed a different role than the one that made the call (its `sessionIssuer`, compared by account and role name, ignoring path and case) is set aside, and the call is treated as if no session issued its key, so the session-ARN rules below can still find it, at low confidence. The evidence names the session set aside. Sessions that assume no role (`GetSessionToken`, `GetFederationToken`) are not checked. A call dated after expiry by the same role is joined, with a note in the evidence: AWS refuses expired keys, so the record points at a clock or data problem.
- **A role session whose key has no session may be joined by its exact session ARN.** When no stored session issued the call's access key and no other rule named an actor, the engine looks for stored sessions with the call's exact assumed-role ARN that were valid at the call's time. With exactly one, the call is joined to it (rule `session_arn_match`, capped at low, the evidence saying the match is by ARN). With more than one, role session names can be reused, so the engine does not pick one. It attributes each candidate instead: when every one leads to the same actor (a workload that renewed its web identity session holds two valid sessions with one name, both from one service account), the call is named under rule `session_arn_agree`, capped at low, with the sessions listed in the evidence. When any leads to another actor or to none, the call stays unattributed with reason `ambiguous_session_arn`, and the evidence lists the actor each candidate leads to ([ADR-0013](adr/0013-session-arn-fallback-join.md#addendum-candidates-that-agree)).
- **Role chains are walked to their origin.** For an `AssumeRole` session, the engine attributes the caller of the `AssumeRole` instead, up to 5 hops, and lists each hop in `via`. The result is capped at medium, because each hop shows only the role that hop assumed. When the origin is an AWS service that assumed a role (a Lambda function's execution role), the service stays the actor and the role is in `via`, in the evidence, and beside the service on the Unexplained page ("the AWS service lambda.amazonaws.com (acting as role orders-fn-exec)").

## How confidence is decided

| Confidence | Meaning | Rules |
|---|---|---|
| high | A party that the caller cannot choose (AWS, the identity provider, the OIDC token) names the actor, or a person recorded who used the credentials (a manual row, `simple-change actor set`). | manual, aws_service, root, platform_role, sso_session, github_oidc, saml_session |
| medium | The actor is known through something the caller influenced: a chain of sessions, a session name following a convention, a CI role. | role_chain, web_identity, github_session_name, ci_role |
| low | An administrator's label (an IAM user's owner or email tag), or a session found by its name rather than its key. | iam_user_owner_tag, session_arn_match, session_arn_agree |
| none | Unattributed, with a reason. | unattributed |

### Identity Center sessions

A session counts as Identity Center at high confidence only in two cases:

- its issuer role is under the reserved path `/aws-reserved/sso.amazonaws.com/` with an `AWSReservedSSO_` name. Only Identity Center can create roles there, and Identity Center sets the session name to the user name.
- `onBehalfOf.userId` and `identityStoreArn` are present. They prove the user directly.

A role that is merely *named* `AWSReservedSSO_...` somewhere else proves nothing and is unattributed. This rule names the person for the reader. The timeline's person resolution ([ADR-0003](adr/0003-entity-change-timeline.md)) decides something different: whether two identities may be *merged* into one person. Merging still needs `onBehalfOf`. The reserved path is confirmed against real IAM ([real-cloudtrail-shapes.md](real-cloudtrail-shapes.md)); the session-name assumption is still to be checked on a real Identity Center sign-in.

### GitHub Actions

`AssumeRoleWithWebIdentity` from `token.actions.githubusercontent.com` gives `repo:<owner>/<repo>:ref:<ref>` or, for repos created, renamed or transferred after 2026-07-15 and for repos that opt in, the immutable `repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref>`. Both forms give the repo as `owner/repo` and the ref, at high confidence. The immutable form also gives `owner_id` and `repo_id`, which GitHub never reuses, so they tell a re-created repo apart from the old one ([real-cloudtrail-shapes.md](real-cloudtrail-shapes.md)); the Unexplained changes API returns them as optional `owner_id` and `repo_id`. If the issuing call was not read, a session name following `gha@<owner>@<repo>@<commit>` gives the repo at medium. Without either, the result is the CI role at medium, as automation.

### Kubernetes service accounts

A pod that uses IAM roles for service accounts opens its session with `AssumeRoleWithWebIdentity`, and the token subject the cluster signed names its account: `system:serviceaccount:<namespace>:<name>`. The actor is `<cluster issuer>:<subject>` under rule `web_identity`, since two clusters can each have the same namespace and account.

`timeline export` links a change to that account (`actor.entity_key`) only when the change's own access key was issued by such a session. A session found by its ARN, a session name, or a role the pod assumed afterwards makes no link; a change whose session began before the logs that were read has none either, nor has one dated after its session expired. Export after an ingest has finished: a running one may have stored a change before the session that made it. Changes by other web identities (GitHub Actions among them) are attributed as above but not linked in the export: the predictions format has no key for them.

## Your own remediation's changes

If you run remediation automation of your own, register its role by ARN (`--platform-role arn:aws:iam::<account>:role/<name>`, once per account). A session whose issuer is a registered ARN is attributed to that role (actor kind `platform`, rule `platform_role`, high) and the result carries `actor_is_platform: true`, so detection can ignore your remediation's own fixes. The match is on the full ARN: a role with the same name in another account, or under another path, does not match.

## Path, ClickOps and planned in code

- **Path:** `aws_service`, `console`, `ci`, or `api`. Console detection uses the top-level `sessionCredentialFromConsole` field. S3 records never carry that field, so on S3 the console's `additionalEventData.referrer` and its user agent (a browser agent in brackets, or the S3 console's own `[S3Console/…]` on older records) are read instead. Otherwise the user agent is used for records older than event version 1.08, which lack the field, and in one case from 1.08 on: some console calls (IAM among them) are logged without the field, so an IAM Identity Center session calling from a browser (a `Mozilla/` user agent, no `invokedBy`) on a record without the field is read as a console call too, with `clickops_confidence` `medium` and the reason in the evidence. Every other ClickOps result has `clickops_confidence` `high`. Amazon Cognito calls never count on a user agent alone, since an application's own web front end calls Cognito from a browser. Sign-in steps (`GetSigninToken`, `SwitchRole`, Identity Center's `Federate`, `GetRoleCredentials` and `CreateToken`) are not changes, so they are never ClickOps; `Federate` and `GetRoleCredentials` are still read as sessions. An unlisted `List…` or `Describe…` call is a read even when AWS logs it with `readOnly` false. Console user agents are the sign-in and console service names, a browser, and a service console's own product token (`S3Console/…`, `AWS<Service>Console/…`); SDK and CLI agents never match. When the management account's trail is read too, an IAM Identity Center session is joined to the sign-in that started it: `Federate` (console) or `GetRoleCredentials` (CLI or SDK) for the same identity-store user, account and permission set, within 5 seconds of the session's creation. A session joined to `Federate` is a console session on every service; without the management account's records, or when both kinds fall in the window, the record's own signals decide as above ([ADR-0009](adr/0009-sso-sign-ins-from-the-management-trail.md)).
- **Through an AWS service:** a record whose `userIdentity.invokedBy` names an AWS service (`cloudformation.amazonaws.com` for a stack operation, or `AWS Internal`) was sent by that service with the identity's credentials. The result carries `invoked_by`, its path is `aws_service` unless the record shows a console or CI session, and the evidence names the service and the identity's ARN. Nothing else changes: the actor, rule and confidence are those of the identity, an unattributed identity stays unattributed with the same reason, and the evidence says that who started the service's operation is not in the record. An identity of type `AWSService` is the service itself (rule `aws_service`) and has no `invoked_by`. An identity of type `AWSAccount` with `invokedBy` naming a service (CloudFormation StackSets assume their execution role this way) is that service acting for the named account: unattributed with reason `aws_service_for_account`, and the evidence says the service made the call. Only an `AWSAccount` caller without `invokedBy` is "another account" (`cross_account_caller`), and the evidence names the account whose own CloudTrail would show who acted.
- **ClickOps:** a change someone made by clicking in the AWS console, not through code. Precisely: a successful write whose path is `console`. Whether code manages the resource does not matter: a console write to a resource no Terraform state declares is ClickOps too, and so is a console write by the root user. A failed call from the console has path `console` but is not ClickOps, because it changed nothing; its evidence says so.
- **ClickOps on code:** the narrower case that matters most, a ClickOps write to a resource that code manages (`ClickOpsManaged` in the code, `clickops_on_code` in telemetry and the harness score). It is ClickOps plus managed in code, not a different meaning of ClickOps.
- **Managed in code / planned in code:** `yes`, `no` or `unknown`. These read the Terraform state index (`internal/tfstate`, below). A CI write to a resource in state is planned in code; a console write to one is ClickOps on code, with the resource's Terraform address in `code_address` and in the evidence.

## The Terraform state index

The states to read are listed in the config file ([config.md](config.md)): local paths, or `s3://bucket/key` for S3 backends, read with GetObject only and the AWS SDK default credential chain ([ADR-0002](adr/0002-aws-sdk-for-terraform-state-in-s3.md)). They are read once when a command that attributes starts. A scheduled refresh, and a refresh when the state object changes, are later work. A state that cannot be read fails the command instead of being skipped.

- **Only arn, id, type and address are kept.** The decoder skips every other attribute, so passwords, keys and tokens in state are never decoded into a value, kept, logged or written. The raw state is read whole and buffered while it is parsed, and memory use is about two to three times the state's size; there is no size cap yet. An `arn` or `id` the state marks sensitive is dropped as well. Each state's serial and lineage are recorded, and reported in telemetry.
- **Lookup is by ARN,** normalised the same way timeline subjects are. An IAM role's path in state does not stop a match with the name-only ARN CloudTrail rows carry. When the state has no `arn` for a resource, a fixed table of types (security groups, instances, buckets, IAM roles and others; see [config.md](config.md)) is matched by Terraform type and id. Such a match never crosses accounts: a resource whose `arn` in state names an account stands only for changes in that account, so a role named `deploy` in one account is not reported as managed in code for a same-named role in another account that the same state covers.
- **Unknown stays unknown.** Each state covers a set of accounts: the config's `accounts`, or, when that is omitted, the accounts in the ARNs of its resources. A resource is judged by its ARN's account, or by the account the change was made in when the ARN has none (S3 buckets). A miss in a covered account is `no`, "not in code". A resource in an account no state covers stays `unknown`, so the Unexplained changes page's "not managed in code" filter only lists changes there is evidence for. With no config, every answer is `unknown`, as before.
- **Data sources are not managed.** A resource that Terraform only reads (`mode: data`) is not indexed.

## Measurement

`make harness-attribution` scores the engine against SimpleEvents labels and appends one line to `out/attribution-score.jsonl`. Each line records the generator version, arguments, commit and machine, and gives:

- precision per rule and recall per truth kind;
- the unattributed rate;
- ClickOps and planned-in-code precision and recall;
- the same actors scored with the plain identity resolution (`view.Resolve`), as the "before" baseline.

Per-rule counters, session joins and misses, and chain hops go to the run's telemetry summary under `attribution`. The state index's counters (states read, instances indexed, lookups, hits, misses and unknowns, fetch and parse time) go under `terraform_state`, and each state's source, serial and lineage under `terraform_states` (see [telemetry.md](telemetry.md)). `make bench` compares the engine, and state lookups, with telemetry on and off.

The harness builds its index from the generator's state files with the same `internal/tfstate` code the CLI uses.
