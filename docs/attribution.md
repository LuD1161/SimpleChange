# Attribution: who made a change, through which path, and was it planned in code

Status: accepted, board tasks T026, T027, T029 and T030. The rule table, generated from the code, is in [attribution-rules.md](attribution-rules.md).

## Context

A timeline row says what changed. A reviewer also needs to know who made the change, whether it came through the console, the API, CI or an AWS service, and whether code planned it. CloudTrail gives a caller identity. That identity is often a role session whose name the caller chose, and that name proves nothing.

ADR-0002 keeps rows as facts. People are resolved only when the timeline is read. Attribution follows the same rule: it is a read-time engine (`internal/attrib`) over stored rows and stored STS sessions. Nothing it decides is written back.

## Options

- **A. Score every signal and add up the weights.** Flexible, but a pile of weak signals (a session name, a tag, a console user agent) could add up to "high". The reason for a result would be hard to explain.
- **B. An ordered list of rules. The first rule that matches decides, and its confidence comes from the strength of its evidence.** Each result names one rule and lists the evidence that rule read.

Decision: **B**.

## How rules combine

Rules are tried in the order shown in the generated table. Proven identities come first: AWS services, root, the platform's own remediation role, Identity Center sessions, and OIDC or SAML sessions whose issuing call was read. Weaker identities come after them: the session-name convention, a known CI role, IAM user owner tags. When nothing matches, the result is **unattributed**, with a reason.

- **Unattributed is a result, not a gap.** It always carries a reason (`self_asserted_session_name`, `iam_user_no_owner`, and so on) and the evidence that was there. The engine never turns weak evidence into a low-confidence name. The harness gate `guesses = 0` enforces this.
- **Sessions are joined by access key, at read time.** Ingest stores every successful STS credential call as a session fact. The fact holds the key, the issue and expiry times, the caller, and the OIDC or SAML subject; the session token is never stored. A later call's `accessKeyId` is joined to its session when the timeline is read. A call that arrived before its `AssumeRoleWithWebIdentity` record therefore resolves on the next read, with no reprocessing. A call dated before its session was issued is not joined. A call dated after expiry is joined, with a note in the evidence: key ids are unique, and AWS refuses expired keys.
- **Role chains are walked to their origin.** For an `AssumeRole` session, the engine attributes the caller of the `AssumeRole` instead, up to 5 hops, and lists each hop in `via`. The result is capped at medium, because each hop shows only the role that hop assumed.

## How confidence is decided

| Confidence | Meaning | Rules |
|---|---|---|
| high | A party that the caller cannot choose (AWS, the identity provider, the OIDC token) names the actor. | aws_service, root, platform_role, sso_session, github_oidc, saml_session |
| medium | The actor is known through something the caller influenced: a chain of sessions, a session name following a convention, a CI role. | role_chain, web_identity, github_session_name, ci_role |
| low | An administrator's label: an IAM user's owner or email tag. | iam_user_owner_tag |
| none | Unattributed, with a reason. | unattributed |

### Identity Center sessions

A session counts as Identity Center at high confidence only in two cases:

- its issuer role is under the reserved path `/aws-reserved/sso.amazonaws.com/` with an `AWSReservedSSO_` name. Only Identity Center can create roles there, and Identity Center sets the session name to the user name.
- `onBehalfOf.userId` and `identityStoreArn` are present. They prove the user directly.

A role that is merely *named* `AWSReservedSSO_...` somewhere else proves nothing and is unattributed. This rule names the person for the reader. ADR-0002's person resolution decides something different: whether two identities may be *merged* into one person. Merging still needs `onBehalfOf`. The reserved path is confirmed against real IAM (T035, [real-cloudtrail-shapes.md](real-cloudtrail-shapes.md)); the session-name assumption is still to be checked on a real Identity Center sign-in.

### GitHub Actions

`AssumeRoleWithWebIdentity` from `token.actions.githubusercontent.com` gives `repo:<owner>/<repo>:ref:<ref>` or, for repos created, renamed or transferred after 2026-07-15 and for repos that opt in, the immutable `repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref>`. Both forms give the repo as `owner/repo` and the ref, at high confidence. The immutable form also gives `owner_id` and `repo_id`, which GitHub never reuses, so they tell a re-created repo apart from the old one ([real-cloudtrail-shapes.md](real-cloudtrail-shapes.md)). If the issuing call was not read, a session name following `gha@<owner>@<repo>@<commit>` gives the repo at medium. Without either, the result is the CI role at medium, as automation.

## Path, ClickOps and planned in code

- **Path:** `aws_service`, `console`, `ci`, or `api`. Console detection uses the top-level `sessionCredentialFromConsole` field. The user agent is used only for records older than event version 1.08, which lack that field.
- **ClickOps:** a successful write made from the console. `ClickOpsManaged` marks the case that matters most: a console write to a resource that code manages.
- **Managed in code / planned in code:** `yes`, `no` or `unknown`. These read a Terraform state index (T028). The index does not exist yet, and its stub answers `unknown`, so no result claims "not in code" without evidence. The harness uses a test-only index built from the generator's state files.

## Measurement

`make harness-attribution` scores the engine against SimpleEvents labels and appends one line to `out/attribution-score.jsonl`. Each line records the generator version, arguments, commit and machine, and gives:

- precision per rule and recall per truth kind;
- the unattributed rate;
- ClickOps and planned-in-code precision and recall;
- the same actors scored with M1 identity resolution, as the "before" baseline.

Per-rule counters, session joins and misses, and chain hops go to the run's telemetry summary under `attribution` (see [telemetry.md](telemetry.md)). `make bench` compares the engine with telemetry on and off.
