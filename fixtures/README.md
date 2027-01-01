# Fixtures

Synthetic test data for SimpleChange's normalizer and attribution tests. Everything here is generated, none of it is real: accounts are `111111111111` and `222222222222`, emails end in `@example.com`, IPs are in the RFC 5737 documentation ranges, and access keys contain `EXAMPLE`.

## CloudTrail (`cloudtrail/`)

24 CloudTrail records (eventVersion 1.10), each with an expected-attribution sidecar:

- `<name>.json` is one raw CloudTrail record, exactly as the generator wrote it.
- `<name>.expected.json` is what a perfect attribution engine would conclude for that record. It is mapped from the generator's ground-truth label, not written by hand.

### Sidecar fields

| Field | Meaning |
|---|---|
| `event_id` | `eventID` of the record next to it |
| `scenario` | The generator scenario the event comes from (`baseline` is routine traffic) |
| `why` | One line on what the record shows |
| `write` | The change is state-changing |
| `actor` | `kind` (`person`, `repo`, `aws_service`, `platform`, `root`, `none`) and `value` (an email, `repo@ref`, a service or role name; `null` for `none`) |
| `confidence` | `high`, `medium`, `low` or `none`: how sure a perfect system could be |
| `clickops` | The write was made from the AWS console, by clicking, not through code. Whether code manages the resource does not matter: a console write to a resource Terraform does not manage is ClickOps too |
| `planned_in_code` | A write to a Terraform-managed resource by a CI role. `null` for reads |
| `actor_is_platform` | The actor is your own remediation automation's role (registered with `--platform-role`) |
| `via` | Role hops walked to reach the person (role chaining only) |
| `session_name` | Session name that looks like a username but is not evidence of one |
| `detections` | Detection ids the generator expects the event to trigger, for reference. SimpleChange does not read them |

`clickops` is read from the record alone (its console signal), so any test can reproduce it. `planned_in_code` depends on Terraform state, which a single record does not contain. The generator labels it against its own fictional company's state, so a test that feeds a record alone cannot reproduce it; supply the matching managed-resource set.

### Scenarios

| Fixture | What the record shows | Expected attribution | Why |
|---|---|---|---|
| `sso_console_login` | SSO console sign-in as an `AWSReservedSSO_*` role session, with `tlsDetails` | person `amara.okafor@example.com`, high | Session name is the SSO user; `AWSReservedSSO_` roles are issued only to a signed-in person |
| `sso_cli_describe` | `DescribeVpcs` from an SSO ReadOnlyAccess session (aws-cli user agent, no console flag) | person `seun.adeyemi@example.com`, high; read | Same rule; a read, so `planned_in_code` is null |
| `sso_cli_write_not_managed` | `PutBucketVersioning` from an SSO PowerUserAccess CLI session | person `fatima.alsayed@example.com`, high; clickops false, planned false | Person is known; no console flag and the bucket is not Terraform-managed, so neither flag applies |
| `clickops_console_signin` | SSO console sign-in that precedes the ClickOps change | person `emily.carter@example.com`, high | SSO session name |
| `clickops_console_write` | `AuthorizeSecurityGroupIngress` with top-level `sessionCredentialFromConsole: "true"` on a Terraform-managed security group | person `emily.carter@example.com`, high; **clickops true**, planned false | Console session writing to a managed resource. Also triggers `unplanned_change_managed_resource` and `security_group_open_world` |
| `gha_oidc_assume_role` | `AssumeRoleWithWebIdentity` by the GitHub OIDC provider; `subjectFromWebIdentityToken` is `repo:example-org/infra:ref:refs/heads/main` | repo `example-org/infra@refs/heads/main`, high | The OIDC subject names repo and ref |
| `gha_oidc_followup_put_role_policy` | `PutRolePolicy` by the role session the record above created (same access key id) | repo `example-org/infra@refs/heads/main`, high; **planned_in_code true** | Resolved by walking back to the `AssumeRoleWithWebIdentity` that issued the session key; CI role writing to a managed role. The record alone only shows the CI role |
| `gha_oidc_followup_update_function_code` | `UpdateFunctionCode` from the same CI session | repo `example-org/infra@refs/heads/main`, high; planned_in_code true | As above |
| `terraform_ci_role_write` | `PutParameter` by `github-actions-terraform` (Terraform user agent), outside an incident | repo `example-org/platform-api@refs/heads/main`, high; planned_in_code true | Same CI role. Its session's `AssumeRoleWithWebIdentity` is not in this set, so a consumer that has only this record knows just the CI role and should say so with lower confidence |
| `iam_user_key_describe` | `DescribeInstances` by IAM user `deploy-legacy` with a long-lived `AKIA...` key, refused with `Client.UnauthorizedOperation` | person `priya.sharma@example.com`, low; read | The key is mapped to a person through the user's owner tag, which is not in the record; an IAM-user key mapped to a person through a tag is rated low |
| `iam_user_key_create_user` | `CreateUser` by a long-lived IAM user key | person `priya.sharma@example.com`, low; planned false | Same mapping. Triggers nothing by itself here; the full sequence is the `iam_privilege_escalation` scenario |
| `iam_user_key_create_access_key` | `CreateAccessKey` by the same kind of key | person `priya.sharma@example.com`, low; planned false | Same mapping |
| `iam_user_key_put_parameter_unattributed` | `PutParameter` by untagged IAM user `svc-reporting` | none, confidence none | Nobody to attribute to: shown as unattributed, never guessed |
| `root_console_login` | Root `ConsoleLogin` in account `111111111111` | root `111111111111`, high; triggers `root_activity` | `userIdentity.type` is `Root` |
| `root_create_access_key` | Root creates an access key from the console | root `111111111111`, high; triggers `root_activity` | `userIdentity.type` is `Root`; the console flag is set, so **clickops true**: ClickOps is a console write whether or not code manages the resource |
| `sso_delete_trail` | `DeleteTrail` on the organisation trail by an SSO administrator | person `kwame.mensah@example.com`, high; triggers `logging_disabled` | SSO session name. A deleted trail is a coverage gap for the account until evidence shows it was still recorded |
| `s3_put_bucket_policy_public` | `PutBucketPolicy` with `Principal: "*"` and `s3:GetObject` | person `amara.okafor@example.com`, high; triggers `s3_bucket_public` | SSO session name |
| `s3_delete_public_access_block` | `DeleteBucketPublicAccessBlock` by an SSO administrator | person `amara.okafor@example.com`, high | SSO session name |
| `aws_service_assume_role` | `AssumeRole` by an `AWSService` principal (ECS tasks) for its workload role, no `tlsDetails` | aws_service `ecs-tasks.amazonaws.com`, high; read | `userIdentity.type` is `AWSService`: a service, not a person. Replaces v0.2.0's `aws_service_describe_noise`: CloudTrail records `AWSService` callers only on a few call types such as `AssumeRole` |
| `aws_account_cross_account_assume` | `AssumeRole` called from another account: `userIdentity.type` is `AWSAccount` | none, confidence none; read | The record names only the other account and a principal id, so nobody can be attributed from it |
| `asg_run_instances` | EC2 `RunInstances` by Auto Scaling through `AWSServiceRoleForAutoScaling` (`invokedBy`, service DNS `sourceIPAddress`, no `tlsDetails`) | aws_service `autoscaling.amazonaws.com`, high; planned false | A service-linked role launching capacity: not a person and not CI. The identity type is `AssumedRole`, so a rule keyed only on `AWSService` misses it |
| `platform_remediation` | `PutBucketPublicAccessBlock` by the `remediation-bot` role registered with `--platform-role` | platform `remediation-bot`, high; **actor_is_platform true** | Your own remediation; must never raise an alert |
| `role_chaining_write` | `UpdateFunctionCode` by `ops-deploy-role`, assumed from `ops-entry-role`, assumed from an SSO session | person `diego.hernandez@example.com`, **medium**; via `ops-entry-role`, `ops-deploy-role` | `sessionIssuer` shows only the last role; the person is found by walking the chain, which lowers confidence to medium |
| `username_session_write` | `UpdateFunctionCode` by an `AssumedRole` whose session name is `priya.sharma` but with no mapping | none, confidence none; `session_name` `priya.sharma` | A session name that looks like a username is not evidence of one; do not guess |

## Reproducing the set

The records are produced by the SimpleEvents generator, never edited. `cmd/export-fixtures` in SimpleEvents picks 24 events from a run with pinned inputs (seed 1, 3000 AWS events over 7 days ending `2026-11-01T00:00:00Z`, 3 incidents per scenario) and writes both files for each. Generator pin: SimpleEvents commit `8ddc056` on `main` (after release `v0.3.1`), from the public repo.

```bash
git clone https://github.com/LuD1161/SimpleEvents.git && cd SimpleEvents
git checkout 8ddc056
go run ./cmd/export-fixtures -out /path/to/SimpleChange/fixtures/cloudtrail     # regenerate
go run ./cmd/export-fixtures -check /path/to/SimpleChange/fixtures/cloudtrail   # validate and diff against the generator
```

`-check` fails if any file differs from what the pinned generator writes, so a hand edit is caught, and it applies the same rules the SimpleEvents test enforces: each record parses, `eventVersion` is 1.08 or later, accounts are `111111111111` or `222222222222`, emails are `@example.com`, IPs are RFC 5737 (a service principal may use an `amazonaws.com` DNS name), and every record has a sidecar.

The generator lives in SimpleEvents and this repo holds only the generated JSON. That keeps the two decoupled: nothing here imports SimpleEvents.

The timeline code uses these records in two tests: every `write: true` record must produce timeline rows and every other record none (`internal/normalize`), and the golden end-to-end test (`internal/cli/testdata/golden`) pins what ingest, show and export make of the whole set. The `confidence` in the sidecars predates the identity rule in [ADR-0003](../docs/adr/0003-entity-change-timeline.md): they rate an `AWSReservedSSO_*` session name as high, while the timeline links a person at high confidence only when the record carries `onBehalfOf.userId` and `identityStoreArn`, which none of these records do.

## Real shapes (`cloudtrail-real/`)

These are records whose *structure* was captured from a real AWS test account (see [real-cloudtrail-shapes.md](../docs/real-cloudtrail-shapes.md)). They are not generated by SimpleEvents, and `export-fixtures -check` does not cover them. Every identifying value is synthesized. Three names are kept because they are generic: the GitHub OIDC role name, the IAM Identity Center user name (`probe.tester@example.com`), and the permission-set part of the `AWSReservedSSO_` role name (only its hash is replaced):
- the account is `111111111111`;
- the GitHub owner and repo are `example-org` and `oidc-probe`, with ids `10000001` and `20000001`;
- the Identity Center user is `probe.tester@example.com`, the identity store is `d-1111111111` and the role hash is `0123456789abcdef`;
- keys contain `EXAMPLE`;
- IPs are in `192.0.2.0/24`;
- event, request and token ids are invented.

Field names, nesting and the access-key join between records are kept exactly. Sidecars use the fields above, with `scenario: real_capture`. They may also set `rule` (default `github_oidc`) and `clickops`, which the test checks on every write.

| Fixture | What the record shows | Expected attribution |
|---|---|---|
| `gha_oidc_immutable_assume` | `AssumeRoleWithWebIdentity` with GitHub's immutable subject `repo:example-org@10000001/oidc-probe@20000001:ref:refs/heads/main` | repo `example-org/oidc-probe@refs/heads/main`, high |
| `gha_oidc_immutable_assume_denied` | The same workflow's refused assume (`AccessDenied`, null `responseElements`) | none |
| `gha_oidc_immutable_put_bucket_tagging` | `PutBucketTagging` with the key the assume issued | repo `example-org/oidc-probe@refs/heads/main`, high |
| `gha_oidc_immutable_get_bucket_tagging` | `GetBucketTagging` from the same session (a read) | repo `example-org/oidc-probe@refs/heads/main`, high |
| `sso_cli_assume_saml` | `AssumeRoleWithSAML` Identity Center made for an `aws sso login` session | none |
| `sso_cli_put_bucket_tagging` | `PutBucketTagging` from that CLI session, with `onBehalfOf` | person `probe.tester@example.com`, high, `sso_session`, not ClickOps |
| `sso_console_assume_saml` | `AssumeRoleWithSAML` for a console session; same shape as the CLI one | none |
| `sso_console_login` | `ConsoleLogin` in the member account for that console session | none |
| `sso_console_describe_regions_denied` | A refused EC2 call from the console session; it has `sessionCredentialFromConsole` | none |
| `sso_console_tag_resource_denied` | The S3 console's `TagResource`, refused | none |
| `sso_console_tag_resource` | The S3 console's `TagResource`; no `sessionCredentialFromConsole` | person `probe.tester@example.com`, high, `sso_session`, ClickOps (from `additionalEventData.referrer`) |

`internal/cli/real_shapes_test.go` checks them. What was verified, and the subject-parsing fix it led to, is in [docs/real-cloudtrail-shapes.md](../docs/real-cloudtrail-shapes.md).

## Identity Center sign-ins from the management account (`cloudtrail-sso-management/`)

Synthesized, not captured: the real capture above recorded that the management account logs `Federate` (console) and `GetRoleCredentials` (CLI) with `serviceEventDetails.role_name`, `serviceEventDetails.account_id` and `userIdentity.onBehalfOf.userId`, but kept no raw records of them. These follow that description and the member-account shapes above. The management account is `222222222222` (identity store `d-2222222222`), the member account `111111111111`, the user `probe.tester@example.com` with an invented id, permission set `ExampleProbe`. Each session's `creationDate` is one second after its sign-in.

Records named `mgmt_*` are the management account's and have no sidecar; every other record has one, with the fields above plus `sso_sign_in`, the sign-in the session must join.

| Fixture | What the record shows | Expected attribution |
|---|---|---|
| `mgmt_federate` | `Federate` for account `111111111111`, permission set `ExampleProbe` | no row (a sign-in, kept for attribution) |
| `mgmt_get_role_credentials` | `GetRoleCredentials` for the same account and permission set, ten minutes later | no row |
| `console_ec2_authorize_ingress` | EC2 write from the console session, with `sessionCredentialFromConsole` | person, high, `sso_session`, ClickOps, joined to `Federate` |
| `console_s3_tag_resource` | S3 `TagResource` from the console session, console `referrer` | person, high, `sso_session`, ClickOps, joined to `Federate` |
| `cli_ec2_authorize_ingress` | EC2 write from the CLI session | person, high, `sso_session`, not ClickOps, joined to `GetRoleCredentials` |
| `cli_s3_put_bucket_tagging` | S3 `PutBucketTagging` from the CLI session | person, high, `sso_session`, not ClickOps, joined to `GetRoleCredentials` |

`internal/cli/sso_management_test.go` checks them with and without the `mgmt_*` records (without them, every result must be what the record's own signals give), and adds a copy of the console EC2 write with `sessionCredentialFromConsole` removed: ClickOps only when `Federate` is there.
