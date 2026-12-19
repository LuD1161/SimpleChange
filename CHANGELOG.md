# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Dates are ISO-8601. Every user-visible change adds a line under `## Unreleased`. A release renames that heading to `## vX.Y.Z - YYYY-MM-DD`; the release workflow publishes that section as the release notes.

## Unreleased

First release. Everything below is new.

### Added

- **Ingest CloudTrail you already have:** `simple-change timeline ingest` reads files or stdin (`--in -`) as JSON lines, a CloudTrail log file, a `LookupEvents` response or EventBridge events, plain or gzip. It needs no AWS credentials. `--checkpoint` saves progress while it reads a live stream; Ctrl-C keeps what was read.
- **Entity change timeline:** each resource's lifetimes, changes, values and before values, derived when the state is read ([ADR-0003](docs/adr/0003-entity-change-timeline.md)). `timeline show` prints a compact view or everything with `--verbose`. Same-second writes the log cannot order are shown as such. Coverage gaps, including a stopped or deleted trail, make a before value unknown instead of wrong.
- **Secret values are never stored.** A change from a secret field keeps a hint and a per-install fingerprint, and `timeline find --fp` lists every change that set the same value ([docs/secret-hints.md](docs/secret-hints.md)).
- **Attribution with confidence:** `timeline attribute` names who made each change and how sure it is, with its evidence. The rules cover AWS services, root, IAM Identity Center sessions, GitHub Actions OIDC sessions (both subject formats), SAML, other OIDC providers, role chains up to 5 hops, and IAM users with an owner tag. Anything else is unattributed, with a reason ([docs/attribution.md](docs/attribution.md), [docs/attribution-rules.md](docs/attribution-rules.md)). The SSO and GitHub OIDC rules were checked against real CloudTrail record shapes ([docs/real-cloudtrail-shapes.md](docs/real-cloudtrail-shapes.md)).
- **ClickOps and managed in code:** writes with a console signal are flagged as ClickOps. With Terraform states listed in `.simple-change/config.json` (local files or `s3://`, read-only), a console write to a resource in state is ClickOps on code, and a CI write to one is planned in code.
- **Unexplained changes page and API:** `simple-change serve` shows `% unexplained`, coverage per account and region, and the time to the first unexplained change ([docs/openapi.json](docs/openapi.json)).
- **`timeline export`** writes predictions in the public SimpleEvents timeline format, so the ground-truth harness can score this tool (`make harness`, `make harness-all`).
- **Local telemetry:** each run appends one line to `.simple-change/telemetry.jsonl`; nothing is sent anywhere ([docs/telemetry.md](docs/telemetry.md)). Each line records the run's peak memory (`run.peak_rss_bytes`). `make bench` compares ingest with telemetry on and off.
- **Postgres store, first step:** `simple-change db migrate` creates the tables for connected AWS accounts, per-account, region and event class ingest cursors, and the store generation, from SQL built into the binary; a re-run changes nothing. The URL comes from `SIMPLE_CHANGE_DATABASE_URL` and is never logged or recorded. Separate migrate and runtime roles keep DDL away from every other command ([docs/postgres.md](docs/postgres.md), [ADR-0005](docs/adr/0005-postgres-store.md)). The timeline itself still uses the JSONL snapshot. Running `db migrate` as a role without rights on the schema, such as the runtime role, fails with a hint to use the migrate role. An account printed in a log or error shows its external ID as `xxxxx`.
- **Read-only onboarding role (CloudFormation + Terraform):** [`deploy/onboarding/`](deploy/onboarding/) creates the role Simplified Security assumes to read your CloudTrail. It is read-only (`cloudtrail:LookupEvents`/`DescribeTrails`/`GetTrailStatus`, plus optional scoped `s3:GetObject`/`ListBucket`), trusts one platform principal, and **requires an external ID**. Includes a one-click Launch Stack URL format ([deploy/onboarding/README.md](deploy/onboarding/README.md)).
- **`simple-change version`** prints the release version, or the commit for a source build, and the rule-set version.
- **Releases:** signed checksums (cosign keyless), an SBOM per archive, and `install.sh`.

### Fixed

Found by checking timelines by hand against the public flaws.cloud CloudTrail dataset (eventVersion 1.02 to 1.05):

- **S3 console calls on older records are ClickOps.** The S3 console's own user agent, `[S3Console/0.4]` with or without the SDK it used inside the brackets, and other `AWS<Service>Console/…` agents now count as console user agents.
- **A managed policy's versions start at its create.** `CreatePolicy` adds its default version (v1) to `policyVersions` (rule set v11), so a later `CreatePolicyVersion` or `DeletePolicyVersion` starts from a set that holds it.
- **A parent write sets the paths under it.** An `UpdateLoginProfile` after `CreateLoginProfile` now shows its before as set by that row, value not in the log, instead of "none (not set at create)". The same holds for an access key's status after the key's create.
- **Failed calls in the second of a delete or create** are placed in that lifetime and flagged `order_ambiguous`, instead of shown outside any lifetime.
- **Denied calls keep their target.** An `AccessDenied` record has no `requestParameters`; the resource in its standard authorization error now names the subject (`subject_from: errorMessage`), instead of the row being dropped or, for `CreateAccessKey` and `DeleteAccessKey`, put on the caller's own timeline.
- **Changes AWS makes itself are classified** (rule set v13). `AutomatedDefaultVpcCreation`, AWS creating a region's default VPC, is a create row on the VPC, its id read from `serviceEventDetails`. `SharedSnapshotVolumeCreated`, a notice that another account made a volume from a snapshot this account shares, is not a change here. Neither is counted as unclassified any more.

### Changed

- **Access keys are their own entity** (rule set v12): `CreateAccessKey` is `create` on the key, `UpdateAccessKey` is `update` with path `status`, `DeleteAccessKey` is `delete`, and the user goes in `related`. The key's subject is its access key id and its entity key `aws:<access key id>`. Before, these were `grant`/`update`/`revoke` rows on the user, so a key had no timeline of its own. A failed key call with no key id (denied, or a failed create) is kept as a failed `update` of the user's `accessKeys`, with the user from `userName` or the error message; it changes nothing.
- **Three verbs only** (rule set v12): a row's action is `create`, `update` or `delete`. `CreateLoginProfile`, `DeleteLoginProfile`, `EnableMFADevice`, `DeactivateMFADevice`, `AddUserToGroup`, `RemoveUserFromGroup`, `StopLogging` and `StartLogging` are now `update` on their parent with a path, where they were `grant`, `revoke`, `enable`, `disable`, `add_member` or `remove_member`. Trail stop windows are read from the `logging` path's value, with the same gaps as before.
- **The platform role is matched by ARN**, not by name: `--platform-role` now takes the role's ARN (`arn:aws:iam::<account>:role/<name>`, repeat per account) and refuses a bare name, which matched a role of that name in any account. Attribution results, including the API's, carry `actor_is_platform`, true for a session of a registered platform role.
- **The platform is reported as `platform`:** a session of a registered platform role has actor kind `platform`, no longer `automation`, matching the SimpleEvents label vocabulary.
- **Fixed: an IAM user with a path** (`user/eng/dave`) and an owner tag is attributed to its owner at low confidence, as one without a path is. It was unattributed, because the owner map is keyed by the name-only user and the caller's ARN carries the path. An `--owners` file may name users with or without their path.
- **A user's timeline lists its access keys again:** `timeline show --entity <user>` (and `--json`, as `related_rows`) lists the rows of other entities that name it in `related`, such as its keys' create, update and delete, each marked with the entity it is on. They are not the user's rows: its lifetimes, before values, export and attribution are unchanged. Telemetry counts them as `read.related_rows`.
