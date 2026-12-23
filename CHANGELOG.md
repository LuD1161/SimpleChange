# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Dates are ISO-8601. Every user-visible change adds a line under `## Unreleased`. A release renames that heading to `## vX.Y.Z - YYYY-MM-DD`; the release workflow publishes that section as the release notes.

## Unreleased

- **`backfill` reads a trail's log files from S3 when it can.** It asks CloudTrail which trails deliver to S3 (`DescribeTrails`, shadow trails included), prefers an organization trail, then a multi-region one, checks that the newest log file in the window can be read, and reads every account and region under the trail's prefix, newest day first. That is every member account of an organization trail and any data events the trail logs, without the ~2 calls per second per region limit of `LookupEvents`. A bucket in another region is found from S3's redirect. With no trail, an unreadable bucket or no file in the window it falls back to `LookupEvents` and says why on stderr and in telemetry (`fallback_reason`). New flags `--source auto|trail|lookup`, `--trail-bucket`, `--trail-prefix`, `--trail-region`, `--trail-rescan`. In store mode each (account, region) saves the range of file keys it committed, with each file's rows, so a rerun reads the files delivered since (late ones included, rereading the hour below its newest file in case one landed there late; `--trail-rescan` sets how far, and a file delivered later than that is missed) and continues the backward walk where it stopped. A file that decompresses past 64 MiB or a cut-off download fails the run instead of being skipped. The telemetry summary gains `source`, the chosen `trail`, and for trail reads `streams`, `list_calls`, `objects_read`, `object_bytes`, `objects_malformed`, `objects_resume_skipped`, `objects_since_last_run`, `objects_overlap_reread` and `trail_seconds` ([ADR-0010](docs/adr/0010-backfill-from-the-trail-bucket.md)).
- **ClickOps is defined once, as the engine already applied it:** a change made by clicking in the AWS console, not through code, whether or not code manages the resource ([docs/attribution.md](docs/attribution.md#path-clickops-and-planned-in-code)). *ClickOps on code* is the narrower case of a console write to a Terraform-managed resource. Engine results are unchanged; the root `CreateAccessKey` fixture's expected result now says `clickops: true` to match, and the CLI and end-to-end tests check every write fixture's ClickOps against the engine.

- The Unexplained changes API (`/sec/change/unexplained`, `/sec/change/events/{id}`) returns GitHub's `owner_id` and `repo_id` for a GitHub Actions write whose OIDC token used the immutable subject; both are optional and absent for the plain subject. The page shows them in the change's details, so two repositories of the same name can be told apart.
- IAM Identity Center sessions are classed as console or CLI from the management account's trail when it is ingested too: a session joined to Identity Center's `Federate` (same user, account and permission set, within 5 seconds of the session's creation) is a console session, so its writes are ClickOps on every service, not only where the record carries a console signal; one joined to `GetRoleCredentials` is a CLI session. Without the management account's records results are unchanged. New telemetry counters `attribution.totals.sso_sessions_joined_federate`, `sso_sessions_joined_get_role_credentials`, `sso_sessions_unjoined` and `sso_sessions_ambiguous` ([ADR-0009](docs/adr/0009-sso-sign-ins-from-the-management-trail.md)).
- **Backfill retries are bounded, rate-limited and counted.** `backfill` now retries throttling and transient failures (5xx, dropped connections) itself, through the same per-region rate limit as every other call, and gives up on a page after 12 consecutive failures instead of retrying forever; a store-mode rerun resumes from the saved cursor. The role session is named `simple-change-backfill` so its reads are easy to find in your own CloudTrail. The telemetry summary gains `retries` and a per account+region breakdown (`regions`: pages, events, throttles, retries, duration).

## v0.1.0 - 2026-12-20

First public release.

**TL;DR:** point SimpleChange at your AWS CloudTrail and it tells you who changed what, how sure it is, whether the change was a console click (ClickOps) or planned in Terraform, and which changes nobody can explain. One local binary: your logs, timeline and run log never leave your machine.

```bash
curl -fsSL https://install.simplifiedsecurity.dev/simple-change.sh | sh
simple-change timeline ingest --in AWSLogs/        # CloudTrail you already have
simple-change serve                                 # http://127.0.0.1:8080/unexplained
```

### Highlights

- **Who changed what, with confidence.** `timeline attribute` names the person, pipeline or service behind each change, with an explicit confidence (`high`, `medium`, `low`, or unattributed with a reason) and the evidence in plain sentences. It understands IAM Identity Center sessions, GitHub Actions OIDC (both subject formats), SAML and other OIDC providers, role chains up to 5 hops, AWS services, root, and IAM users with an owner tag ([docs/attribution.md](docs/attribution.md)).
- **ClickOps and planned in code.** Writes made from the AWS console are flagged as ClickOps. List your Terraform states (local or `s3://`, read-only) and a console write to a Terraform-managed resource becomes *ClickOps on code*, while a CI write to it is *planned in code*.
- **A timeline per resource.** `timeline show` gives each resource's lifetimes, every change with its before and after value, and who made it. Same-second writes the log cannot order, and before values lost to a stopped trail, are shown as such instead of guessed ([ADR-0003](docs/adr/0003-entity-change-timeline.md)).
- **The Unexplained changes page.** `simple-change serve` shows `% unexplained` as the headline number, coverage per account and region, and the changes nobody can explain, grouped by resource. It listens on loopback by default and loads nothing from the internet ([docs/openapi.json](docs/openapi.json)).
- **Secret values are never stored.** A secret field keeps only a hint and a keyed fingerprint; `timeline find --fp` lists every change that set the same value ([docs/secret-hints.md](docs/secret-hints.md)).

### Input

- **CloudTrail you already have, no AWS credentials needed:** files or stdin as JSON lines, CloudTrail log files, `LookupEvents` responses or EventBridge events, plain or gzip. `--in <dir>` reads a whole `AWSLogs/` tree recursively (digest files skipped). `--checkpoint` keeps progress on a live stream.
- **Optional backfill:** `simple-change backfill` pulls the last 90 days through a read-only role in your own account, created with the CloudFormation or Terraform in [`deploy/onboarding/`](deploy/onboarding/) (CloudTrail read actions only, optional scoped S3 reads, external ID required).
- **Rule set v13:** every CloudTrail write is classified as a `create`, `update` or `delete` of a named resource; access keys are resources of their own; changes AWS makes itself (such as a default VPC) are classified too. Unlisted writes are counted, never guessed ([docs/aws-cloudtrail-rules.md](docs/aws-cloudtrail-rules.md)).

### Storage and operations

- **No server needed:** the timeline lives in a local snapshot file. For larger estates, set a Postgres URL and the same commands keep it in Postgres (monthly partitions, batched writes, `db migrate`, `db prune` with a retention window) ([docs/postgres.md](docs/postgres.md)).
- **Local run log:** each command appends one line of counters and timings to `.simple-change/telemetry.jsonl` on your disk; `--telemetry off` turns it off ([docs/telemetry.md](docs/telemetry.md)).
- **Update check (release builds only):** once per run, in the background, a release binary asks whether a newer version exists, sending only `simple-change/<version> (<os>/<arch>)`, and prints at most one line a day on stderr. Off with `SIMPLE_CHANGE_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1`, `CI`, or `"update_check": false`; source builds never check ([ADR-0007](docs/adr/0007-update-check.md)).
- **Verifiable releases:** archives for Linux, macOS and Windows (amd64, arm64), `checksums.txt` signed with cosign (keyless), an SBOM per archive, and a one-line installer that checks the checksum.

### Tested against

- The SimpleEvents ground-truth harness on every CI run (`make harness`, `make harness-attribution`): timeline and attribution scores are checked against planted, labelled changes.
- Real CloudTrail record shapes for IAM Identity Center and GitHub Actions OIDC sessions ([docs/real-cloudtrail-shapes.md](docs/real-cloudtrail-shapes.md)), and older records (eventVersion 1.02 to 1.05) from the public flaws.cloud dataset.
