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
- **Local telemetry:** each run appends one line to `.simple-change/telemetry.jsonl`; nothing is sent anywhere ([docs/telemetry.md](docs/telemetry.md)). `make bench` compares ingest with telemetry on and off.
- **`simple-change version`** prints the release version, or the commit for a source build, and the rule-set version.
- **Releases:** signed checksums (cosign keyless), an SBOM per archive, and `install.sh`.
