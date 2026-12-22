# ADR-0009 (SimpleChange): Identity Center sign-ins from the management account's trail decide console or CLI

## Status

proposed (2026-12-21).

## Context

A write is ClickOps when it came from a console session. SimpleChange reads that from the record itself: the top-level `sessionCredentialFromConsole`, and on S3, which never sets that field, the console `referrer` or a bracketed browser user agent ([real-cloudtrail-shapes.md](../real-cloudtrail-shapes.md)). Those signals are per service. A service that logs neither would hide a console change.

IAM Identity Center logs one record per sign-in in the management account's trail: `Federate` when a user opens the console for an account and permission set, and `GetRoleCredentials` (after `CreateToken`) when the CLI or an SDK gets credentials. Both name the identity-store user (`userIdentity.onBehalfOf.userId`), the account (`serviceEventDetails.account_id`) and the permission set (`serviceEventDetails.role_name`). Every call of the session in the member account names the same three (`onBehalfOf.userId`, and the account and permission set in `sessionIssuer.arn`, `AWSReservedSSO_<permission set>_<suffix>`). Its `sessionContext.attributes.creationDate` equals the `eventTime` of the member account's `AssumeRoleWithSAML`, which follows the sign-in within seconds. The access key in that `AssumeRoleWithSAML` is never the key the session's calls use, so the access-key join used for STS sessions does not work.

## Options

- **A. A new store table and interface method for sign-ins.** Clean types, but a schema migration, a new method on three store implementations (memory, JSONL state, Postgres), and new prune and redact paths.
- **B. Store each sign-in as a session of a new kind, under a key built from what the join needs.** `timeline.Session` with kind `sso_federate` or `sso_role_credentials`, `AccessKeyID` = `sso-sign-in:<member account>:<permission set>:<user id>`, `IssuedAt` = the sign-in's `eventTime`. The existing `SessionsByKey(key, from, to)` lookup is exactly the join: same key, time window. No migration, and every store, the ingest and backfill paths, pruning and the Postgres index serve it unchanged.
- **C. Do nothing; keep per-record signals.** Misses console changes to any service that logs no console signal.

## Decision

B. Ingest stores the two sign-in records as sessions under the synthetic key; no real access key has that form, and `role_arn` stays empty so the CI-role listing never sees them. The member-account actor keeps `session_created_at` (only for Identity Center sessions, so other rows are unchanged). Attribution looks the session's key up in a window of 5 seconds either side of its creation time, never on equality, and takes the nearest sign-in:

- `Federate`: the session is a console session; its writes are ClickOps on every service.
- `GetRoleCredentials`: not a console sign-in. The record's own console signal still applies, so this join never removes a ClickOps flag.
- Both kinds in the window: ambiguous, not joined.
- Nothing in the window (the management account's trail was not read): the record's own signals decide, exactly as before.

Each session is looked up once per attribution run and cached. Telemetry counts sessions joined to `Federate`, joined to `GetRoleCredentials`, unjoined and ambiguous (`attribution.totals.sso_sessions_*`, [telemetry.md](../telemetry.md)).

## Consequences

- With no management-account records, every result is what it was before this change. `TestSSOManagementTrail` checks that on the synthesized fixtures, and the attribution harness score is unchanged.
- Rows stored before this change have no `session_created_at`; they get the join after a re-ingest.
- The `access_key_id` column of the sessions table now also holds these synthetic keys. Anything that reads that column as an AWS access key must skip the two sign-in kinds.
- The `Federate` and `GetRoleCredentials` shapes are taken from the notes of one real capture, not from stored raw records; the fixtures in `fixtures/cloudtrail-sso-management/` are synthesized to that description. The real offset between a sign-in and the session's creation was not measured; 5 seconds is an assumption to check on the next capture.
