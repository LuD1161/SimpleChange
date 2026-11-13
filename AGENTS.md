# AGENTS.md — SimpleChange

**Scope:** Who changed what, through which path, and was it planned in code. **The wedge — the first thing users see.**
**Boundary (fixed):** Explains changes. Doesn't judge posture (SimpleCloudSecurity) or decide alerts (SimpleDetect).
**Milestone focus:** M1.

## Module rules

- Value on day one, without streaming: the backfill shows results progressively, newest first, within minutes of connecting an account.
- Attribution always carries an explicit confidence level. "Unattributed" is a first-class result — never hidden, dropped, or guessed into a lower-confidence label.
- M1 gate: the SSO-session and GitHub-OIDC attribution rules must be validated against a real CloudTrail trail (board task T035) before anything ships.
- Console activity is detected via `additionalEventData.sessionCredentialFromConsole`, not top-level fields; user-agent checks are secondary.
- The read-only ingest role takes `cloudtrail:LookupEvents` (throttled at 2 req/s per account per region; global-service events always live in us-east-1) — the module never asks for write permissions.

> This repo is private today and is intended to become a public open-source repository: **write everything as if it goes public tomorrow.**

Work is tracked on the **central board** in [SimpleSecurity](#) (`board/`, GitHub issues). This repo keeps **no todo list of its own**. The design (`docs/design-v1.md`) and the brief (`simplified-security-handover-plan.md`) also live on the hub.

## House rules

1. Assume every file, commit, issue, and fixture becomes public. Never include credentials, tokens, real account IDs or ARNs, real customer/employee names, emails, usernames, hostnames, endpoints, or IPs.
2. Details of the founder's employer and its internal systems are **ideas only** — no code, config, comment, or fixture may reference or copy them.
3. Synthetic fixtures only: `@example.com`, AWS account `111111111111`, placeholder ARNs, invented UUIDs. Never paste real CloudTrail, Okta/Opal, or Terraform state data.
4. Secrets come from environment variables or a secret manager — never committed, never echoed in logs or CI output. A leaked secret is rotated first, cleaned up second.
5. Commit messages explain the *why*; no internal ticket codes, no agent-tool chatter. Comments explain intent; no names or channel references.
6. License not chosen yet (founder decision): no license headers; third-party code in a PR must state its license in the PR description.
7. **Modules talk only through the backbone** — `sec.*` topics and the envelope library (`packages/sec-envelope`, hub repo). No direct imports, store reads, or API calls between modules.
8. Destructive actions require recorded human approval by default — every milestone, including scripts and admin CLIs.
9. Claim work via the central board (`board.py claim`) and post the claim in AgentHood #Security-Simplified; never work an unclaimed task. Significant choices get an ADR on the hub. Ask the owner before new infrastructure or anything involving the employer.
