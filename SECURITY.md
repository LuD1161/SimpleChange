# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's **Report a vulnerability** button on this repository's **Security** tab (private vulnerability reporting). Do not open a public issue.

Include what you found, how to reproduce it, and which version (`simple-change version`) or commit you tested. We aim to acknowledge a report within 5 working days and to agree a disclosure date with you.

## Supported versions

Only the latest release gets fixes while SimpleChange is pre-alpha.

## What SimpleChange touches

- It reads CloudTrail records you give it, and Terraform state you list in `.simple-change/config.json` (S3 states with `GetObject` only). It never asks for, or uses, AWS write permissions.
- It writes only to its state folder (`.simple-change/` by default): the timeline snapshot, telemetry and the fingerprint key (mode 0600).
- Secret values from CloudTrail records are never stored; only a hint and a keyed fingerprint are ([docs/secret-hints.md](docs/secret-hints.md)).
- `simple-change serve` listens on a loopback address unless you set `SIMPLE_CHANGE_API_TOKENS`; on any other address every request must carry a token for its org. It serves plain HTTP, so put TLS in front of it before exposing it beyond your own machine.
- It sends no telemetry anywhere.
