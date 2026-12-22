# AGENTS.md: SimpleChange

Guidelines for AI agents (and humans) working in this repository.

**Scope:** Who changed what, through which path, and was it planned in code.
**Boundary (fixed):** Explains changes. Doesn't judge posture or raise alerts.

## Rules for this tool

- Attribution always carries an explicit confidence level. "Unattributed" is a first-class result, never hidden, dropped, or guessed into a lower-confidence label.
- An attribution rule that claims high confidence must be checked against real CloudTrail record shapes, not only synthetic ones. What was checked, and how, is in [docs/real-cloudtrail-shapes.md](docs/real-cloudtrail-shapes.md).
- Console activity is detected via the **top-level** `sessionCredentialFromConsole` field (CloudTrail eventVersion ≥ 1.08; present only when `true`; absence means false), the S3 console referrer, console user agents on older records only, and, for IAM Identity Center sessions when the management account's trail is read, the sign-in's `Federate` (console) or `GetRoleCredentials` (CLI).
- SimpleChange only reads. It never asks for, or uses, AWS write permissions.

## Go conventions

- **Toolchain:** pinned in `go.mod` (`go` + `toolchain` lines) and used by CI. Module path `github.com/LuD1161/SimpleChange`.
- **Quality gates (CI):** `gofmt`, `go vet`, golangci-lint, `go test -race -cover ./...` with a coverage gate, and `go generate ./... && git diff --exit-code`. Stale generated code or docs fail the build. `make check` runs these self-contained gates locally. A separate CI job (ADR-0004) runs the ground-truth harness (`make harness`) against a pinned SimpleEvents build and fails on any timeline or attribution regression; it is not part of `make check` because it needs the SimpleEvents binary.
- **Types are the contract.** Use vendor-maintained types where they exist (official SDK types) rather than hand-written structs, so a wrong field is a compile error. Resource keys are built only in `internal/entitykey`, never by string concatenation.
- **Docs are generated.** CLI reference, config reference, and any table that lists rules, fields or telemetry are produced by `go generate` from the code that defines them. Never hand-edit generated files; they say so in a header comment.
- **Telemetry the Go way:** `sync/atomic` counters and in-memory histograms, written locally at exit or on demand. Prove the overhead with `testing.B` benchmarks run with telemetry on and off (`make bench`).
- **Errors and logs:** wrap errors with context (`fmt.Errorf("…: %w", err)`). Use structured logs (`log/slog`) to stderr, never secrets in logs.
- **Dependencies:** standard library first. Each new dependency is justified in the change (and in an ADR in `docs/adr/` if it is significant). Run `go mod tidy`. Licenses must be compatible with this repo's license.

## Evidence and telemetry

These rules apply to every change, ADR and README in this repo.

1. **Claims are data-driven.** "Faster", "more accurate", "fewer false positives", "fixed", "improved": every such claim links to measurements. That means before-and-after numbers from the same harness, the exact command that produced them, and where the raw output lives. No numbers, no claim.
2. **Capture from day one.** Telemetry that was never captured cannot be recreated later. New components ship their counters, timings and outcome records in the **first** change, not as a follow-up. If you can't measure it yet, say so explicitly.
3. **Transparent and local.** Telemetry is written where the run happens, as plain, documented files (JSONL, CSV) or stdout/stderr. Nothing is sent anywhere by default. Any export is an explicit, documented opt-in. Anyone can read exactly what was recorded.
4. **Never taint the measurement.** Telemetry must not change the process it measures.
   - Keep it off the hot path: cheap in-memory counters and aggregates, sampling where needed, written once at the end or from a background thread. Never synchronous I/O per event.
   - Prove it: benchmark with telemetry on versus off. Overhead above the measurement noise is a bug.
5. **Reproducible numbers.** Every measurement records its inputs: version or commit, seed, arguments, data set, and machine. A number that can't be regenerated isn't evidence.

## House rules

1. Every file, commit, issue and fixture is public. Never include credentials, tokens, real account IDs or ARNs, real customer or employee names, emails, usernames, hostnames, endpoints, or IPs.
2. Synthetic fixtures only: `@example.com`, AWS account `111111111111`, placeholder ARNs, invented UUIDs. Never paste real CloudTrail or Terraform state data; synthesize records with the same shape.
3. Secrets come from environment variables or a secret manager; never committed, never echoed in logs or CI output. A leaked secret is rotated first, cleaned up second.
4. Commit messages explain the *why*; no internal ticket codes, no agent-tool chatter. Comments explain intent; no names or channel references.
5. Every user-visible change adds a line under `## Unreleased` in `CHANGELOG.md`.
6. Destructive actions require recorded human approval by default, including in scripts and admin commands.
7. Significant choices get a short ADR in `docs/adr/`: options, decision, why.
