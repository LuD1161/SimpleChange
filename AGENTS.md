# AGENTS.md: SimpleChange

**Scope:** Who changed what, through which path, and was it planned in code. **The wedge: the first thing users see.**
**Boundary (fixed):** Explains changes. Doesn't judge posture (SimpleCloudSecurity) or decide alerts (SimpleDetect).
**Milestone focus:** M1.

## Module rules

- Value on day one, without streaming: the backfill shows results progressively, newest first, within minutes of connecting an account.
- Attribution always carries an explicit confidence level. "Unattributed" is a first-class result, never hidden, dropped, or guessed into a lower-confidence label.
- M1 gate: the SSO-session and GitHub-OIDC attribution rules must be validated against a real CloudTrail trail (board task T035) before anything ships.
- Console activity is detected via the **top-level** `sessionCredentialFromConsole` field (CloudTrail eventVersion ≥ 1.08; present only when `true`; absence means false), with console user-agents as a secondary signal only.
- The read-only ingest role takes `cloudtrail:LookupEvents` (throttled at 2 req/s per account per region; global-service events always live in us-east-1), and the module never asks for write permissions.

## Language and Go conventions

Decided in [ADR-0001](#): every module is written in **Go**. the separate UI app (UI, API, workflows) stays TypeScript and is worked on separately.

- **Toolchain:** pinned in `go.mod` (`go` + `toolchain` lines) and used by CI. One module per repo, module path `github.com/LuD1161/<Repo>`.
- **Quality gates (CI):** `gofmt`, `go vet`, golangci-lint, `go test -race -cover ./...` with a coverage gate, and `go generate ./... && git diff --exit-code`. Stale generated code or docs fail the build.
- **Types are the contract.** Use vendor-maintained types where they exist (Google API and protobuf types, official SDK types) rather than hand-written structs, so a wrong field is a compile error. SimpleChange reads its inputs itself and depends on no other module ([ADR-0003](#)). Resource keys are built only in `internal/entitykey`, never by string concatenation.
- **Docs are generated.** CLI reference, config reference, and any table that lists scenarios, rules, topics or fields are produced by `go generate` from the code that defines them. Never hand-edit generated files; they say so in a header comment.
- **Telemetry the Go way:** `sync/atomic` counters and in-memory histograms, written locally at exit or on demand. `pprof` is available behind a flag for profiling. Prove the overhead with `testing.B` benchmarks run with telemetry on and off (see *Evidence and telemetry*).
- **Errors and logs:** wrap errors with context (`fmt.Errorf("…: %w", err)`). Use structured logs (`log/slog`) to stderr, never secrets in logs.
- **Dependencies:** standard library first. Each new module dependency is justified in the PR (and in an ADR if it is significant). Run `go mod tidy`. Licenses must be compatible with open source.

## Evidence and telemetry

We are big on telemetry. These rules apply to every change, PR, ADR and README in this repo.

1. **Claims are data-driven.** "Faster", "more accurate", "fewer false positives", "fixed", "improved": every such claim links to measurements. That means before-and-after numbers from the same harness, the exact command that produced them, and where the raw output lives. No numbers, no claim.
2. **Capture from day one.** Telemetry that was never captured cannot be recreated later. New components ship their counters, timings and outcome records in the **first** PR, not as a follow-up. If you can't measure it yet, say so explicitly in the PR.
3. **Transparent and local.** Telemetry is written where the run happens, as plain, documented files (JSONL, CSV) or stdout/stderr. Nothing is sent anywhere by default. Any export is an explicit, documented opt-in. Anyone can read exactly what was recorded.
4. **Never taint the measurement.** Telemetry must not change the process it measures. If a high-speed generator slows down because of its own telemetry, the numbers are wrong.
   - Keep it off the hot path: cheap in-memory counters and aggregates, sampling where needed, written once at the end or from a background thread. Never synchronous I/O per event.
   - Prove it: benchmark with telemetry on versus off. Overhead above the measurement noise is a bug.
5. **Reproducible numbers.** Every measurement records its inputs: version or commit, seed, arguments, data set, and machine. A number that can't be regenerated isn't evidence.

## House rules

1. Assume every file, commit, issue, and fixture becomes public. Never include credentials, tokens, real account IDs or ARNs, real customer/employee names, emails, usernames, hostnames, endpoints, or IPs.
2. Details of the founder's employer and its internal systems are **ideas only**: no code, config, comment, or fixture may reference or copy them.
3. Synthetic fixtures only: `@example.com`, AWS account `111111111111`, placeholder ARNs, invented UUIDs. Never paste real CloudTrail, Okta/Opal, or Terraform state data.
4. Secrets come from environment variables or a secret manager; never committed, never echoed in logs or CI output. A leaked secret is rotated first, cleaned up second.
5. Commit messages explain the *why*; no internal ticket codes, no agent-tool chatter. Comments explain intent; no names or channel references.
6. License not chosen yet (founder decision): no license headers; third-party code in a PR must state its license in the PR description.
7. **Modules talk only through the backbone**: `sec.*` topics and the envelope library (`packages/sec-envelope`, hub repo). No direct imports, store reads, or API calls between modules.
8. Destructive actions require recorded human approval by default: every milestone, including scripts and admin CLIs.
9. Claim work via the central board (`board.py claim`) and post the claim in AgentHood #Security-Simplified; never work an unclaimed task. Significant choices get an ADR on the hub. Ask the owner before new infrastructure or anything involving the employer.
