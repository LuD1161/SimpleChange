# ADR-0007 (SimpleChange): a minimal, opt-out update check in release builds

## Status

accepted (2026-12-20). Modelled on the update check SimpleEvents ships (its `docs/decisions.md`, "Update check and usage count").

## Context

Users should learn when a fix or a new rule set is out, and the project needs a rough count of runs per version and platform, so effort goes to the versions in use and old ones can be retired with a notice. SimpleChange so far makes no request a user did not configure.

## Options

- **(a) No check.** Nothing sent. Users learn of releases only by watching the repository; the project knows nothing about use.
- **(b) Count GitHub release downloads.** Nothing sent by the binary, but it counts downloads, not runs, and says nothing about which versions are still running. Users still get no notice.
- **(c) A check with an install ID** (a random UUID kept in the cache directory). Exact unique-user counts, but a stable identifier links every run of one machine.
- **(d) One anonymous request per run** that sends only the version and platform, and prints a notice when a newer version exists.

## Decision

Option (d).

- **Release builds only.** The endpoint is linked in at release time: `.goreleaser.yaml` passes `-X github.com/LuD1161/SimpleChange/internal/update.Endpoint=$SIMPLE_CHANGE_UPDATE_ENDPOINT` (a repository variable in the release workflow). `go install`, `go build` and tests leave it empty, and then no request is ever made.
- **What is sent.** `GET <endpoint>/v1/latest`, once per run of a working command, in the background. Besides the connection itself: the User-Agent `simple-change/<version> (<os>/<arch>)` and Go's default `Host` and `Accept-Encoding` headers. No query string, body, cookie, install ID, host name, user name, path, flag, config or timeline data. Captured by a local TCP listener that logs the raw request (the sc-fast run below):
  `GET /v1/latest HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nUser-Agent: simple-change/0.1.0 (linux/amd64)\r\nAccept-Encoding: gzip\r\n\r\n`
- **Answer.** JSON `{"latest": "0.2.0", "min_supported": "0.1.0", "url": "https://..."}` (`min_supported` optional). When `latest` is newer, one line goes to **stderr**, at most once a day (the time is kept in `<user cache dir>/simple-change/update-check`). The URL is printed only if it is a plain `https` URL. Nothing goes to stdout and the exit code never changes.
- **Never delays a run much.** 1 second timeout, redirects not followed, every error ignored. At exit, a command that finished within that second waits only for the rest of it; a longer command is not held. `serve` starts the check at start-up without waiting and prints the notice when the answer arrives.
- **Opt-out.** `SIMPLE_CHANGE_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1`, `CI` set (to anything but `false` or `0`), or `"update_check": false` in the config file in use. A config file that cannot be read or parsed also turns it off. `version` and help never check. The first check on a machine prints a one-time line saying the check exists and how to turn it off.

## Measurements

Commit 6776b66 plus this change, Linux 6.1 amd64, 16 CPUs, Go 1.27.4, 2026-12-20. Command, 5 runs each, median wall time (a fresh state file each run, `CI` unset):

```
go build -o sc-none ./cmd/simple-change
go build -o sc-hole -ldflags "-X github.com/LuD1161/SimpleChange/internal/update.Endpoint=http://192.0.2.1 -X github.com/LuD1161/SimpleChange/internal/telemetry.Version=0.1.0" ./cmd/simple-change
go build -o sc-fast -ldflags "-X github.com/LuD1161/SimpleChange/internal/update.Endpoint=http://127.0.0.1:18080 -X github.com/LuD1161/SimpleChange/internal/telemetry.Version=0.1.0" ./cmd/simple-change
./<bin> timeline ingest --in fixtures/cloudtrail/asg_run_instances.json --state st.jsonl --telemetry off
```

| Build | Endpoint | Median wall time |
|---|---|---|
| sc-none | none (source build) | 0.053 s |
| sc-hole | `http://192.0.2.1` (documentation address, never answers) | 1.008 s |
| sc-fast | local server that answers at once | 0.046 s |

The black-hole case is the worst case and the bound: a command shorter than a second is held to one second when the endpoint does not answer. A responsive endpoint adds no measurable time on this machine (sc-fast is within run-to-run noise of sc-none).

## Consequences

- Release users learn of new versions; the project gets per-version, per-platform run counts and the source address of each request (which the endpoint sees in any case). The endpoint service lives outside this repository.
- A source build behaves exactly as before.
- Tests: `internal/update` (request shape, newer/same/older version, `min_supported`, timeout, server error, every environment switch, no endpoint means no request, notice at most once a day, stderr only) and `internal/cli/updatecheck_test.go` (each opt-out, config key, `version` and help, no endpoint).
