# ADR-0001 (SimpleChange): the "Unexplained changes" page is served by the SimpleChange binary

## Status

accepted (owner, 2026-12-14). The "no JavaScript" part is superseded by [ADR-0018](0018-web-ui-uses-javascript.md): the web UI is now a single-page app embedded in the binary, and the pages described here moved to `/classic/`.

## Context

The "Unexplained changes" page is the first screen a SimpleChange user sees: changes with no linkable actor, made through the console, or not managed in code. The goal is that a user sees something useful within 30 minutes of install, with nothing to run but the SimpleChange binary and its state file.

## Options

- **A separate web application (a JavaScript frontend) that calls SimpleChange.** This brings a second toolchain and a build step into a Go repo, a dependency tree to audit, and a second program to install and run, all for one page.
- **SimpleChange serves the page itself:** Go's standard `html/template` and `net/http`, no JavaScript, embedded in the binary. The same binary serves a JSON API described by OpenAPI, which any other frontend can call unchanged later.

## Decision

`simple-change serve` serves the page at `/unexplained` and the API under `/sec/change/`. The page is server-rendered HTML with one stylesheet. It has no scripts and no inline styles, so a strict Content-Security-Policy (`default-src 'none'`) holds. While the backfill is still reading, the page refreshes itself every 10 seconds with a meta refresh. Light and dark themes follow `prefers-color-scheme`. The logo files are copied from `docs/brand` by `go generate` and checked byte for byte by a test.

Every read is scoped to one org. A local install serves one org (`--org`) on the loopback interface only. With `SIMPLE_CHANGE_API_TOKENS` set, each bearer token maps to one org, and another org's data is answered 404.

## Consequences

- The API is the contract (`docs/openapi.json`). Another frontend can render the same data without changes to SimpleChange.
- No new dependencies, and no JavaScript toolchain in the repo.
- A page with no scripts cannot update in place. It reloads as a whole while the backfill runs, which is enough for a first screen.
- The token mode is not a login system. It is a stand-in for an install that is not on loopback.
- **Revisit when** the page needs interaction that plain HTML forms cannot give.
