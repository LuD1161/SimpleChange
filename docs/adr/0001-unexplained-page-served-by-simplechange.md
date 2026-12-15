# ADR-0001 (SimpleChange): the "Unexplained changes" page is served by the SimpleChange binary until Studio can host it

## Status

accepted (owner, 2026-12-14)

## Context

The "Unexplained changes" page is the first screen a SimpleChange user sees (design v1 §5, step 5). Design v1 §7 and hub ADR-0001 put the page in the separate UI app's TypeScript frontend, and allow a minimal static page when Studio is not installed (the `change-lite` profile: the SimpleChange binary and its store, nothing else).

Studio is not runnable in this workspace yet: getting it running locally is board task T002, which is still open. The page and its API (board tasks T031 to T033) cannot wait for it, and the M1 objective is that a user sees something useful within 30 minutes of install, without running all of Studio.

## Options

- **Wait for Studio (T002), then build the page as a Studio route.** This matches the design, but it blocks the first screen behind infrastructure that does not run here. It also means nobody can try the wedge without Studio.
- **A separate frontend project (a JavaScript build) next to SimpleChange.** This brings a second toolchain and a build step into a Go repo, and a dependency tree to audit, all for one page.
- **SimpleChange serves the page itself:** Go's standard `html/template` and `net/http`, no JavaScript, embedded in the binary. The same binary serves a JSON API described by OpenAPI, which a Studio page can call unchanged later.

## Decision

`simple-change serve` serves the page at `/unexplained` and the API under `/sec/change/`. The page is server-rendered HTML with one stylesheet. It has no scripts and no inline styles, so a strict Content-Security-Policy (`default-src 'none'`) holds. While the backfill is still reading, the page refreshes itself every 10 seconds with a meta refresh. Light and dark themes follow `prefers-color-scheme`. The logo files are the brand kit's own, copied by `go generate` and checked byte for byte by a test.

Org scope stands in for Studio's session. A local install serves one org (`--org`) on the loopback interface only. With `SIMPLE_CHANGE_API_TOKENS` set, each bearer token maps to one org, and another org's data is answered 404.

## Consequences

- The API is the contract (`docs/openapi.json`). When Studio runs (T002), a Studio route can render the same data, and this page stays as the `change-lite` page.
- No new dependencies, and no JavaScript toolchain in the repo.
- A page with no scripts cannot update in place. It reloads as a whole while the backfill runs, which is enough for M1.
- The token mode is not a login system. In Studio, Studio's session decides the org. Here it is a stand-in for an install that is not on loopback.
- **Revisit when** T002 lands and Studio can host module pages, or when the page needs interaction that plain HTML forms cannot give.
