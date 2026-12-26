# ADR-0018 (SimpleChange): the web UI uses JavaScript

## Status

accepted (owner, 2026-12-26). Supersedes the "no JavaScript" part of [ADR-0001](0001-unexplained-page-served-by-simplechange.md); the rest of ADR-0001 (one binary serves the page and the API, every read scoped to one org, a strict Content-Security-Policy) still holds.

## Context

ADR-0001 chose server-rendered pages with no scripts for the first screen, and named when to revisit: "when the page needs interaction that plain HTML forms cannot give". The UI now needs that interaction:

- a resource list as the home page, filtered by type, account, who made the change and "made in the console", with counts on every choice;
- a header search that answers while you type and offers resource types as filters;
- a node graph per resource (who, the AWS identity they used, the API call, the resource) whose nodes filter the timeline;
- a resource timeline whose entries expand in place;
- answers within 100 ms for a filter click and 300 ms for a search, and an instant Back.

Plain HTML forms reload the whole page for each of these, and cannot draw a zoomable graph.

## Options

- **Keep server-rendered HTML and add small scripts by hand.** No toolchain, but every interaction above is custom code without types, and the graph alone is a large piece of work.
- **A separate frontend program** (a Node server, or a second binary). Two things to install and run, which ADR-0001 rejected for good reason.
- **A single-page app built to static files and embedded in the binary.** TypeScript (strict) and React, built by Vite with bun. `go:embed` puts the build into `simple-change`, which serves it at `/`. No Node at run time, still one binary.

## Decision

The third option. The app lives in `web/` (conventions in [web/README.md](../../web/README.md)). It uses React 19, Tailwind CSS 4, Base UI, lucide-react icons, TanStack Query 5, Zod 4, Zustand 5, React Router 7, React Flow 12 with dagre, and Recharts. The Inter and JetBrains Mono fonts (SIL Open Font License 1.1) are bundled. All other packages are MIT, ISC or Apache-2.0 licensed; `web/bun.lock` pins every version.

- **Routes.** The app answers `/`, `/resources`, `/resources/{id}` and `/unexplained` (index.html; the browser draws the page from the URL), and its files under `/assets/`, cached for good because their names carry a content hash. The pages without JavaScript moved to `/classic/unexplained`, `/classic/changes` and `/classic/events/{id}/raw`. The JSON API under `/sec/change/` is unchanged.
- **API.** The app reads a new API under `/api/v2/` (`internal/server/v2.go`) that filters, sorts, counts and pages on the server, 50 rows a page, so the browser never holds the full list. Its contract is the Zod schemas in `web/src/api/schemas.ts`: the app parses every answer with them, and CI checks the server's answers against them (`TestV2MatchesSchemas` keeps recorded answers equal to the server's, `bun run check-schemas` parses them strictly). `/api/v2` is the app's own API and may change with it; `/sec/change/` stays the stable API described by OpenAPI.
- **Honesty in the API.** A value that is not known is `null`, never `0` or `""`. Every named actor carries its confidence, and "nobody linked" is a kind of its own. Calls that name no resource are left out of the resource list, counted (`not_listed`) and listed on request. `partial` says when only part of the log window was read.
- **Security.** Every response carries `default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`. The build has no inline scripts or styles (Base UI's style elements are turned off with its CSP provider, and Vite inlines no assets). The app makes no request to any other host: no CDN, web fonts or analytics. It is read-only, with no control that changes anything. With `SIMPLE_CHANGE_API_TOKENS` set, the app asks for a token on the first 401 and keeps it in the tab's sessionStorage only.
- **The build is checked in** (`internal/server/webui/dist`, about 1.2 MB). `go install github.com/LuD1161/SimpleChange/cmd/simple-change@…` builds from the module alone and cannot run bun, so a build made in CI only would leave `go install` users without the UI. CI rebuilds the app from the lockfile and fails if the result differs from the checked-in copy, so the copy always matches the source. `make web` rebuilds it.

## Consequences

- A second toolchain (bun) is needed to change the UI, not to build or run SimpleChange. `web/go.mod` keeps the Go tools out of `web/node_modules`, where some packages ship `.go` files.
- A dependency tree to audit: about 170 packages at build time, of which the shipped bundle includes React, React DOM, React Router, TanStack Query, Zod, Zustand, Base UI, lucide-react, clsx and tailwind-merge, plus Recharts and React Flow in chunks loaded only when a chart or graph is drawn.
- The repository grows by each checked-in build; a UI change shows a build diff in review.
- Speed is measured, not assumed: frame time, filter feedback and search latency on a 1M-event synthetic store are recorded with each UI change (see the CHANGELOG entry).
- **Revisit when** the app needs a server of its own (it must not), or when the checked-in build becomes a review burden.

## Addendum: filter bar, icons, shareable links (2026-12-26)

- Filters are one bar of dropdowns (type, account, who) with search, multi-select, selected values pinned on top, "Select all shown" and "Clear", plus toggles; at phone width one "Filters" button opens a sheet. A dropdown never loads a whole facet: `GET /api/v2/facets/{type|account|who}?fq=&limit=` (default 50, at most 200) answers the values that hold the typed text, with their counts under every other filter, and the selected values with their labels. Tested with 340 accounts.
- Resource type icons are generic shapes from lucide-react (ISC license), not AWS service icons. Each account has a stable colour dot, drawn with one of twelve CSS classes (the CSP allows no style attributes in markup).
- Every bit of view state is in the URL (multi-value `type`, `account`, `who`, `console`, `unlisted`, `q`, `sort`, `dir`, `page`; on a resource page `who`, `identity`, `call`, `node`), each filter change is a history entry, and "Copy link" copies the address. `web/src/lib/url.test.ts` (`bun test`) round-trips views through the URL.
- CSV exports stream from the same in-memory index as the list (`/api/v2/resources.csv` with the list's parameters, `/api/v2/changes.csv` for everything) and never page through the API; text cells that a spreadsheet would run as a formula get a leading `'`. Their headers are pinned by a Go test.
- Browser tests (`web/e2e/ui.e2e.ts`, `bun run e2e`) use playwright-core (Apache-2.0) with an installed Chrome; no browser download. They run under Node, since Playwright's network-idle wait never fires under bun.
