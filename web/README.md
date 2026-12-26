# SimpleChange web UI

The single-page app `simple-change serve` answers at `/`. It is built to static files that the Go binary embeds (`internal/server/webui/dist`, checked in), so SimpleChange still ships as one binary with no Node at run time. Why JavaScript, and what the security rules are: [ADR-0018](../docs/adr/0018-web-ui-uses-javascript.md).

## Working on it

```sh
cd web
bun install                 # once
bun run dev                 # Vite on :5173; /api and /sec go to a serve on 127.0.0.1:8080
bun run build               # tsc strict, then the build into ../internal/server/webui/dist
bun run lint                # eslint (no `any`, React hooks rules)
bun run check-schemas       # the server's recorded answers parse with src/api/schemas.ts
bun test                    # URL state round trip (src/lib/url.test.ts)
E2E_BASE=http://127.0.0.1:8080 bun run e2e   # browser tests against a running serve (Chrome at E2E_CHROME, default /usr/bin/google-chrome); E2E_SHOTS=<dir> saves resize screenshots
```

Run `simple-change serve` in another terminal for `bun run dev`, or rebuild the binary (`go build ./cmd/simple-change`) after `bun run build` to see the embedded build. Commit the build with the source: CI rebuilds it from `bun.lock` and fails if it differs. `make web` and `make web-check` (repository root) do the same.

When the API changes (`internal/server/v2.go`): update `src/api/schemas.ts`, then `go test ./internal/server -run TestV2MatchesSchemas -update-v2` rewrites `src/api/testdata/`, and `bun run check-schemas` must pass. Review the testdata diff: it is the API change.

## Folders

| Path | Holds |
| --- | --- |
| `src/api/schemas.ts` | Zod schemas of every `/api/v2` answer; types come from them with `z.infer`. |
| `src/api/client.ts` | `apiGet(schema, path, params, signal)`: fetch, parse, typed errors; the API token for multi-org servers. |
| `src/api/queries.ts` | Query keys and `queryOptions` for every endpoint. |
| `src/lib/url.ts` | URL state: reading filters, sort, page from the query string, and `update()` to change them. |
| `src/lib/format.ts` | `cn`, number and time formatting, middle truncation. |
| `src/store/ui.ts` | Zustand: theme, sidebar, search open, expanded timeline entries. |
| `src/components/ui/` | Building blocks: button, card and section card, chip and badge, input, select, tooltip, skeleton, empty/error box, pager, middle-truncated text with copy. |
| `src/components/common/` | Domain pieces used on several pages: who made a change (with confidence), relative time, resource type icon. |
| `src/components/layout/` | The frame: sidebar, header with search and data badge, phone tabs, partial-read banner. |
| `src/components/resources/` | Home page parts: stat tiles, the changes chart (lazy), filter chips, the resource table. |
| `src/pages/` | One file per route. `resource.tsx` and `unexplained.tsx` are stubs to build out. |
| `src/router.tsx` | Routes. Keep in step with `SPARoutes` in `internal/server/webui.go`. |

## Conventions

- **Where state lives.** Server data lives only in TanStack Query; never copy it into Zustand or `useState`. Filters, search, sort, page and the selected graph node live in the URL (`src/lib/url.ts`), so refresh, Back and shared links keep them. Zustand holds the rest of the shared UI state.
- **Query keys** are `[endpoint, params]`: `["resources", {type, account, who, console, unlisted, q, sort, dir, page}]`, `["resource", id]`, `["timeline", id, {who, identity, call}]`, `["graph", id]`, `["search", q]`, `["summary", filters]`, `["unexplained", {...filters, reason, page}]`, `["meta"]`. Use the helpers in `queryKeys`; build params from the URL helpers so equal views share a cache entry.
- **Caching.** `staleTime` is 5 minutes and nothing refetches on window focus (`src/main.tsx`). Lists use `placeholderData: keepPreviousData`, so the old rows stay on screen (dimmed) while the next page or filter loads. Prefetch on hover (`queryClient.prefetchQuery`) before a click.
- **Resource page URL keys** (`RESOURCE_PAGE_KEYS`, `readResourcePageState` in `src/lib/url.ts`): `who`, `identity`, `call` narrow the timeline (a graph node's `filter.param`/`value`), `node` is the selected graph node id.
- **Facet dropdowns** ask `facets/{type|account|who}?fq=` as the user types (`facetQuery`); never load a facet's values from the list answer. Render at most 50 rows; the rest is "type to narrow".
- **URL state helpers.** `useResourceListParams()` and `useUnexplainedParams()` return `[params, update]`. `update({type: ["iam_role"]})` pushes a history entry and drops the page number; `update({page: 2})` keeps the filters. Empty values (`null`, `""`, `false`, `[]`) remove the key. `resourcesHref(patch)` builds a link to the filtered list.
- **Honesty.** Show `null` as unknown (a dash with a tooltip, or words), never as 0. Show the confidence next to every name (`WhoCell`, `ConfidenceBadge`). "Nobody linked" keeps its words and amber. Amber means unexplained and nothing else; red is deleted, green is created; never colour alone, always a word or icon too.
- **Looks.** Colours are CSS variables in `src/index.css` (dark is the default). Body 14px, labels 12px, card titles 16px medium, big numbers 24px bold, tabular figures everywhere. Radius 10px, cards 14px with a hairline ring. Skeletons, not spinners; an empty or failed state is the dashed `EmptyState` with one sentence.
- **Speed.** Load heavy code (charts, the graph) with `lazy()`. Keep skeletons the size of the content so nothing jumps. Motion is 150 ms for hover colour and 300 ms for the page fade, and `prefers-reduced-motion` turns it off.
- **CSP.** No inline `<script>` or `<style>` elements and no `style="..."` in HTML; React's `style` prop is fine (it sets styles through the DOM). No requests to other hosts.
- **Types.** TypeScript strict with `noUncheckedIndexedAccess`; no `any` (eslint fails on it). Parse, don't cast: data from the network goes through a schema.
