// URL state. Filters, search, sort, page and the selected graph node live in
// the query string, so refresh, Back and a shared link all show the same
// view. Read them with the hooks below; change them with update(), which
// drops the page number whenever a filter changes.
import { useCallback, useMemo } from "react";
import { useSearchParams } from "react-router";
import type { ResourceFilters, ResourceListParams, UnexplainedParams } from "@/api/queries";
import { Reason, SortKey, WhoKind } from "@/api/schemas";

export type ParamPatch = Record<string, string | number | boolean | readonly string[] | null | undefined>;

// Keys that are not filters: changing them keeps the page number.
const NON_FILTER = new Set(["page", "node"]);

export function applyPatch(prev: URLSearchParams, patch: ParamPatch): URLSearchParams {
  const next = new URLSearchParams(prev);
  let filterChanged = false;
  for (const [k, v] of Object.entries(patch)) {
    if (!NON_FILTER.has(k)) filterChanged = true;
    next.delete(k);
    if (v === undefined || v === null || v === "" || v === false) continue;
    if (Array.isArray(v)) {
      if (v.length > 0) next.set(k, v.join(","));
    } else {
      next.set(k, v === true ? "1" : String(v));
    }
  }
  if (filterChanged && !("page" in patch)) next.delete("page");
  return next;
}

// useUrlState returns the query string and a setter that pushes a history
// entry, so Back undoes a filter.
export function useUrlState() {
  const [params, setParams] = useSearchParams();
  const update = useCallback(
    (patch: ParamPatch, opts?: { replace?: boolean }) =>
      // flushSync: the click's own feedback (a chip turning selected, the
      // table dimming) is drawn at once, not as a low-priority transition.
      setParams((prev) => applyPatch(prev, patch), { replace: opts?.replace ?? false, preventScrollReset: true, flushSync: true }),
    [setParams],
  );
  return [params, update] as const;
}

// list reads a multi-value key ("a,b"), sorted so equal views share one
// cache entry and one URL.
export function list(p: URLSearchParams, key: string): string[] {
  return [...new Set((p.get(key) ?? "").split(",").filter(Boolean))].sort();
}

export function readFilters(p: URLSearchParams): ResourceFilters {
  return {
    type: list(p, "type"),
    account: list(p, "account"),
    who: list(p, "who").filter((w): w is WhoKind => WhoKind.safeParse(w).success),
    console: p.get("console") === "1",
    unlisted: p.get("unlisted") === "1",
    q: p.get("q") ?? "",
  };
}

export function readPage(p: URLSearchParams): number {
  const n = Number.parseInt(p.get("page") ?? "1", 10);
  return Number.isFinite(n) && n > 0 ? n : 1;
}

export function readResourceListParams(p: URLSearchParams): ResourceListParams {
  const sort = SortKey.safeParse(p.get("sort"));
  const dir = p.get("dir");
  return {
    ...readFilters(p),
    sort: sort.success ? sort.data : "last",
    dir: dir === "asc" || dir === "desc" ? dir : "",
    page: readPage(p),
  };
}

export function readUnexplainedParams(p: URLSearchParams): UnexplainedParams {
  const reason = Reason.safeParse(p.get("reason"));
  return { ...readFilters(p), reason: reason.success ? reason.data : "", page: readPage(p) };
}

// useResourceListParams is the resource list's URL state, memoised on the
// query string so query keys stay stable between renders.
export function useResourceListParams() {
  const [params, update] = useUrlState();
  const qs = params.toString();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const value = useMemo(() => readResourceListParams(params), [qs]);
  return [value, update] as const;
}

export function useUnexplainedParams() {
  const [params, update] = useUrlState();
  const qs = params.toString();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const value = useMemo(() => readUnexplainedParams(params), [qs]);
  return [value, update] as const;
}

// writeResourceListParams is the inverse of readResourceListParams: the
// query string of a view, with defaults left out, so a copied link names
// exactly the view on screen.
export function writeResourceListParams(v: ResourceListParams): URLSearchParams {
  return applyPatch(new URLSearchParams(), {
    type: v.type,
    account: v.account,
    who: v.who,
    console: v.console,
    unlisted: v.unlisted,
    q: v.q,
    sort: v.sort === "last" ? null : v.sort,
    dir: v.dir,
    page: v.page > 1 ? v.page : null,
  });
}

// URL keys of the resource page (/resources/:id), for step B: the timeline
// narrowed by a graph node is ?who=, ?identity= or ?call= (the node's
// filter.param and value), and the selected node is ?node=<graph node id>.
export const RESOURCE_PAGE_KEYS = ["who", "identity", "call", "node"] as const;

export interface ResourcePageState {
  who: string;
  identity: string;
  call: string;
  node: string;
}

export function readResourcePageState(p: URLSearchParams): ResourcePageState {
  return { who: p.get("who") ?? "", identity: p.get("identity") ?? "", call: p.get("call") ?? "", node: p.get("node") ?? "" };
}

// resourcesHref links to the resource list with these filters.
export function resourcesHref(patch: ParamPatch): string {
  const qs = applyPatch(new URLSearchParams(), patch).toString();
  return qs ? `/?${qs}` : "/";
}
