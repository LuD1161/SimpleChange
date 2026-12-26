// Query keys and query options, in one place. A key is the endpoint name
// followed by its parameters object, so every query for an endpoint can be
// invalidated with its first element.
import { keepPreviousData, queryOptions } from "@tanstack/react-query";
import { apiGet } from "./client";
import {
  FacetValues,
  Graph,
  Meta,
  ResourceDetail,
  ResourceList,
  Search,
  Summary,
  Timeline,
  Unexplained,
  type FacetName,
  type Reason,
  type SortKey,
  type WhoKind,
} from "./schemas";

export interface ResourceFilters {
  type: readonly string[];
  account: readonly string[];
  who: readonly WhoKind[];
  console: boolean;
  unlisted: boolean;
  q: string;
}

export interface ResourceListParams extends ResourceFilters {
  sort: SortKey;
  dir: "asc" | "desc" | "";
  page: number;
}

export interface TimelineParams {
  who?: string;
  identity?: string;
  call?: string;
}

export interface UnexplainedParams extends ResourceFilters {
  reason: Reason | "";
  page: number;
}

export const queryKeys = {
  meta: () => ["meta"] as const,
  summary: (f: ResourceFilters) => ["summary", f] as const,
  resources: (p: ResourceListParams) => ["resources", p] as const,
  resource: (id: string) => ["resource", id] as const,
  timeline: (id: string, p: TimelineParams) => ["timeline", id, p] as const,
  graph: (id: string) => ["graph", id] as const,
  search: (q: string) => ["search", q] as const,
  unexplained: (p: UnexplainedParams) => ["unexplained", p] as const,
  facet: (name: FacetName, f: ResourceFilters, fq: string) => ["facet", name, f, fq] as const,
};

function filterParams(f: ResourceFilters) {
  return { type: f.type, account: f.account, who: f.who, console: f.console, unlisted: f.unlisted, q: f.q };
}

export const metaQuery = () =>
  queryOptions({ queryKey: queryKeys.meta(), queryFn: ({ signal }) => apiGet(Meta, "meta", {}, signal) });

export const summaryQuery = (f: ResourceFilters) =>
  queryOptions({
    queryKey: queryKeys.summary(f),
    queryFn: ({ signal }) => apiGet(Summary, "summary", filterParams(f), signal),
    placeholderData: keepPreviousData,
  });

export const resourcesQuery = (p: ResourceListParams) =>
  queryOptions({
    queryKey: queryKeys.resources(p),
    queryFn: ({ signal }) =>
      apiGet(ResourceList, "resources", { ...filterParams(p), sort: p.sort, dir: p.dir, page: p.page > 1 ? p.page : null }, signal),
    placeholderData: keepPreviousData,
  });

export const resourceQuery = (id: string) =>
  queryOptions({
    queryKey: queryKeys.resource(id),
    queryFn: ({ signal }) => apiGet(ResourceDetail, `resources/${encodeURIComponent(id)}`, {}, signal),
  });

export const timelineQuery = (id: string, p: TimelineParams) =>
  queryOptions({
    queryKey: queryKeys.timeline(id, p),
    queryFn: ({ signal }) => apiGet(Timeline, `resources/${encodeURIComponent(id)}/timeline`, { ...p }, signal),
    placeholderData: keepPreviousData,
  });

export const graphQuery = (id: string) =>
  queryOptions({
    queryKey: queryKeys.graph(id),
    queryFn: ({ signal }) => apiGet(Graph, `resources/${encodeURIComponent(id)}/graph`, {}, signal),
  });

export const searchQuery = (q: string) =>
  queryOptions({
    queryKey: queryKeys.search(q),
    queryFn: ({ signal }) => apiGet(Search, "search", { q }, signal),
    placeholderData: keepPreviousData,
  });

export const unexplainedQuery = (p: UnexplainedParams) =>
  queryOptions({
    queryKey: queryKeys.unexplained(p),
    queryFn: ({ signal }) =>
      apiGet(Unexplained, "unexplained", { ...filterParams(p), reason: p.reason, page: p.page > 1 ? p.page : null }, signal),
    placeholderData: keepPreviousData,
  });

// facetQuery is one filter's values for its dropdown: at most 50, matching
// fq, counted under every other filter. The dropdown asks again as the user
// types, so a facet with thousands of values never loads whole.
export const facetQuery = (name: FacetName, f: ResourceFilters, fq: string) =>
  queryOptions({
    queryKey: queryKeys.facet(name, f, fq),
    queryFn: ({ signal }) => apiGet(FacetValues, `facets/${name}`, { ...filterParams(f), fq }, signal),
    placeholderData: keepPreviousData,
  });
