// Contract of the web UI's API (/api/v2, internal/server/v2.go). Every
// response is parsed with these schemas, and the Go test
// TestV2MatchesSchemas checks the server's JSON against them, so a field
// renamed on one side fails a test instead of drawing a blank.
//
// Honesty: a value the server does not know is null, never 0 or "".
import { z } from "zod";

const isoTime = z.iso.datetime({ offset: true });

export const Confidence = z.enum(["none", "low", "medium", "high"]);
export type Confidence = z.infer<typeof Confidence>;

export const WhoKind = z.enum(["person", "automation", "repo", "nobody"]);
export type WhoKind = z.infer<typeof WhoKind>;

export const Reason = z.enum(["clickops", "unattributed", "low_confidence"]);
export type Reason = z.infer<typeof Reason>;

export const Who = z.object({
  label: z.string(),
  kind: WhoKind,
  actor_id: z.string().nullable(),
  confidence: Confidence,
  rule: z.string().nullable(),
});
export type Who = z.infer<typeof Who>;

export const Facet = z.object({ value: z.string(), label: z.string(), count: z.number().int() });
export type Facet = z.infer<typeof Facet>;

export const NotListed = z.object({ calls: z.number().int(), changes: z.number().int() });

export const Meta = z.object({
  org_id: z.string(),
  generated_at: isoTime,
  partial: z.boolean(),
  read_share: z.number().nullable(),
  window_from: isoTime,
  window_to: isoTime,
  oldest_change_at: isoTime.nullable(),
  newest_change_at: isoTime.nullable(),
  resources: z.number().int(),
  changes: z.number().int(),
  unexplained: z.number().int(),
  unexplained_by_reason: z.record(z.string(), z.number().int()),
  clickops: z.number().int(),
  not_listed: NotListed,
  attribution_engine: z.string(),
  rules_version: z.string(),
  read_from: isoTime.nullable(),
  read_to: isoTime.nullable(),
  read_seconds: z.number().int(),
});
export type Meta = z.infer<typeof Meta>;

// start is YYYY-MM-DD for day and week buckets, YYYY-MM-DDTHH:MMZ for hour
// and minute buckets (UTC).
export const Bucket = z.object({
  start: z.union([z.iso.date(), z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}Z$/)]),
  explained: z.number().int(),
  unexplained: z.number().int(),
});
export type Bucket = z.infer<typeof Bucket>;

export const SummaryNotListed = z.object({
  calls: z.number().int(),
  changes: z.number().int(),
  unexplained: z.number().int(),
  clickops: z.number().int(),
});

export const Summary = z.object({
  resources: z.number().int(),
  changes: z.number().int(),
  unexplained: z.number().int(),
  clickops: z.number().int(),
  not_listed: SummaryNotListed,
  unexplained_by_reason: z.record(z.string(), z.number().int()),
  bucket: z.enum(["minute", "hour", "day", "week"]),
  series: z.array(Bucket),
});
export type Summary = z.infer<typeof Summary>;

export const Resource = z.object({
  id: z.string(),
  key: z.string(),
  subject: z.string(),
  arn: z.string().nullable(),
  name: z.string(),
  type: z.string(),
  type_label: z.string(),
  account: z.string(),
  region: z.string().nullable(),
  first_seen: isoTime,
  last_changed: isoTime,
  last_action: z.string(),
  last_who: Who,
  deleted: z.boolean(),
  listed: z.boolean(),
  changes: z.number().int(),
  unexplained: z.number().int(),
  clickops: z.number().int(),
});
export type Resource = z.infer<typeof Resource>;

export const ResourceDetail = Resource.extend({ covered_from: isoTime.nullable() });
export type ResourceDetail = z.infer<typeof ResourceDetail>;

export const SortKey = z.enum(["last", "name", "type", "account", "region", "changes", "unexplained"]);
export type SortKey = z.infer<typeof SortKey>;

export const ResourceList = z.object({
  items: z.array(Resource),
  total: z.number().int(),
  page: z.number().int(),
  page_size: z.number().int(),
  sort: SortKey,
  dir: z.enum(["asc", "desc"]),
  facets: z.object({
    types: z.array(Facet),
    accounts: z.array(Facet),
    who: z.array(Facet),
    console: z.number().int(),
  }),
  not_listed: NotListed,
});
export type ResourceList = z.infer<typeof ResourceList>;

export const BeforeState = z.enum(["known", "not_in_log", "lifetime_start", "coverage_gap", "order_ambiguous"]);

export const Value = z.object({
  path: z.string(),
  op: z.string(),
  after: z.unknown(),
  after_known: z.boolean(),
  secret: z.boolean(),
  before: z
    .object({ state: BeforeState, value: z.unknown(), default: z.string().nullable() })
    .nullable(),
});
export type Value = z.infer<typeof Value>;

export const Identity = z.object({
  text: z.string(),
  kind: z.string(),
  key: z.string().nullable(),
  caller_arn: z.string().nullable(),
  role_arn: z.string().nullable(),
  source_identity: z.string().nullable(),
  invoked_by: z.string().nullable(),
});

export const Entry = z.object({
  event_id: z.string(),
  occurred_at: isoTime,
  action: z.string(),
  call: z.string(),
  sentence: z.string(),
  what: z.string(),
  who: Who,
  identity: Identity,
  path: z.string(),
  clickops: z.boolean(),
  clickops_confidence: z.string().nullable(),
  reasons: z.array(Reason),
  why: z.array(z.string()),
  evidence: z.array(z.string()),
  via: z.array(z.string()),
  values: z.array(Value),
  flags: z.array(z.string()),
  managed_in_code: z.string(),
  planned_in_code: z.string(),
  code_address: z.string().nullable(),
  raw_url: z.string(),
});
export type Entry = z.infer<typeof Entry>;

export const Timeline = z.object({
  entries: z.array(Entry),
  total: z.number().int(),
  matched: z.number().int(),
});
export type Timeline = z.infer<typeof Timeline>;

export const GraphColumn = z.enum(["who", "identity", "call", "resource"]);
export const GraphNode = z.object({
  id: z.string(),
  column: GraphColumn,
  label: z.string(),
  kind: z.string(),
  count: z.number().int(),
  unexplained: z.number().int(),
  filter: z.object({ param: z.enum(["who", "identity", "call"]), value: z.string() }).nullable(),
  hidden: z.array(z.string()),
});
export type GraphNode = z.infer<typeof GraphNode>;

export const Graph = z.object({
  columns: z.array(GraphColumn),
  nodes: z.array(GraphNode),
  edges: z.array(z.object({ source: z.string(), target: z.string(), count: z.number().int() })),
});
export type Graph = z.infer<typeof Graph>;

export const Search = z.object({
  query: z.string(),
  resources: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      type: z.string(),
      type_label: z.string(),
      account: z.string(),
      arn: z.string().nullable(),
    }),
  ),
  types: z.array(Facet),
});
export type Search = z.infer<typeof Search>;

export const UnexplainedItem = z.object({
  event_id: z.string(),
  resource_id: z.string(),
  resource_name: z.string(),
  type: z.string(),
  type_label: z.string(),
  account: z.string(),
  region: z.string().nullable(),
  occurred_at: isoTime,
  action: z.string(),
  call: z.string(),
  who: Who,
  reasons: z.array(Reason),
  why: z.array(z.string()),
  sentence: z.string(),
  listed: z.boolean(),
});
export type UnexplainedItem = z.infer<typeof UnexplainedItem>;

export const Unexplained = z.object({
  items: z.array(UnexplainedItem),
  total: z.number().int(),
  page: z.number().int(),
  page_size: z.number().int(),
  reasons: z.record(z.string(), z.number().int()),
  not_listed: z.number().int(),
});
export type Unexplained = z.infer<typeof Unexplained>;

export const FacetName = z.enum(["type", "account", "who"]);
export type FacetName = z.infer<typeof FacetName>;

export const FacetValues = z.object({
  facet: FacetName,
  query: z.string(),
  values: z.array(Facet),
  matched: z.number().int(),
  all: z.number().int(),
  selected: z.array(Facet),
});
export type FacetValues = z.infer<typeof FacetValues>;

export const ApiError = z.object({ error: z.string() });

// Schemas by endpoint, for the contract test (scripts/check-schemas.ts).
export const endpointSchemas = {
  meta: Meta,
  summary: Summary,
  resources: ResourceList,
  resource: ResourceDetail,
  timeline: Timeline,
  graph: Graph,
  search: Search,
  unexplained: Unexplained,
  facet: FacetValues,
} as const;
