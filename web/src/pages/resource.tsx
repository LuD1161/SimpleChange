import dagre from "@dagrejs/dagre";
import { useQuery } from "@tanstack/react-query";
import {
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo, useState } from "react";
import { useParams } from "react-router";
import { graphQuery, resourceQuery, timelineQuery, type TimelineParams } from "@/api/queries";
import type { Entry, GraphNode } from "@/api/schemas";
import { RelativeTime } from "@/components/common/time";
import { WhoCell } from "@/components/common/who";
import { Badge } from "@/components/ui/chip";
import { SectionCard } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useUrlState } from "@/lib/url";
import { cn, formatNumber } from "@/lib/format";
import { ErrorState } from "@/pages/error";

const columnLabel = { who: "Who", identity: "AWS identity", call: "API call", resource: "Resource" } as const;

function graphLayout(nodes: Node[], edges: Edge[]): Node[] {
  const graph = new dagre.graphlib.Graph();
  graph.setDefaultEdgeLabel(() => ({}));
  graph.setGraph({ rankdir: "LR", nodesep: 20, ranksep: 65, marginx: 20, marginy: 20 });
  for (const node of nodes) graph.setNode(node.id, { width: 210, height: 72 });
  for (const edge of edges) graph.setEdge(edge.source, edge.target);
  dagre.layout(graph);
  return nodes.map((node) => {
    const point = graph.node(node.id) as { x: number; y: number };
    return { ...node, position: { x: point.x - 105, y: point.y - 36 } };
  });
}

function GraphNodeCard({ data }: { data: { node: GraphNode; selected: boolean; onSelect: () => void } }) {
  const { node, selected, onSelect } = data;
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        "relative block w-[210px] rounded-xl border bg-card px-3 py-2.5 text-left shadow-card transition-colors hover:border-brand",
        selected ? "border-brand ring-2 ring-brand/20" : "border-border",
      )}
      aria-label={`Filter timeline by ${node.label}`}
    >
      <Handle type="target" position={Position.Left} className="!size-2 !border-border !bg-muted-foreground" />
      <div className="text-[11px] uppercase tracking-wide text-muted-foreground">{columnLabel[node.column]}</div>
      <div className="truncate text-sm font-medium" title={node.label}>{node.label}</div>
      <div className="mt-1 flex gap-2 text-[11px] text-muted-foreground">
        <span>{formatNumber(node.count)} changes</span>
        {node.unexplained > 0 ? <span className="text-amber">{formatNumber(node.unexplained)} unexplained</span> : null}
      </div>
      <Handle type="source" position={Position.Right} className="!size-2 !border-border !bg-muted-foreground" />
    </button>
  );
}

function ResourceGraph({ id, selected, onSelect }: { id: string; selected: string; onSelect: (node: GraphNode) => void }) {
  const q = useQuery({ ...graphQuery(id), staleTime: 5 * 60_000 });
  const flow = useMemo(() => {
    if (!q.data) return { nodes: [], edges: [] };
    const nodes: Node[] = q.data.nodes.map((node) => ({
      id: node.id,
      type: "default",
      data: { node, selected: selected === node.id, onSelect: () => onSelect(node) },
      position: { x: 0, y: 0 },
      draggable: false,
      selectable: false,
    }));
    const edges: Edge[] = q.data.edges.map((edge, i) => ({
      id: `${edge.source}-${edge.target}-${i}`,
      source: edge.source,
      target: edge.target,
      label: formatNumber(edge.count),
      type: "smoothstep",
      animated: false,
      style: { stroke: "var(--border)", strokeWidth: 1.4 },
      labelStyle: { fill: "var(--muted-foreground)", fontSize: 11 },
      labelBgStyle: { fill: "var(--card)", fillOpacity: 0.9 },
    }));
    return { nodes: graphLayout(nodes, edges), edges };
  }, [q.data, selected, onSelect]);

  if (q.isError) return <ErrorState error={q.error} retry={() => void q.refetch()} />;
  if (q.isPending) return <Skeleton className="h-64 w-full rounded-[var(--radius-card)]" />;
  if (q.data.nodes.length === 0) return <EmptyState>No linked identity or API call was found for this resource.</EmptyState>;
  return (
    <div className="h-[350px] overflow-hidden rounded-xl border border-border bg-background/50" aria-label="Change path graph">
      <ReactFlow
        nodes={flow.nodes}
        edges={flow.edges}
        nodeTypes={{ default: GraphNodeCard }}
        fitView
        fitViewOptions={{ padding: 0.18 }}
        minZoom={0.25}
        maxZoom={1.2}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        proOptions={{ hideAttribution: true }}
      >
        <Background color="var(--border)" gap={20} size={1} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}

function valueText(value: unknown, known: boolean): string {
  if (!known) return "Unknown";
  if (value === null) return "null";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

function EntryDetails({ entry }: { entry: Entry }) {
  return (
    <div className="mt-3 space-y-3 border-t border-border pt-3 text-xs">
      {entry.values.length > 0 ? (
        <div className="space-y-2">
          {entry.values.map((value, index) => (
            <div key={`${value.path}-${index}`} className="grid gap-1 sm:grid-cols-[minmax(120px,0.7fr)_1fr]">
              <span className="font-mono text-muted-foreground">{value.path}</span>
              <span className="min-w-0 break-words">
                {value.before?.state === "known" ? <><del className="text-muted-foreground">{valueText(value.before.value, true)}</del><span className="px-1 text-muted-foreground">→</span></> : null}
                <span className="font-medium">{valueText(value.after, value.after_known)}</span>
                {value.secret ? <Badge className="ml-2">redacted</Badge> : null}
              </span>
            </div>
          ))}
        </div>
      ) : null}
      {entry.why.length > 0 ? <div><div className="mb-1 font-medium">Why this attribution</div><ul className="list-inside list-disc space-y-1 text-muted-foreground">{entry.why.map((why) => <li key={why}>{why}</li>)}</ul></div> : null}
      {entry.evidence.length > 0 ? <div><div className="mb-1 font-medium">Evidence</div><ul className="list-inside list-disc space-y-1 text-muted-foreground">{entry.evidence.map((evidence) => <li key={evidence}>{evidence}</li>)}</ul></div> : null}
      <a className="font-medium text-brand underline-offset-2 hover:underline" href={entry.raw_url} target="_blank" rel="noreferrer">Open raw event <span className="font-mono text-muted-foreground">{entry.event_id}</span></a>
    </div>
  );
}

function TimelineEntry({ entry }: { entry: Entry }) {
  const [open, setOpen] = useState(false);
  return (
    <article className="border-b border-border last:border-0">
      <button type="button" onClick={() => setOpen((v) => !v)} className="grid w-full gap-2 py-3 text-left sm:grid-cols-[minmax(0,1fr)_auto] sm:items-start">
        <div className="min-w-0">
          <p className="text-sm">
            <span className="font-medium">{entry.action === "create" ? "Created" : entry.action === "delete" ? "Deleted" : "Changed"}</span>{" "}
            {entry.values.length > 0 ? entry.values.map((value, index) => (
              <span key={`${value.path}-${index}`} className="mr-2 inline-flex flex-wrap items-baseline gap-1">
                <span className="font-mono text-xs text-muted-foreground">{value.path}</span>
                {value.before?.state === "known" ? <><del className="text-muted-foreground">{valueText(value.before.value, true)}</del><span className="text-muted-foreground">→</span></> : null}
                <span className="font-medium">{valueText(value.after, value.after_known)}</span>
              </span>
            )) : entry.what}
          </p>
          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
            <WhoCell who={entry.who} />
            <span aria-hidden>·</span><span className="font-mono">{entry.identity.text}</span>
            <span aria-hidden>·</span><span className="font-mono">{entry.call}</span>
            {entry.clickops ? <Badge tone="amber">console</Badge> : null}
          </div>
        </div>
        <span className="text-xs text-muted-foreground"><RelativeTime iso={entry.occurred_at} /></span>
      </button>
      {open ? <div className="pb-3 pl-0 sm:pl-3"><EntryDetails entry={entry} /></div> : null}
    </article>
  );
}

function Timeline({ id, params, selected, onNodeSelect }: { id: string; params: TimelineParams; selected: string; onNodeSelect: (node: GraphNode) => void }) {
  const q = useQuery({ ...timelineQuery(id, params), staleTime: 5 * 60_000 });
  if (q.isError) return <ErrorState error={q.error} retry={() => void q.refetch()} />;
  if (q.isPending) return <Skeleton className="h-80 w-full rounded-[var(--radius-card)]" />;
  if (q.data.entries.length === 0) return <EmptyState>No changes match this graph selection.</EmptyState>;
  const groups = q.data.entries.reduce<Record<string, Entry[]>>((all, entry) => {
    const day = entry.occurred_at.slice(0, 10);
    (all[day] ??= []).push(entry);
    return all;
  }, {});
  const clearFilter = () => onNodeSelect({ id: "", column: "who", label: "", kind: "", count: 0, unexplained: 0, filter: null, hidden: [] });
  return (
    <div>
      {Object.entries(groups).map(([day, entries]) => (
        <section key={day}>
          <h3 className="sticky top-0 z-10 border-b border-border bg-card/95 py-2 text-xs font-medium text-muted-foreground backdrop-blur">{new Date(`${day}T00:00:00Z`).toLocaleDateString(undefined, { weekday: "long", month: "short", day: "numeric", year: "numeric", timeZone: "UTC" })}</h3>
          {Object.values(entries.reduce<Record<string, Entry[]>>((folded, entry) => {
            const key = `${entry.action}:${entry.call}`;
            (folded[key] ??= []).push(entry);
            return folded;
          }, {})).map((sameAction) => sameAction.length > 1 ? (
            <details key={sameAction[0]?.event_id} className="group border-b border-border last:border-0">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-3 py-3 [&::-webkit-details-marker]:hidden">
                <div className="min-w-0"><p className="text-sm font-medium">{sameAction.length} × {sameAction[0]?.call}</p><p className="mt-1 text-xs text-muted-foreground">Repeated API calls · expand to inspect each change</p></div>
                <span className="shrink-0 text-xs text-muted-foreground"><RelativeTime iso={sameAction[0]?.occurred_at ?? ""} /></span>
              </summary>
              <div className="border-t border-border pl-3">{sameAction.map((entry) => <TimelineEntry key={entry.event_id} entry={entry} />)}</div>
            </details>
          ) : sameAction.map((entry) => <TimelineEntry key={entry.event_id} entry={entry} />))}
        </section>
      ))}
      <div className="pt-3 text-right text-xs text-muted-foreground">Showing {formatNumber(q.data.entries.length)} of {formatNumber(q.data.total)} changes</div>
      {selected ? <Button size="sm" variant="ghost" className="mt-2" onClick={clearFilter}>Clear graph filter</Button> : null}
    </div>
  );
}

export function ResourcePage() {
  const { id = "" } = useParams();
  const [params, update] = useUrlState();
  const selected = params.get("node") ?? "";
  const timelineParams: TimelineParams = {
    who: params.get("who") ?? undefined,
    identity: params.get("identity") ?? undefined,
    call: params.get("call") ?? undefined,
  };
  const [graphOpen, setGraphOpen] = useState(false);
  const q = useQuery(resourceQuery(id));
  const handleNodeSelect = (node: GraphNode) => {
    if (!node.filter) return;
    const isSelected = selected === node.id;
    update({ node: isSelected ? null : node.id, who: null, identity: null, call: null, [node.filter.param]: isSelected ? null : node.filter.value });
  };
  const clearGraphFilter = () => update({ node: null, who: null, identity: null, call: null });
  if (q.isError) return <ErrorState error={q.error} retry={() => void q.refetch()} />;
  if (!q.data) return <Skeleton className="h-24 w-full rounded-[var(--radius-card)]" />;
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="mb-1 text-xs text-muted-foreground"><a href="/" className="hover:text-foreground">Resources</a><span className="px-2">/</span>{q.data.type_label}</p>
          <h1 className="text-xl font-semibold tracking-tight">{q.data.name}</h1>
          <p className="mt-1 break-all font-mono text-xs text-muted-foreground">{q.data.arn ?? q.data.subject}</p>
        </div>
        <div className="flex flex-wrap gap-2"><Badge tone="neutral">{q.data.account}</Badge>{q.data.region ? <Badge>{q.data.region}</Badge> : null}{q.data.deleted ? <Badge tone="danger">deleted</Badge> : null}</div>
      </div>
      <SectionCard
        title="How changes reached it"
        description="Who → AWS identity → API call → resource. Select a node to filter the timeline."
        action={<Button size="sm" onClick={() => setGraphOpen((open) => !open)}>{graphOpen ? "Hide graph" : "Show graph"}</Button>}
      >
        {graphOpen ? <ResourceGraph id={id} selected={selected} onSelect={handleNodeSelect} /> : <div className="flex items-center justify-between gap-4 rounded-lg border border-dashed border-border px-4 py-5 text-xs text-muted-foreground"><span>The graph loads only when opened.</span><Button size="sm" variant="outline" onClick={() => setGraphOpen(true)}>Load graph</Button></div>}
      </SectionCard>
      <SectionCard title="Timeline" description="Every recorded change, newest first." className="min-w-0">
        <Timeline id={id} params={timelineParams} selected={selected} onNodeSelect={clearGraphFilter} />
      </SectionCard>
    </>
  );
}
