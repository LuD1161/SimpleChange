// Stub for Step B: the resource page (header, graph card, timeline card).
// The data is ready: resourceQuery, graphQuery and timelineQuery in
// api/queries.ts. The selected graph node goes in the URL as ?node=<id>.
import { useQuery } from "@tanstack/react-query";
import { useParams } from "react-router";
import { resourceQuery } from "@/api/queries";
import { SectionCard } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorState } from "@/pages/error";

export function ResourcePage() {
  const { id = "" } = useParams();
  const q = useQuery(resourceQuery(id));
  if (q.isError) return <ErrorState error={q.error} retry={() => void q.refetch()} />;
  if (!q.data) return <Skeleton className="h-24 w-full rounded-[var(--radius-card)]" />;
  return (
    <>
      <h1 className="text-lg font-semibold">{q.data.name}</h1>
      <p className="font-mono text-xs break-all text-muted-foreground">{q.data.arn ?? q.data.subject}</p>
      <SectionCard title="How changes reached it" description="Who, the AWS identity they used, the API call, the resource.">
        <EmptyState>The graph is coming next.</EmptyState>
      </SectionCard>
      <SectionCard title="Timeline" description="Every change, newest first.">
        <EmptyState>The timeline is coming next.</EmptyState>
      </SectionCard>
    </>
  );
}
