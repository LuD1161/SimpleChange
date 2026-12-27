import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, ArrowUpRight } from "lucide-react";
import { unexplainedQuery } from "@/api/queries";
import type { Reason } from "@/api/schemas";
import { RelativeTime } from "@/components/common/time";
import { WhoCell } from "@/components/common/who";
import { Badge, Chip } from "@/components/ui/chip";
import { SectionCard } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty";
import { Pager } from "@/components/ui/pager";
import { Skeleton } from "@/components/ui/skeleton";
import { useUnexplainedParams } from "@/lib/url";
import { formatNumber, plural } from "@/lib/format";
import { ErrorState } from "@/pages/error";

// Nobody linked first: it is the strongest reason to look, and a weak link
// is told apart from no link at all.
const reasons: { value: Reason; label: string; help: string }[] = [
  { value: "unattributed", label: "Nobody linked", help: "The evidence does not link the action to a person, automation, or repository." },
  { value: "low_confidence", label: "Low confidence", help: "Attribution relies on a name supplied by the caller." },
  { value: "clickops", label: "Console-made", help: "Made by hand in the cloud console." },
];

export function UnexplainedPage() {
  const [params, update] = useUnexplainedParams();
  const q = useQuery({ ...unexplainedQuery(params), staleTime: 5 * 60_000 });
  if (q.isError) return <ErrorState error={q.error} retry={() => void q.refetch()} />;
  return (
    <>
      <div className="flex items-start gap-3">
        <div className="mt-0.5 rounded-lg bg-amber-soft p-2 text-amber"><AlertTriangle className="size-4" aria-hidden /></div>
        <div><h1 className="text-xl font-semibold tracking-tight">Unexplained changes</h1><p className="mt-1 text-sm text-muted-foreground">Changes that need a closer look, with the evidence behind each reason.</p></div>
      </div>
      {q.isPending || !q.data ? <Skeleton className="h-80 w-full rounded-[var(--radius-card)]" /> : (
        <SectionCard
          title={<span className="flex items-center gap-2">Changes to review <Badge tone="amber">{formatNumber(q.data.total)}</Badge></span>}
          description={
            <>
              {formatNumber(q.data.reasons.unattributed ?? 0)} nobody linked · {formatNumber(q.data.reasons.low_confidence ?? 0)} low confidence ·{" "}
              {formatNumber(q.data.reasons.clickops ?? 0)} made in the console. A change can have more than one reason; every row shows its reasons.
            </>
          }
        >
          <div className="mb-4 flex flex-wrap gap-2" aria-label="Filter by reason">
            {reasons.map((reason) => <Chip key={reason.value} selected={params.reason === reason.value} count={q.data.reasons[reason.value] ?? 0} title={reason.help} onClick={() => update({ reason: params.reason === reason.value ? null : reason.value })}>{reason.label}</Chip>)}
          </div>
          {q.data.items.length === 0 ? <EmptyState>No unexplained changes match these filters.</EmptyState> : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] border-collapse text-left text-sm">
                <thead><tr className="border-b border-border text-xs text-muted-foreground"><th className="pb-2 pr-4 font-medium">Change</th><th className="pb-2 pr-4 font-medium">Who</th><th className="pb-2 pr-4 font-medium">Resource</th><th className="pb-2 pr-4 font-medium">Reason</th><th className="pb-2 font-medium">When</th></tr></thead>
                <tbody>
                  {q.data.items.map((item) => (
                    <tr key={item.event_id} className="border-b border-border/70 align-top last:border-0">
                      <td className="py-3 pr-4"><div className="font-medium">{item.call}</div><div className="mt-1 max-w-md text-xs text-muted-foreground">{item.sentence}</div></td>
                      <td className="py-3 pr-4"><WhoCell who={item.who} /></td>
                      <td className="py-3 pr-4"><a href={`/resources/${encodeURIComponent(item.resource_id)}`} className="group inline-flex max-w-[230px] items-center gap-1 font-medium hover:text-brand"><span className="truncate">{item.resource_name}</span><ArrowUpRight className="size-3 shrink-0 opacity-0 group-hover:opacity-100" aria-hidden /></a><div className="mt-1 text-xs text-muted-foreground">{item.listed ? item.type_label : "Call that names no resource"} · {item.account}{item.region ? ` · ${item.region}` : ""}</div></td>
                      <td className="py-3 pr-4"><div className="flex flex-wrap gap-1">{item.reasons.map((reason) => <Badge key={reason} tone={reason === "clickops" ? "amber" : "neutral"}>{reasons.find((r) => r.value === reason)?.label ?? reason}</Badge>)}</div><div className="mt-1 max-w-[220px] text-xs text-muted-foreground">{item.why.join(" ")}</div></td>
                      <td className="py-3 text-xs text-muted-foreground"><RelativeTime iso={item.occurred_at} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {q.data.not_listed > 0 && !params.unlisted ? (
            <p className="pt-3 text-xs text-muted-foreground">
              {plural(q.data.not_listed, "of these changes is", "of these changes are")} from calls that name no resource; they are listed here with the rest.{" "}
              <button type="button" className="underline hover:text-foreground" onClick={() => update({ unlisted: true })}>Show only those</button>
            </p>
          ) : null}
          <Pager page={q.data.page} pageSize={q.data.page_size} total={q.data.total} onPage={(page) => update({ page })} />
        </SectionCard>
      )}
    </>
  );
}
