import { Link } from "react-router";
import type { Summary } from "@/api/schemas";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip } from "@/components/ui/tooltip";
import { cn, formatNumber, plural } from "@/lib/format";
import { memo, type ReactNode } from "react";

// StatTile: muted label, big number, one line of context. A clickable tile
// opens the matching filtered list.
export function StatTile({
  label,
  value,
  context,
  to,
  tone,
  help,
}: {
  label: string;
  value: number | null;
  context: ReactNode;
  to?: string;
  tone?: "amber";
  help: string;
}) {
  const body = (
    <>
      <Tooltip content={help}>
        <span className="text-xs text-muted-foreground">{label}</span>
      </Tooltip>
      <span className={cn("mt-1 block text-2xl font-bold tabular-nums", tone === "amber" && value ? "text-amber" : "")}>
        {value === null ? "—" : formatNumber(value)}
      </span>
      <span className="mt-0.5 block truncate text-xs text-muted-foreground">{context}</span>
    </>
  );
  const cls =
    "block rounded-[var(--radius-card)] bg-card p-4 shadow-card ring-1 ring-border transition-colors duration-150";
  return to ? (
    <Link to={to} className={cn(cls, "hover:bg-muted/50")}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}

export const StatTiles = memo(function StatTiles({
  summary,
  hrefs,
}: {
  summary: Summary | undefined;
  hrefs: { unexplained: string; console: string; unlisted: string };
}) {
  if (!summary) {
    return (
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {Array.from({ length: 4 }, (_, i) => (
          <Skeleton key={i} className="h-[94px] rounded-[var(--radius-card)]" />
        ))}
      </div>
    );
  }
  // Changes, Unexplained and Console count every change, on listed
  // resources and on calls that name no resource alike, so each tile equals
  // the total on the page it opens and the frame's totals.
  const nl = summary.not_listed;
  const share = summary.changes > 0 ? Math.round((summary.unexplained / summary.changes) * 100) : null;
  const nobody = summary.unexplained_by_reason.unattributed ?? 0;
  const weak = summary.unexplained_by_reason.low_confidence ?? 0;
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      <StatTile
        label="Resources changed"
        value={summary.resources}
        to={nl.changes > 0 ? hrefs.unlisted : undefined}
        context={
          nl.changes > 0
            ? `${plural(nl.changes, "change")} from ${plural(nl.calls, "kind of call", "kinds of call")} not listed`
            : "with the filters below"
        }
        help="Resources with at least one change that matches the filters. Changes from calls that name no resource are not in the resource list; open this tile to list them."
      />
      <StatTile
        label="Changes"
        value={summary.changes}
        context={nl.changes > 0 ? `${formatNumber(summary.changes - nl.changes)} on listed resources` : "writes read from CloudTrail"}
        help="Every change that matches the filters, including changes from calls that name no resource."
      />
      <StatTile
        label="Unexplained"
        value={summary.unexplained}
        tone="amber"
        to={hrefs.unexplained}
        context={share === null ? "no changes yet" : `${formatNumber(nobody)} nobody linked · ${formatNumber(weak)} low confidence`}
        help={`Changes made in the console, or that nobody can be linked to, or linked only weakly${share === null ? "" : ` (${share}% of changes)`}. A change can have more than one reason.`}
      />
      <StatTile
        label="Made in the console"
        value={summary.clickops}
        to={hrefs.console}
        context={nl.clickops > 0 ? `${formatNumber(nl.clickops)} from calls not listed` : "by hand, not through code"}
        help="Changes made by hand in the AWS console, including those from calls that name no resource."
      />
    </div>
  );
});
