import { Link } from "react-router";
import type { Summary } from "@/api/schemas";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip } from "@/components/ui/tooltip";
import { cn, formatNumber } from "@/lib/format";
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
  notListed,
  hrefs,
}: {
  summary: Summary | undefined;
  notListed: number | null;
  hrefs: { unexplained: string; console: string };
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
  const share = summary.changes > 0 ? Math.round((summary.unexplained / summary.changes) * 100) : null;
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      <StatTile
        label="Resources changed"
        value={summary.resources}
        context={notListed !== null ? `${formatNumber(notListed)} calls without a resource not listed` : "with the filters below"}
        help="Resources with at least one change that matches the filters. Calls that name no resource are counted apart."
      />
      <StatTile label="Changes" value={summary.changes} context="writes read from CloudTrail" help="Every change to the resources listed." />
      <StatTile
        label="Unexplained"
        value={summary.unexplained}
        tone="amber"
        to={hrefs.unexplained}
        context={share === null ? "no changes yet" : `${share}% of changes`}
        help="Changes made in the console, or that nobody can be linked to, or linked only weakly."
      />
      <StatTile
        label="Made in the console"
        value={summary.clickops}
        to={hrefs.console}
        context="by hand, not through code"
        help="Changes made by hand in the AWS console."
      />
    </div>
  );
});
