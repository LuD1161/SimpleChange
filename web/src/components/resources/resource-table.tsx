import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import { AccountDot } from "@/components/common/account";
import { memo, useCallback } from "react";
import { Link, useNavigate } from "react-router";
import { resourceQuery, timelineQuery } from "@/api/queries";
import type { Resource, SortKey } from "@/api/schemas";
import { RelativeTime } from "@/components/common/time";
import { TypeIcon } from "@/components/common/type-icon";
import { WhoCell } from "@/components/common/who";
import { Badge } from "@/components/ui/chip";
import { Skeleton } from "@/components/ui/skeleton";
import { MiddleTruncate } from "@/components/ui/truncate";
import { cn, formatNumber } from "@/lib/format";

const actionTone = { create: "created", delete: "danger", update: "neutral" } as const;
const actionWord: Record<string, string> = { create: "created", delete: "deleted", update: "changed" };

interface Column {
  key: SortKey | null;
  label: string;
  className?: string;
  numeric?: boolean;
}

const columns: Column[] = [
  { key: "type", label: "Type", className: "whitespace-nowrap" },
  { key: "name", label: "Name" },
  { key: "account", label: "Account", className: "hidden xl:table-cell" },
  { key: "region", label: "Region", className: "hidden 2xl:table-cell" },
  { key: "last", label: "Last change", className: "whitespace-nowrap" },
  { key: null, label: "Who", className: "hidden lg:table-cell" },
  { key: "changes", label: "Changes", numeric: true },
  { key: "unexplained", label: "Unexplained", numeric: true },
];

function SortHeader({ col, sort, dir, onSort }: { col: Column; sort: SortKey; dir: "asc" | "desc"; onSort: (k: SortKey) => void }) {
  if (!col.key) return <span>{col.label}</span>;
  const active = sort === col.key;
  const Icon = !active ? ChevronsUpDown : dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <button
      type="button"
      onClick={() => col.key && onSort(col.key)}
      className={cn("inline-flex items-center gap-1 hover:text-foreground", col.numeric && "flex-row-reverse", active && "text-foreground")}
    >
      {col.label}
      <Icon className={cn("size-3", !active && "opacity-50")} aria-hidden />
    </button>
  );
}

export function ResourceTable({
  items,
  sort,
  dir,
  onSort,
  loading,
  dimmed,
}: {
  items: readonly Resource[] | undefined;
  sort: SortKey;
  dir: "asc" | "desc";
  onSort: (k: SortKey) => void;
  loading: boolean;
  dimmed: boolean;
}) {
  const qc = useQueryClient();
  const prefetch = useCallback(
    (id: string) => {
      void qc.prefetchQuery(resourceQuery(id));
      void qc.prefetchQuery(timelineQuery(id, {}));
    },
    [qc],
  );
  return (
    <div className="-mx-4 overflow-x-auto px-4">
      <table className={cn("w-full min-w-[720px] border-collapse text-sm transition-opacity duration-150", dimmed && "opacity-60")}>
        <thead>
          <tr className="border-b border-border text-left text-xs text-muted-foreground">
            {columns.map((c) => (
              <th
                key={c.label}
                scope="col"
                aria-sort={c.key && sort === c.key ? (dir === "asc" ? "ascending" : "descending") : undefined}
                className={cn("h-8 px-2 font-normal whitespace-nowrap", c.numeric && "text-right", c.className)}
              >
                <SortHeader col={c} sort={sort} dir={dir} onSort={onSort} />
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {loading && !items
            ? Array.from({ length: 12 }, (_, i) => (
                <tr key={i} className="h-9 border-b border-border/60">
                  {columns.map((c) => (
                    <td key={c.label} className={cn("px-2", c.className)}>
                      <Skeleton className="h-3.5 w-3/4" />
                    </td>
                  ))}
                </tr>
              ))
            : items?.map((r) => <ResourceRow key={r.id} r={r} prefetch={prefetch} />)}
        </tbody>
      </table>
    </div>
  );
}

// ResourceRow is memoised: while the next page or filter loads, the old rows
// stay as they are instead of re-rendering on every state change.
const ResourceRow = memo(function ResourceRow({ r, prefetch }: { r: Resource; prefetch: (id: string) => void }) {
  const navigate = useNavigate();
  return (
                <tr
                  onMouseEnter={() => prefetch(r.id)}
                  onClick={(e) => {
                    if ((e.target as HTMLElement).closest("a,button")) return;
                    void navigate(`/resources/${r.id}`);
                  }}
                  className="h-9 cursor-pointer border-b border-border/60 transition-colors duration-150 hover:bg-muted/60"
                >
                  <td className="px-2 text-xs whitespace-nowrap">
                    <span className="flex items-center gap-2" title={r.type_label}>
                      <TypeIcon type={r.type} />
                      <span className="sr-only text-muted-foreground xl:not-sr-only">{r.type_label}</span>
                    </span>
                  </td>
                  <td className="w-full max-w-0 overflow-hidden px-2">
                    <Link to={`/resources/${r.id}`} onFocus={() => prefetch(r.id)} className="block truncate font-medium hover:underline">
                      <MiddleTruncate value={r.name} max={56} />
                    </Link>
                  </td>
                  <td className="hidden px-2 font-mono text-xs whitespace-nowrap text-muted-foreground xl:table-cell">
                    <span className="flex items-center gap-1.5">
                      <AccountDot id={r.account} />
                      {r.account}
                    </span>
                  </td>
                  <td className="hidden px-2 text-xs whitespace-nowrap text-muted-foreground 2xl:table-cell">
                    {r.region ?? <span title="The record names no region">—</span>}
                  </td>
                  <td className="px-2 text-xs whitespace-nowrap">
                    <span className="flex items-center gap-1.5">
                      <Badge tone={actionTone[r.last_action as keyof typeof actionTone] ?? "neutral"}>
                        {actionWord[r.last_action] ?? r.last_action}
                      </Badge>
                      <span className="text-muted-foreground">
                        <RelativeTime iso={r.last_changed} />
                      </span>
                    </span>
                  </td>
                  <td className="hidden max-w-48 overflow-hidden px-2 text-xs lg:table-cell">
                    <WhoCell who={r.last_who} />
                  </td>
                  <td className="px-2 text-right tabular-nums">{formatNumber(r.changes)}</td>
                  <td className={cn("px-2 text-right tabular-nums", r.unexplained > 0 ? "text-amber" : "text-muted-foreground")}>
                    <span className="inline-flex items-center justify-end gap-1">
                      {r.unexplained > 0 ? <AlertTriangle className="size-3" aria-label="unexplained" /> : null}
                      {formatNumber(r.unexplained)}
                    </span>
                  </td>
                </tr>
  );
});
