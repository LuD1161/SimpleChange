import { useQuery } from "@tanstack/react-query";
import { lazy, Suspense, useMemo } from "react";
import { metaQuery, resourcesQuery, summaryQuery } from "@/api/queries";
import { FilterChips } from "@/components/resources/filter-chips";
import { ResourceTable } from "@/components/resources/resource-table";
import { StatTiles } from "@/components/resources/stat-tiles";
import { Button } from "@/components/ui/button";
import { SectionCard } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty";
import { Pager } from "@/components/ui/pager";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorState } from "@/pages/error";
import { formatNumber } from "@/lib/format";
import { useResourceListParams } from "@/lib/url";
import type { SortKey } from "@/api/schemas";

const ChangesChart = lazy(() => import("@/components/resources/changes-chart"));

const DEFAULT_DIR: Record<SortKey, "asc" | "desc"> = {
  last: "desc",
  changes: "desc",
  unexplained: "desc",
  name: "asc",
  type: "asc",
  account: "asc",
  region: "asc",
};

export function ResourcesPage() {
  const [params, update] = useResourceListParams();
  const { sort, dir } = params;
  const filters = useMemo(
    () => ({ type: params.type, account: params.account, who: params.who, console: params.console, unlisted: params.unlisted, q: params.q }),
    [params],
  );
  const list = useQuery(resourcesQuery(params));
  const summary = useQuery(summaryQuery(filters));
  const meta = useQuery(metaQuery());

  const activeDir = dir || DEFAULT_DIR[sort];
  const onSort = (k: SortKey) => {
    if (k === sort) update({ dir: activeDir === "asc" ? "desc" : "asc", sort: k === "last" ? null : k });
    else update({ sort: k === "last" ? null : k, dir: null });
  };
  const hasFilters = filters.type.length > 0 || filters.account || filters.who || filters.console || filters.unlisted || filters.q;

  const hrefWith = (patch: Record<string, string>) => {
    const q = new URLSearchParams();
    for (const t of filters.type) q.append("type", t);
    if (filters.account) q.set("account", filters.account);
    for (const [k, v] of Object.entries(patch)) q.set(k, v);
    return `${patch.console ? "/" : "/unexplained"}?${q.toString()}`;
  };

  return (
    <>
      <div className="flex items-baseline justify-between gap-4">
        <h1 className="text-lg font-semibold">Resources</h1>
        {filters.q ? (
          <span className="text-xs text-muted-foreground">
            Matching “{filters.q}” ·{" "}
            <button type="button" className="underline hover:text-foreground" onClick={() => update({ q: null })}>
              clear
            </button>
          </span>
        ) : null}
      </div>
      <StatTiles
        summary={summary.data}
        notListed={meta.data?.not_listed.calls ?? null}
        hrefs={{ unexplained: hrefWith({}), console: hrefWith({ console: "1" }) }}
      />
      <SectionCard
        title="Changes over time"
        description={`Per ${summary.data?.bucket ?? "day"}, with the filters below. Amber is unexplained.`}
      >
        {summary.isError ? (
          <ErrorState error={summary.error} retry={() => void summary.refetch()} />
        ) : !summary.data ? (
          <Skeleton className="h-[220px] w-full" />
        ) : summary.data.series.length === 0 ? (
          <EmptyState className="h-[220px]">No changes match these filters.</EmptyState>
        ) : (
          <Suspense fallback={<Skeleton className="h-[220px] w-full" />}>
            <ChangesChart summary={summary.data} />
          </Suspense>
        )}
      </SectionCard>
      <SectionCard
        title={filters.unlisted ? "Calls without a resource" : "Changed resources"}
        description={
          filters.unlisted
            ? "Calls that name no resource and have no detailed rule, grouped by call."
            : list.data
              ? `Newest change first. ${formatNumber(list.data.not_listed.calls)} calls that name no resource are not listed.`
              : "Newest change first."
        }
        action={
          hasFilters ? (
            <Button size="sm" variant="ghost" onClick={() => update({ type: null, account: null, who: null, console: null, unlisted: null, q: null })}>
              Clear filters
            </Button>
          ) : null
        }
      >
        <div className="mb-3">
          <FilterChips data={list.data} filters={filters} update={update} />
        </div>
        {list.isError && !list.data ? (
          <ErrorState error={list.error} retry={() => void list.refetch()} />
        ) : list.data && list.data.total === 0 ? (
          <EmptyState>
            {meta.data && meta.data.changes === 0
              ? "No changes have been read yet. Run `simple-change timeline ingest` or `backfill`, then reload."
              : "No resource matches these filters. Clear a filter to see more."}
          </EmptyState>
        ) : (
          <>
            <ResourceTable
              items={list.data?.items}
              sort={sort}
              dir={activeDir}
              onSort={onSort}
              loading={list.isPending}
              dimmed={list.isPlaceholderData}
            />
            {list.data ? (
              <Pager page={list.data.page} pageSize={list.data.page_size} total={list.data.total} onPage={(p) => update({ page: p > 1 ? p : null })} />
            ) : null}
          </>
        )}
      </SectionCard>
    </>
  );
}
