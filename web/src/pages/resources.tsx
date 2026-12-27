import { useQuery } from "@tanstack/react-query";
import { lazy, Suspense, useMemo } from "react";
import { metaQuery, resourcesQuery, summaryQuery } from "@/api/queries";
import { FilterBar } from "@/components/resources/filter-bar";
import { ResourceTable } from "@/components/resources/resource-table";
import { StatTiles } from "@/components/resources/stat-tiles";
import { SectionCard } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty";
import { Pager } from "@/components/ui/pager";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorState } from "@/pages/error";
import { plural } from "@/lib/format";
import { useResourceListParams, writeResourceListParams } from "@/lib/url";
import type { SortKey, Summary } from "@/api/schemas";

const ChangesChart = lazy(() => import("@/components/resources/changes-chart"));

const bucketWords: Record<Summary["bucket"], string> = { minute: "5 minutes", hour: "hour", day: "day", week: "week" };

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

  // The tiles open the page whose total they show: the Unexplained page,
  // narrowed to console changes for the console tile, or the calls that
  // name no resource.
  const hrefWith = (path: string, patch: Record<string, string>) => {
    const q = new URLSearchParams();
    if (filters.type.length > 0) q.set("type", filters.type.join(","));
    if (filters.account.length > 0) q.set("account", filters.account.join(","));
    for (const [k, v] of Object.entries(patch)) q.set(k, v);
    const qs = q.toString();
    return qs ? `${path}?${qs}` : path;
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
        hrefs={{
          unexplained: hrefWith("/unexplained", {}),
          console: hrefWith("/unexplained", { reason: "clickops" }),
          unlisted: hrefWith("/", { unlisted: "1" }),
        }}
      />
      <SectionCard
        title="Changes over time"
        description={`Per ${bucketWords[summary.data?.bucket ?? "day"]}, with the filters below. Amber is unexplained.`}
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
            : list.data && list.data.not_listed.changes > 0 ? (
              <>
                Newest change first. {plural(list.data.not_listed.changes, "change")} from{" "}
                {plural(list.data.not_listed.calls, "kind of call", "kinds of call")} are not listed.{" "}
                <button type="button" className="underline hover:text-foreground" onClick={() => update({ unlisted: true })}>
                  List them
                </button>
              </>
            ) : (
              "Newest change first."
            )
        }
      >
        <div className="mb-3">
          <FilterBar data={list.data} filters={filters} update={update} exportQuery={writeResourceListParams({ ...params, page: 1 }).toString()} />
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
