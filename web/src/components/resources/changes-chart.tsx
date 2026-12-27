// Loaded lazily: Recharts stays out of the first page's bundle.
import { memo } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Summary } from "@/api/schemas";
import { formatNumber } from "@/lib/format";

interface TipPayload {
  dataKey?: string | number;
  value?: number | string;
}

function ChartTip({ active, label, payload }: { active?: boolean; label?: string | number; payload?: readonly TipPayload[] }) {
  if (!active || !payload?.length) return null;
  const get = (k: string) => Number(payload.find((p) => p.dataKey === k)?.value ?? 0);
  return (
    <div className="rounded-md border border-border bg-card px-2.5 py-1.5 text-xs shadow-card ring-1 ring-border">
      <div className="mb-1 font-medium">{String(label).replace("T", " ").replace(/Z$/, " UTC")}</div>
      <div className="flex items-center gap-2">
        <span className="size-2 rounded-sm bg-[var(--brand)]" aria-hidden /> Explained {formatNumber(get("explained"))}
      </div>
      <div className="flex items-center gap-2">
        <span className="size-2 rounded-sm bg-[var(--amber)]" aria-hidden /> Unexplained {formatNumber(get("unexplained"))}
      </div>
    </div>
  );
}

// tickOf shortens a bucket start for the axis: "12-16" for days and weeks,
// "17:00" for hours and minutes (the day is in the tooltip).
function tickOf(bucket: Summary["bucket"]) {
  return (v: string) => (bucket === "hour" || bucket === "minute" ? v.slice(11, 16) : v.slice(5));
}

function ChangesChart({ summary }: { summary: Summary }) {
  return (
    <div className="h-[220px] w-full" role="img" aria-label={`Changes per ${summary.bucket}, explained and unexplained`}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={summary.series} margin={{ top: 4, right: 4, bottom: 0, left: -12 }} barCategoryGap={1}>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis
            dataKey="start"
            tickLine={false}
            axisLine={false}
            tick={{ fill: "var(--muted-foreground)", fontSize: 11 }}
            minTickGap={32}
            tickFormatter={tickOf(summary.bucket)}
          />
          <YAxis
            tickLine={false}
            axisLine={false}
            allowDecimals={false}
            tick={{ fill: "var(--muted-foreground)", fontSize: 11 }}
            tickFormatter={(v: number) => formatNumber(v)}
          />
          <Tooltip cursor={{ fill: "var(--muted)" }} content={<ChartTip />} isAnimationActive={false} />
          <Bar dataKey="explained" stackId="a" fill="var(--brand)" isAnimationActive={false} />
          <Bar dataKey="unexplained" stackId="a" fill="var(--amber)" radius={[2, 2, 0, 0]} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

// Memoised: a filter click re-renders the page, not the chart, until new data arrives.
export default memo(ChangesChart);
