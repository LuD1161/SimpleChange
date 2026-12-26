import type { ComponentProps, ReactNode } from "react";
import { cn, formatNumber } from "@/lib/format";

// Chip is a filter pill: brand ring and light brand fill when selected, with
// the count of what it would show.
export function Chip({
  selected,
  count,
  children,
  className,
  ...props
}: ComponentProps<"button"> & { selected?: boolean; count?: number | null; children: ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={selected}
      className={cn(
        "inline-flex h-7 shrink-0 items-center gap-1.5 rounded-full px-3 text-xs ring-1 transition-colors duration-150",
        selected
          ? "bg-brand-soft text-foreground ring-brand"
          : "bg-muted/60 text-muted-foreground ring-border hover:bg-muted hover:text-foreground",
        className,
      )}
      {...props}
    >
      {children}
      {count !== undefined && count !== null ? (
        <span className={cn("tabular-nums", selected ? "text-brand" : "text-muted-foreground")}>{formatNumber(count)}</span>
      ) : null}
    </button>
  );
}

// Badge is a small pill for a status.
export function Badge({
  tone = "neutral",
  className,
  ...props
}: ComponentProps<"span"> & { tone?: "neutral" | "brand" | "amber" | "danger" | "created" }) {
  const tones = {
    neutral: "bg-muted text-muted-foreground",
    brand: "bg-brand-soft text-brand",
    amber: "bg-amber-soft text-amber",
    danger: "bg-danger-soft text-danger",
    created: "bg-created-soft text-created",
  } as const;
  return (
    <span
      className={cn("inline-flex h-5 items-center gap-1 rounded-full px-2 text-xs whitespace-nowrap [&_svg]:size-3", tones[tone], className)}
      {...props}
    />
  );
}
