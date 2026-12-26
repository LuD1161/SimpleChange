import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "./button";
import { formatNumber } from "@/lib/format";

// Pager reads "1–50 of 3,210" with Prev and Next.
export function Pager({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (page: number) => void;
}) {
  if (total === 0) return null;
  const from = (page - 1) * pageSize + 1;
  const to = Math.min(page * pageSize, total);
  const last = Math.max(1, Math.ceil(total / pageSize));
  return (
    <nav aria-label="Pages" className="flex items-center justify-end gap-3 pt-3 text-xs text-muted-foreground">
      <span className="tabular-nums">
        {from > total ? "0" : `${formatNumber(from)}–${formatNumber(to)}`} of {formatNumber(total)}
      </span>
      <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page">
        <ChevronLeft /> Prev
      </Button>
      <Button size="sm" variant="outline" disabled={page >= last} onClick={() => onPage(page + 1)} aria-label="Next page">
        Next <ChevronRight />
      </Button>
    </nav>
  );
}
