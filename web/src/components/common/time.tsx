import { Tooltip } from "@/components/ui/tooltip";
import { relativeTime, utcTime } from "@/lib/format";

// RelativeTime shows "2h ago" with the exact UTC time in its tooltip.
export function RelativeTime({ iso, prefix }: { iso: string; prefix?: string }) {
  return (
    <Tooltip content={utcTime(iso)}>
      <time dateTime={iso} className="whitespace-nowrap tabular-nums">
        {prefix}
        {relativeTime(iso)}
      </time>
    </Tooltip>
  );
}
