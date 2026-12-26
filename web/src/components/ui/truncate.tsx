import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { Tooltip } from "./tooltip";
import { cn, middleTruncate } from "@/lib/format";

// CopyButton copies a value; it works without a secure context fallback
// because the app is served over plain HTTP on localhost.
export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      aria-label={label}
      className="inline-flex size-5 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
      onClick={(e) => {
        e.preventDefault();
        e.stopPropagation();
        void navigator.clipboard?.writeText(value).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        });
      }}
    >
      {done ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
    </button>
  );
}

// MiddleTruncate shortens a long name in the middle and keeps the full value
// in a tooltip with a copy button.
export function MiddleTruncate({ value, max = 48, mono, className }: { value: string; max?: number; mono?: boolean; className?: string }) {
  const short = middleTruncate(value, max);
  const text = <span className={cn(mono && "font-mono", "whitespace-nowrap", className)}>{short}</span>;
  if (short === value) return text;
  return (
    <Tooltip
      content={
        <span className="flex items-start gap-2">
          <span className="font-mono break-all">{value}</span>
          <CopyButton value={value} />
        </span>
      }
    >
      {text}
    </Tooltip>
  );
}
