import type { ReactNode } from "react";
import { AlertTriangle, Inbox } from "lucide-react";
import { cn } from "@/lib/format";

// EmptyState is a dashed box with one plain sentence: what happened and what
// to do next.
export function EmptyState({
  children,
  tone = "empty",
  action,
  className,
}: {
  children: ReactNode;
  tone?: "empty" | "error";
  action?: ReactNode;
  className?: string;
}) {
  const Icon = tone === "error" ? AlertTriangle : Inbox;
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={cn(
        "flex flex-col items-center justify-center gap-2 rounded-[var(--radius-card)] border border-dashed border-border px-6 py-10 text-center text-sm text-muted-foreground",
        className,
      )}
    >
      <Icon className={cn("size-5", tone === "error" ? "text-danger" : "")} aria-hidden />
      <p className="max-w-prose">{children}</p>
      {action}
    </div>
  );
}
