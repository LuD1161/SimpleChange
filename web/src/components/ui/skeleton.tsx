import { cn } from "@/lib/format";

// Skeleton is a grey block in the shape of the content it stands in for.
export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden className={cn("animate-pulse rounded-md bg-muted", className)} />;
}
