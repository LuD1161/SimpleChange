import { cn } from "@/lib/format";

// accountHue is a stable hue per account id, so one account keeps its colour
// on every page. It is decoration: the account id is always written next to
// it.
export function accountHue(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) h = Math.imul(h ^ id.charCodeAt(i), 16777619);
  return Math.abs(h) % 360;
}

const dotClasses = Array.from({ length: 12 }, (_, i) => `acct-${i}`);

export function AccountDot({ id, className }: { id: string; className?: string }) {
  // Twelve CSS classes instead of an inline style: the CSP allows no style
  // attributes in markup, and twelve hues tell accounts apart well enough.
  const cls = dotClasses[Math.floor(accountHue(id) / 30)] ?? "acct-0";
  return <span aria-hidden className={cn("inline-block size-2 shrink-0 rounded-full", cls, className)} />;
}
