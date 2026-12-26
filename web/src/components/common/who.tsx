import { Bot, GitBranch, HelpCircle, User } from "lucide-react";
import type { Who } from "@/api/schemas";
import { Badge } from "@/components/ui/chip";
import { Tooltip } from "@/components/ui/tooltip";
import { cn } from "@/lib/format";

const kindIcon = { person: User, automation: Bot, repo: GitBranch, nobody: HelpCircle } as const;

const confidenceWords: Record<Who["confidence"], string> = {
  high: "High confidence: the record proves who acted.",
  medium: "Medium confidence: strong evidence, not proof.",
  low: "Low confidence: rests on a name the caller chose.",
  none: "Nobody linked: the record does not prove which person or repository acted.",
};

// ConfidenceBadge always shows how sure attribution is: a weak link must
// never look like a sure one.
export function ConfidenceBadge({ confidence }: { confidence: Who["confidence"] }) {
  const tone = confidence === "high" ? "brand" : confidence === "none" ? "amber" : "neutral";
  return (
    <Tooltip content={confidenceWords[confidence]}>
      <Badge tone={tone} className="h-[18px] shrink-0 px-1.5 text-[11px]">
        {confidence === "none" ? "unlinked" : confidence}
      </Badge>
    </Tooltip>
  );
}

// WhoCell names who made a change, with the confidence next to the name.
// "Nobody linked" is said plainly, in amber with its own icon.
export function WhoCell({ who, className }: { who: Who; className?: string }) {
  const Icon = kindIcon[who.kind];
  const nobody = who.kind === "nobody";
  return (
    <span className={cn("flex max-w-full min-w-0 items-center gap-1.5", className)}>
      <Icon className={cn("size-3.5 shrink-0", nobody ? "text-amber" : "text-muted-foreground")} aria-hidden />
      <span className={cn("truncate", nobody && "text-amber")}>{who.label}</span>
      {!nobody ? <ConfidenceBadge confidence={who.confidence} /> : null}
    </span>
  );
}
