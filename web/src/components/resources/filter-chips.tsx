import { useState } from "react";
import type { ResourceFilters } from "@/api/queries";
import type { Facet, ResourceList } from "@/api/schemas";
import { Chip } from "@/components/ui/chip";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip } from "@/components/ui/tooltip";
import type { ParamPatch } from "@/lib/url";

// TOP is how many choices a chip row shows before "more".
const TOP = 9;

function ChipRow({
  label,
  facets,
  selected,
  onSelect,
  multi,
}: {
  label: string;
  facets: readonly Facet[];
  selected: readonly string[];
  onSelect: (values: string[]) => void;
  multi?: boolean;
}) {
  const [more, setMore] = useState(false);
  // A selected choice stays visible even when it is not in the top.
  const shown = more ? facets : facets.filter((f, i) => i < TOP || selected.includes(f.value));
  const hidden = facets.length - shown.length;
  const toggle = (v: string) => {
    if (!multi) return onSelect(selected.includes(v) ? [] : [v]);
    onSelect(selected.includes(v) ? selected.filter((s) => s !== v) : [...selected, v]);
  };
  return (
    <div className="flex items-start gap-3">
      <span className="w-16 shrink-0 pt-1.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex flex-wrap gap-1.5" role="group" aria-label={label}>
        <Chip selected={selected.length === 0} onClick={() => onSelect([])}>
          All
        </Chip>
        {shown.map((f) => (
          <Chip key={f.value} selected={selected.includes(f.value)} count={f.count} onClick={() => toggle(f.value)}>
            {f.label}
          </Chip>
        ))}
        {hidden > 0 || more ? (
          <Chip onClick={() => setMore(!more)} aria-expanded={more}>
            {more ? "less" : `${hidden} more`}
          </Chip>
        ) : null}
      </div>
    </div>
  );
}

export function FilterChips({
  data,
  filters,
  update,
}: {
  data: ResourceList | undefined;
  filters: ResourceFilters;
  update: (p: ParamPatch) => void;
}) {
  if (!data) {
    return (
      <div className="space-y-2">
        {Array.from({ length: 3 }, (_, i) => (
          <Skeleton key={i} className="h-7 w-full max-w-3xl" />
        ))}
      </div>
    );
  }
  const f = data.facets;
  return (
    <div className="space-y-2">
      <ChipRow label="Type" facets={f.types} selected={filters.type} multi onSelect={(v) => update({ type: v })} />
      {f.accounts.length > 1 || filters.account ? (
        <ChipRow
          label="Account"
          facets={f.accounts}
          selected={filters.account ? [filters.account] : []}
          onSelect={(v) => update({ account: v[0] ?? null })}
        />
      ) : null}
      <ChipRow
        label="Who"
        facets={f.who}
        selected={filters.who ? [filters.who] : []}
        onSelect={(v) => update({ who: v[0] ?? null })}
      />
      <div className="flex items-start gap-3">
        <span className="w-16 shrink-0 pt-1.5 text-xs text-muted-foreground">Show</span>
        <div className="flex flex-wrap gap-1.5">
          <Chip selected={filters.console} count={f.console} onClick={() => update({ console: !filters.console })}>
            Made in the console
          </Chip>
          <Tooltip content="Calls that name no resource, and that SimpleChange has no detailed rule for. They are left out of the list so real resources stay visible.">
            <Chip
              selected={filters.unlisted}
              count={data.not_listed.calls}
              onClick={() => update({ unlisted: !filters.unlisted, type: null })}
            >
              Calls without a resource
            </Chip>
          </Tooltip>
        </div>
      </div>
    </div>
  );
}
