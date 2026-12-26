import { Dialog } from "@base-ui/react/dialog";
import { Popover } from "@base-ui/react/popover";
import { Bot, ChevronDown, GitBranch, HelpCircle, Link2, MonitorSmartphone, PackageOpen, SlidersHorizontal, User, X } from "lucide-react";
import { useState, type ComponentProps, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { facetQuery, type ResourceFilters } from "@/api/queries";
import type { FacetName, ResourceList, WhoKind } from "@/api/schemas";
import { AccountDot } from "@/components/common/account";
import { TypeIcon } from "@/components/common/type-icon";
import { Skeleton } from "@/components/ui/skeleton";
import { useToast } from "@/components/ui/toast";
import { Tooltip } from "@/components/ui/tooltip";
import { cn, formatNumber } from "@/lib/format";
import type { ParamPatch } from "@/lib/url";
import { ExportMenu } from "./export-menu";
import { FacetPicker } from "./facet-picker";

const whoIcon: Record<WhoKind, ReactNode> = {
  person: <User className="size-4 shrink-0 text-muted-foreground" aria-hidden />,
  automation: <Bot className="size-4 shrink-0 text-muted-foreground" aria-hidden />,
  repo: <GitBranch className="size-4 shrink-0 text-muted-foreground" aria-hidden />,
  nobody: <HelpCircle className="size-4 shrink-0 text-amber" aria-hidden />,
};
const whoLabel: Record<string, string> = { person: "Person", automation: "Automation", repo: "Repository", nobody: "Nobody linked" };

interface FacetDef {
  name: FacetName;
  label: string;
  key: "type" | "account" | "who";
  icon: (v: string) => ReactNode;
}

const facets: FacetDef[] = [
  { name: "type", label: "Type", key: "type", icon: (v) => <TypeIcon type={v} /> },
  { name: "account", label: "Account", key: "account", icon: (v) => <AccountDot id={v} className="mx-1" /> },
  { name: "who", label: "Who", key: "who", icon: (v) => whoIcon[v as WhoKind] ?? null },
];

const pill =
  "inline-flex h-8 shrink-0 items-center gap-1.5 rounded-xl whitespace-nowrap border px-3 text-sm transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-ring";

function FacetDropdown({ def, filters, update }: { def: FacetDef; filters: ResourceFilters; update: (p: ParamPatch) => void }) {
  const [open, setOpen] = useState(false);
  const selected = filters[def.key];
  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger
        className={cn(
          pill,
          selected.length > 0 ? "border-brand/60 bg-brand-soft text-foreground" : "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground",
        )}
      >
        {def.label}
        {selected.length > 0 ? <span className="text-brand tabular-nums">· {selected.length}</span> : null}
        <ChevronDown className={cn("size-3.5 transition-transform duration-150", open && "rotate-180")} aria-hidden />
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner sideOffset={6} align="start" className="z-50">
          <Popover.Popup className="pop-in w-80 overflow-hidden rounded-xl border border-border bg-card shadow-card ring-1 ring-border outline-none">
            <FacetPicker
              name={def.name}
              label={def.label === "Who" ? "Actor kinds" : `${def.label}s`}
              filters={filters}
              selected={selected}
              onChange={(v) => update({ [def.key]: v })}
              icon={def.icon}
              onClose={() => setOpen(false)}
            />
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}

function Toggle({
  on,
  onClick,
  icon,
  children,
  count,
  ...rest
}: { on: boolean; onClick: () => void; icon: ReactNode; children: ReactNode; count?: number } & Omit<ComponentProps<"button">, "onClick" | "children">) {
  return (
    <button
      {...rest}
      type="button"
      aria-pressed={on}
      onClick={onClick}
      className={cn(
        pill,
        "[&_svg]:size-4",
        on ? "border-brand/60 bg-brand-soft text-foreground" : "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground",
      )}
    >
      {icon}
      {children}
      {count !== undefined ? <span className={cn("tabular-nums", on ? "text-brand" : "")}>{formatNumber(count)}</span> : null}
    </button>
  );
}

// CopyLinkButton copies the page's URL, which holds the whole view.
export function CopyLinkButton({ className }: { className?: string }) {
  const show = useToast((s) => s.show);
  return (
    <Tooltip content="Copy a link to exactly this view: filters, sort, page and search">
      <button
        type="button"
        onClick={() => {
          void navigator.clipboard?.writeText(window.location.href).then(
            () => show("Link copied"),
            () => show("Could not copy; copy the address bar instead"),
          );
        }}
        className={cn(pill, "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground [&_svg]:size-4", className)}
      >
        <Link2 aria-hidden /> <span className="hidden sm:inline">Copy link</span><span className="sr-only sm:hidden">Copy link</span>
      </button>
    </Tooltip>
  );
}

function SelectedChips({ data, filters, update }: { data: ResourceList | undefined; filters: ResourceFilters; update: (p: ParamPatch) => void }) {
  // Labels as the dropdown shows them, for selected types the other filters
  // leave empty too.
  const typeFacet = useQuery({ ...facetQuery("type", filters, ""), enabled: filters.type.length > 0 });
  const typeLabels = new Map([
    ...(data?.facets.types.map((t) => [t.value, t.label] as const) ?? []),
    ...(typeFacet.data?.selected.map((t) => [t.value, t.label] as const) ?? []),
  ]);
  const chips: { key: string; label: string; icon: ReactNode; remove: () => void }[] = [];
  for (const t of filters.type)
    chips.push({ key: `t:${t}`, label: typeLabels.get(t) ?? t, icon: <TypeIcon type={t} className="size-3.5 text-muted-foreground" />, remove: () => update({ type: filters.type.filter((x) => x !== t) }) });
  for (const a of filters.account)
    chips.push({ key: `a:${a}`, label: a, icon: <AccountDot id={a} />, remove: () => update({ account: filters.account.filter((x) => x !== a) }) });
  for (const w of filters.who)
    chips.push({ key: `w:${w}`, label: whoLabel[w] ?? w, icon: whoIcon[w], remove: () => update({ who: filters.who.filter((x) => x !== w) }) });
  if (filters.console) chips.push({ key: "c", label: "Console only", icon: <MonitorSmartphone className="size-3.5" />, remove: () => update({ console: null }) });
  if (filters.unlisted) chips.push({ key: "u", label: "Calls without a resource", icon: <PackageOpen className="size-3.5" />, remove: () => update({ unlisted: null }) });
  if (filters.q) chips.push({ key: "q", label: `“${filters.q}”`, icon: null, remove: () => update({ q: null }) });
  if (chips.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5" aria-label="Active filters">
      {chips.map((c) => (
        <span key={c.key} className="pop-in inline-flex h-6 items-center gap-1.5 rounded-lg bg-muted pr-1 pl-2 text-xs [&_svg]:size-3.5">
          {c.icon}
          <span className="max-w-48 truncate">{c.label}</span>
          <button type="button" onClick={c.remove} aria-label={`Remove ${c.label}`} className="rounded-md p-0.5 text-muted-foreground hover:bg-background hover:text-foreground">
            <X className="size-3" />
          </button>
        </span>
      ))}
      <button
        type="button"
        onClick={() => update({ type: null, account: null, who: null, console: null, unlisted: null, q: null })}
        className="ml-1 text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
      >
        Clear all
      </button>
    </div>
  );
}

function activeCount(f: ResourceFilters): number {
  return f.type.length + f.account.length + f.who.length + (f.console ? 1 : 0) + (f.unlisted ? 1 : 0);
}

// FilterSheet is the phone-width filter bar: one "Filters" button that opens
// a sheet with every filter.
function FilterSheet({ data, filters, update }: { data: ResourceList | undefined; filters: ResourceFilters; update: (p: ParamPatch) => void }) {
  const n = activeCount(filters);
  return (
    <Dialog.Root>
      <Dialog.Trigger className={cn(pill, n > 0 ? "border-brand/60 bg-brand-soft" : "border-border bg-card", "[&_svg]:size-4")}>
        <SlidersHorizontal /> Filters
        {n > 0 ? <span className="text-brand tabular-nums">· {n}</span> : null}
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Backdrop className="fixed inset-0 z-50 bg-black/40" />
        <Dialog.Popup className="sheet-in fixed inset-x-0 bottom-0 z-50 flex max-h-[85vh] flex-col rounded-t-2xl border-t border-border bg-card shadow-card outline-none">
          <div className="flex items-center justify-between border-b border-border px-4 py-3">
            <Dialog.Title className="text-base font-medium">Filters</Dialog.Title>
            <Dialog.Close className="rounded-lg p-1 text-muted-foreground hover:bg-muted" aria-label="Close">
              <X className="size-5" />
            </Dialog.Close>
          </div>
          <div className="flex-1 space-y-4 overflow-y-auto p-3">
            {facets.map((def) => (
              <section key={def.name} className="overflow-hidden rounded-xl border border-border">
                <h3 className="px-3 pt-2 text-xs font-medium text-muted-foreground">{def.label}</h3>
                <FacetPicker
                  name={def.name}
                  label={def.label === "Who" ? "Actor kinds" : `${def.label}s`}
                  filters={filters}
                  selected={filters[def.key]}
                  onChange={(v) => update({ [def.key]: v })}
                  icon={def.icon}
                  autoFocus={false}
                />
              </section>
            ))}
            <div className="flex flex-wrap gap-2">
              <Toggle on={filters.console} onClick={() => update({ console: !filters.console })} icon={<MonitorSmartphone />} count={data?.facets.console}>
                Console only
              </Toggle>
              {data && (data.not_listed.calls > 0 || filters.unlisted) ? (
                <Toggle on={filters.unlisted} onClick={() => update({ unlisted: !filters.unlisted, type: null })} icon={<PackageOpen />} count={data.not_listed.calls}>
                  Calls without a resource
                </Toggle>
              ) : null}
            </div>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function FilterBar({
  data,
  filters,
  update,
  exportQuery,
}: {
  data: ResourceList | undefined;
  filters: ResourceFilters;
  update: (p: ParamPatch) => void;
  exportQuery: string;
}) {
  if (!data) return <Skeleton className="h-8 w-full max-w-xl rounded-xl" />;
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2">
        <div className="md:hidden">
          <FilterSheet data={data} filters={filters} update={update} />
        </div>
        <div className="hidden flex-wrap items-center gap-2 md:flex" role="toolbar" aria-label="Filters">
          {facets.map((def) => (
            <FacetDropdown key={def.name} def={def} filters={filters} update={update} />
          ))}
          <span className="mx-1 h-5 w-px bg-border" aria-hidden />
          <Toggle on={filters.console} onClick={() => update({ console: !filters.console })} icon={<MonitorSmartphone />} count={data.facets.console}>
            Console only
          </Toggle>
          {data.not_listed.calls > 0 || filters.unlisted ? (
            <Tooltip content="Calls that name no resource and have no detailed rule. They are left out of the list so real resources stay visible.">
              <Toggle on={filters.unlisted} onClick={() => update({ unlisted: !filters.unlisted, type: null })} icon={<PackageOpen />} count={data.not_listed.calls}>
                Calls without a resource
              </Toggle>
            </Tooltip>
          ) : null}
        </div>
        <div className="ml-auto flex items-center gap-2">
          <ExportMenu viewQuery={exportQuery} total={data.total} />
          <CopyLinkButton />
        </div>
      </div>
      <SelectedChips data={data} filters={filters} update={update} />
    </div>
  );
}
