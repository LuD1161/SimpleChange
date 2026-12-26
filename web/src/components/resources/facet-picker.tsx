import { useQuery } from "@tanstack/react-query";
import { Check, Search } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { facetQuery, type ResourceFilters } from "@/api/queries";
import type { Facet, FacetName } from "@/api/schemas";
import { Skeleton } from "@/components/ui/skeleton";
import { cn, formatNumber } from "@/lib/format";

// RENDER_CAP is how many values a list draws; the server sends at most 50
// matching values, and typing narrows them, so hundreds of values open at
// once without drawing hundreds of rows.
const RENDER_CAP = 50;
const DEBOUNCE_MS = 150;

// Highlight marks where the query matches in a label, case ignored.
export function Highlight({ text, query }: { text: string; query: string }) {
  if (!query) return <>{text}</>;
  const i = text.toLowerCase().indexOf(query.toLowerCase());
  if (i < 0) return <>{text}</>;
  return (
    <>
      {text.slice(0, i)}
      <mark className="rounded-sm bg-brand-soft text-foreground">{text.slice(i, i + query.length)}</mark>
      {text.slice(i + query.length)}
    </>
  );
}

// FacetPicker is a filter's searchable, multi-select value list: selected
// values pinned on top, the rest by count. Arrow keys move, Enter or Space
// toggles, Esc closes (onClose), typing filters.
export function FacetPicker({
  name,
  label,
  filters,
  selected,
  onChange,
  icon,
  onClose,
  autoFocus = true,
}: {
  name: FacetName;
  label: string;
  filters: ResourceFilters;
  selected: readonly string[];
  onChange: (values: string[]) => void;
  icon: (value: string) => ReactNode;
  onClose?: () => void;
  autoFocus?: boolean;
}) {
  const [text, setText] = useState("");
  const [fq, setFq] = useState("");
  const [active, setActive] = useState(0);
  const listId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const t = setTimeout(() => setFq(text.trim()), DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [text]);
  useEffect(() => {
    if (autoFocus) inputRef.current?.focus();
  }, [autoFocus]);
  const { data, isPending, isError } = useQuery(facetQuery(name, filters, fq));
  // URL updates are flushed synchronously (lib/url.ts), so `selected` is
  // current by the next keystroke.
  const choose = (values: string[]) => onChange(values);

  // Selected values stay pinned on top whatever is typed, then the matches.
  const rows = useMemo<Facet[]>(() => {
    if (!data) return [];
    const rest = data.values.filter((f) => !selected.includes(f.value));
    return [...data.selected, ...rest].slice(0, Math.max(RENDER_CAP, data.selected.length));
  }, [data, selected]);

  const toggle = (v: string) => {
    const cur = selected;
    choose(cur.includes(v) ? cur.filter((s) => s !== v) : [...cur, v]);
  };
  const shownUnselected = rows.filter((r) => !selected.includes(r.value)).map((r) => r.value);
  function selectAllShown() {
    choose([...new Set([...selected, ...shownUnselected])]);
  }

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, rows.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      const r = rows[active];
      if (r) toggle(r.value);
    } else if (e.key === "Escape" && onClose) {
      e.preventDefault();
      onClose();
    }
  };
  const hidden = data ? Math.max(0, data.matched - data.values.length) : 0;

  return (
    <div className="flex w-full flex-col" onKeyDown={onKeyDown}>
      <div className="relative border-b border-border p-2">
        <Search className="pointer-events-none absolute top-1/2 left-4 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden />
        <input
          ref={inputRef}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            setActive(0);
          }}
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-activedescendant={rows[active] ? `${listId}-${active}` : undefined}
          aria-label={`Search ${label.toLowerCase()}`}
          placeholder={`Search ${data ? formatNumber(data.all) : ""} ${label.toLowerCase()}…`}
          className="h-8 w-full rounded-lg border border-border bg-background pr-2 pl-7 text-sm placeholder:text-muted-foreground focus-visible:outline-2 focus-visible:outline-ring"
        />
      </div>
      <div className="flex items-center justify-between gap-2 px-3 py-1.5 text-xs text-muted-foreground">
        <span className="tabular-nums">
          {selected.length > 0 ? `${selected.length} selected` : data ? `${formatNumber(data.matched)} ${data.matched === 1 ? "value" : "values"}` : "\u00a0"}
        </span>
        <span className="flex gap-2">
          <button
            type="button"
            disabled={shownUnselected.length === 0}
            onClick={selectAllShown}
            className="rounded px-1 hover:text-foreground disabled:opacity-40"
          >
            Select all shown
          </button>
          <button type="button" disabled={selected.length === 0} onClick={() => choose([])} className="rounded px-1 hover:text-foreground disabled:opacity-40">
            Clear
          </button>
        </span>
      </div>
      <ul id={listId} role="listbox" aria-multiselectable="true" aria-label={label} className="max-h-72 overflow-y-auto px-1.5 pb-1.5">
        {isPending ? (
          Array.from({ length: 6 }, (_, i) => (
            <li key={i} className="px-2 py-1.5">
              <Skeleton className="h-4 w-full" />
            </li>
          ))
        ) : isError ? (
          <li className="px-2 py-2 text-xs text-danger">Could not load the values. Close and open again.</li>
        ) : rows.length === 0 ? (
          <li className="px-2 py-2 text-xs text-muted-foreground">No {label.toLowerCase()} matches “{text}”.</li>
        ) : (
          rows.map((f, i) => {
            const on = selected.includes(f.value);
            return (
              <li
                key={f.value}
                id={`${listId}-${i}`}
                role="option"
                aria-selected={on}
                onMouseDown={(e) => e.preventDefault()}
                onMouseEnter={() => setActive(i)}
                onClick={() => toggle(f.value)}
                className={cn(
                  "flex cursor-pointer items-center gap-2 rounded-lg px-2 py-1.5 text-sm transition-colors duration-150",
                  i === active && "bg-muted",
                )}
              >
                <span
                  className={cn(
                    "flex size-4 shrink-0 items-center justify-center rounded-[5px] border transition-colors duration-150",
                    on ? "border-brand bg-brand text-brand-foreground" : "border-border",
                  )}
                  aria-hidden
                >
                  {on ? <Check className="size-3" strokeWidth={3} /> : null}
                </span>
                {icon(f.value)}
                <span className="min-w-0 flex-1 truncate">
                  <Highlight text={f.label} query={text.trim()} />
                </span>
                <span className="text-xs text-muted-foreground tabular-nums">{formatNumber(f.count)}</span>
              </li>
            );
          })
        )}
        {hidden > 0 ? (
          <li className="px-2 py-1.5 text-xs text-muted-foreground">
            {formatNumber(hidden)} more. Type to narrow.
          </li>
        ) : null}
      </ul>
    </div>
  );
}
