import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Search as SearchIcon, Tag } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router";
import { resourceQuery, searchQuery } from "@/api/queries";
import { TypeIcon } from "@/components/common/type-icon";
import { useUI } from "@/store/ui";
import { cn, formatNumber, middleTruncate } from "@/lib/format";
import { applyPatch, resourcesHref } from "@/lib/url";

// DEBOUNCE_MS is how long search waits after typing stops. An older request
// still running is cancelled when the query key moves on.
const DEBOUNCE_MS = 200;

type Option =
  | { kind: "type"; value: string; label: string; count: number }
  | { kind: "resource"; id: string; name: string; type: string; typeLabel: string; account: string; arn: string | null };

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

// SearchBox is the header search: it finds resources by name, ARN and type,
// and offers resource types as one-click filters. "/" focuses it.
export function SearchBox() {
  const [text, setText] = useState("");
  const [active, setActive] = useState(0);
  const open = useUI((s) => s.searchOpen);
  const setOpen = useUI((s) => s.setSearchOpen);
  const inputRef = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const location = useLocation();
  const qc = useQueryClient();
  const listId = useId();
  const q = useDebounced(text.trim(), DEBOUNCE_MS);
  const { data, isFetching, isError } = useQuery({ ...searchQuery(q), enabled: open });

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const typing = t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable);
      if (e.key === "/" && !typing && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const options = useMemo<Option[]>(() => {
    if (!data) return [];
    const types: Option[] = data.types.map((t) => ({ kind: "type", value: t.value, label: t.label, count: t.count }));
    const res: Option[] = data.resources.map((r) => ({
      kind: "resource",
      id: r.id,
      name: r.name,
      type: r.type,
      typeLabel: r.type_label,
      account: r.account,
      arn: r.arn,
    }));
    return q ? [...res, ...types] : types;
  }, [data, q]);

  const choose = (o: Option | undefined) => {
    if (!o) return;
    setOpen(false);
    inputRef.current?.blur();
    setText("");
    if (o.kind === "type") void navigate(resourcesHref({ type: [o.value] }));
    else void navigate(`/resources/${o.id}`);
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, Math.max(options.length - 1, 0)));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (options.length > 0) choose(options[active]);
      else if (text.trim()) {
        setOpen(false);
        // On the resource list, the text narrows the current view; elsewhere
        // it opens the list with only that text.
        if (location.pathname === "/" || location.pathname === "/resources") {
          void navigate(`/?${applyPatch(new URLSearchParams(location.search), { q: text.trim() }).toString()}`);
        } else {
          void navigate(resourcesHref({ q: text.trim() }));
        }
      }
    } else if (e.key === "Escape") {
      setOpen(false);
      inputRef.current?.blur();
    }
  };

  const showList = open && (options.length > 0 || (q !== "" && !isFetching) || isError);
  const firstType = options.findIndex((o) => o.kind === "type");

  return (
    <div className="relative w-full max-w-xl">
      <SearchIcon className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
      <input
        ref={inputRef}
        type="text"
        autoComplete="off"
        spellCheck={false}
        role="combobox"
        aria-expanded={showList}
        aria-controls={listId}
        aria-autocomplete="list"
        aria-activedescendant={showList && options[active] ? `${listId}-${active}` : undefined}
        aria-label="Search resources by name, ARN or type"
        placeholder="Search resources, ARNs, types…"
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          setActive(0);
          setOpen(true);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setTimeout(() => setOpen(false), 120)}
        onKeyDown={onKeyDown}
        className="h-9 w-full rounded-[var(--radius-base)] border border-border bg-card/80 pr-10 pl-9 text-sm placeholder:text-muted-foreground focus-visible:outline-2 focus-visible:outline-ring"
      />
      {text ? null : (<kbd className="pointer-events-none absolute top-1/2 right-2.5 hidden -translate-y-1/2 rounded border border-border px-1.5 font-mono text-[11px] text-muted-foreground sm:block">
        /
      </kbd>)}
      {showList ? (
        <ul
          id={listId}
          role="listbox"
          className="absolute top-full right-0 left-0 z-50 mt-1 max-h-[60vh] overflow-auto rounded-[var(--radius-base)] border border-border bg-card p-1 shadow-card ring-1 ring-border"
        >
          {isError ? <li className="px-3 py-2 text-xs text-danger">Search failed. Try again in a moment.</li> : null}
          {options.length === 0 && !isError ? (
            <li className="px-3 py-2 text-xs text-muted-foreground">No resource matches “{q}”. Enter lists every partial match.</li>
          ) : null}
          {options.map((o, i) => (
            <li key={o.kind === "type" ? `t:${o.value}` : `r:${o.id}`}>
              {i === firstType ? (
                <div className="px-2 pt-2 pb-1 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
                  {q ? "Filter by type" : "Resource types"}
                </div>
              ) : null}
              <div
                id={`${listId}-${i}`}
                role="option"
                aria-selected={i === active}
                onMouseDown={(e) => e.preventDefault()}
                onMouseEnter={() => {
                  setActive(i);
                  if (o.kind === "resource") void qc.prefetchQuery(resourceQuery(o.id));
                }}
                onClick={() => choose(o)}
                className={cn(
                  "flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm",
                  i === active && "bg-muted",
                )}
              >
                {o.kind === "type" ? (
                  <>
                    <Tag className="size-4 text-muted-foreground" aria-hidden />
                    <span className="flex-1 truncate">{o.label}</span>
                    <span className="text-xs text-muted-foreground tabular-nums">{formatNumber(o.count)}</span>
                  </>
                ) : (
                  <>
                    <TypeIcon type={o.type} />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate">{o.name}</span>
                      <span className="block truncate font-mono text-[11px] text-muted-foreground">
                        {middleTruncate(o.arn ?? o.typeLabel, 64)}
                      </span>
                    </span>
                    <span className="text-xs text-muted-foreground">{o.typeLabel}</span>
                  </>
                )}
              </div>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
