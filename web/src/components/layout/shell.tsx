import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Boxes, Monitor, Moon, Sun } from "lucide-react";
import type { ReactNode } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { metaQuery } from "@/api/queries";
import { Badge } from "@/components/ui/chip";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip } from "@/components/ui/tooltip";
import { useUI, type Theme } from "@/store/ui";
import { cn, formatNumber, readSpanWords, relativeTime, utcTime } from "@/lib/format";
import { Toaster } from "@/components/ui/toast";
import { SearchBox } from "./search";

function Logo() {
  return (
    <NavLink to="/" className="flex h-14 shrink-0 items-center gap-2 px-4" aria-label="SimpleChange home">
      <img src="/icon.svg" alt="" className="size-6" />
      <span className="text-[15px] tracking-tight">
        <span className="font-sans">simple</span>
        <span className="font-mono font-semibold">Change</span>
      </span>
    </NavLink>
  );
}

function NavItem({ to, icon, label, count, end }: { to: string; icon: ReactNode; label: string; count?: ReactNode; end?: boolean }) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) =>
        cn(
          "group flex h-8 shrink-0 items-center gap-2.5 rounded-[var(--radius-base)] px-2.5 text-sm transition-colors duration-150 [&_svg]:size-4",
          isActive ? "bg-muted font-medium text-foreground [&_svg]:text-brand" : "text-muted-foreground hover:bg-muted hover:text-foreground",
        )
      }
    >
      {icon}
      <span className="flex-1">{label}</span>
      {count}
    </NavLink>
  );
}

function UnexplainedCount() {
  const { data, isPending, isError } = useQuery(metaQuery());
  if (isPending) return <Skeleton className="h-4 w-6" />;
  if (isError || !data) return <span className="text-xs text-muted-foreground">?</span>;
  return (
    <span
      className={cn(
        "rounded-full px-1.5 text-xs tabular-nums",
        data.unexplained > 0 ? "bg-amber-soft text-amber" : "text-muted-foreground",
      )}
    >
      {formatNumber(data.unexplained)}
    </span>
  );
}

const themes: { value: Theme; label: string; icon: ReactNode }[] = [
  { value: "dark", label: "Dark", icon: <Moon /> },
  { value: "light", label: "Light", icon: <Sun /> },
  { value: "system", label: "System", icon: <Monitor /> },
];

function ThemeSwitch() {
  const theme = useUI((s) => s.theme);
  const setTheme = useUI((s) => s.setTheme);
  return (
    <div role="radiogroup" aria-label="Theme" className="flex gap-1 rounded-[var(--radius-base)] bg-muted p-1">
      {themes.map((t) => (
        <button
          key={t.value}
          type="button"
          role="radio"
          aria-checked={theme === t.value}
          aria-label={t.label}
          onClick={() => setTheme(t.value)}
          className={cn(
            "flex h-7 flex-1 items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 [&_svg]:size-4",
            theme === t.value ? "bg-card text-foreground shadow-card" : "hover:text-foreground",
          )}
        >
          {t.icon}
        </button>
      ))}
    </div>
  );
}

// DataBadge says what data is loaded and how fresh it is.
function DataBadge() {
  const { data, isPending, isError } = useQuery(metaQuery());
  if (isPending) return <Skeleton className="h-5 w-40" />;
  if (isError || !data) return <Badge tone="danger">Data unavailable</Badge>;
  const newest = data.newest_change_at;
  return (
    <Tooltip
      content={
        <span className="block space-y-0.5">
          <span className="block">Org {data.org_id}</span>
          <span className="block">
            {formatNumber(data.changes)} changes over {formatNumber(data.resources)} resources
          </span>
          <span className="block">Newest change: {newest ? utcTime(newest) : "none read yet"}</span>
          <span className="block">Rules {data.rules_version}</span>
        </span>
      }
    >
      <Badge tone={data.partial ? "amber" : "neutral"} className="hidden md:inline-flex">
        {data.partial ? <AlertTriangle aria-hidden /> : null}
        {formatNumber(data.changes)} changes · {newest ? `newest ${relativeTime(newest)}` : "nothing read yet"}
      </Badge>
    </Tooltip>
  );
}

// PartialBanner says, near the top of every page, when only part of the log
// window was read.
function PartialBanner() {
  const { data } = useQuery(metaQuery());
  if (!data?.partial) return null;
  // Say which hours were read: a few hours read in full are a large part
  // of a short investigation, yet round to 0% of a window of many days.
  const window = `the window from ${data.window_from.slice(0, 10)} to ${data.window_to.slice(0, 10)}`;
  const read =
    data.read_from && data.read_to && data.read_seconds > 0
      ? `Read ${readSpanWords(data.read_from, data.read_to, data.read_seconds)} of ${window}`
      : data.read_share !== null
        ? `Nothing of ${window} is read yet`
        : "Only part of the log was read (how much is not known yet)";
  return (
    <div role="status" className="flex items-start gap-2 rounded-[var(--radius-base)] bg-amber-soft px-3 py-2 text-xs text-foreground ring-1 ring-amber/30">
      <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber" aria-hidden />
      <span>{read}. Counts below can grow as the rest is read.</span>
    </div>
  );
}

export function AppShell() {
  const location = useLocation();
  const nav = (
    <>
      <NavItem to="/" end icon={<Boxes />} label="Resources" />
      <NavItem to="/unexplained" icon={<AlertTriangle />} label="Unexplained" count={<UnexplainedCount />} />
    </>
  );
  return (
    <div className="flex h-full flex-col overflow-hidden md:flex-row">
      <aside className="hidden w-60 shrink-0 flex-col border-r border-border md:flex">
        <Logo />
        <nav aria-label="Main" className="flex flex-1 flex-col gap-0.5 px-2 pt-2">
          {nav}
        </nav>
        <div className="p-3">
          <ThemeSwitch />
        </div>
      </aside>
      {/* Phone width: the sidebar becomes a row of tabs under the logo. */}
      <div className="border-b border-border md:hidden">
        <div className="flex items-center justify-between pr-3">
          <Logo />
          <div className="w-32">
            <ThemeSwitch />
          </div>
        </div>
        <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-2 pb-2">
          {nav}
        </nav>
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-border bg-background/70 px-4 backdrop-blur-md">
          <SearchBox />
          <DataBadge />
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto">
          <div key={location.pathname} className="page-in mx-auto flex max-w-[1600px] flex-col gap-4 p-4">
            <PartialBanner />
            <Outlet />
          </div>
        </main>
      </div>
      <Toaster />
    </div>
  );
}
