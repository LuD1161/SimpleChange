import { Menu } from "@base-ui/react/menu";
import { ChevronDown, Download } from "lucide-react";
import { getToken } from "@/api/client";
import { useToast } from "@/components/ui/toast";
import { formatNumber } from "@/lib/format";

// download saves a streamed CSV. Without an API token a plain link does it
// (the browser streams to disk); with one, the request needs the header, so
// it is fetched and saved as a blob.
async function download(url: string, onError: (msg: string) => void): Promise<void> {
  const token = getToken();
  if (!token) {
    const a = document.createElement("a");
    a.href = url;
    a.download = "";
    a.click();
    return;
  }
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) return onError(`Export failed (HTTP ${res.status})`);
  const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? "simplechange.csv";
  const href = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = href;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}

// ExportMenu exports the current view (same filters and sort, every row, not
// one page) or every change, as CSV streamed by the server.
export function ExportMenu({ viewQuery, total }: { viewQuery: string; total: number | null }) {
  const show = useToast((s) => s.show);
  const item = "flex cursor-default items-center justify-between gap-6 rounded-lg px-2.5 py-1.5 text-sm outline-none data-[highlighted]:bg-muted";
  return (
    <Menu.Root>
      <Menu.Trigger className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-xl whitespace-nowrap border border-border bg-card px-3 text-sm text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground [&_svg]:size-4">
        <Download aria-hidden /> <span className="hidden sm:inline">Export CSV</span><span className="sr-only sm:hidden">Export CSV</span> <ChevronDown className="size-3.5" />
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Positioner sideOffset={6} align="end" className="z-50">
          <Menu.Popup className="pop-in min-w-56 rounded-xl border border-border bg-card p-1 shadow-card ring-1 ring-border outline-none">
            <Menu.Item
              className={item}
              onClick={() => {
                show("Export started");
                void download(`/api/v2/resources.csv${viewQuery ? `?${viewQuery}` : ""}`, show);
              }}
            >
              This view
              <span className="text-xs text-muted-foreground tabular-nums">{total === null ? "" : `${formatNumber(total)} rows`}</span>
            </Menu.Item>
            <Menu.Item
              className={item}
              onClick={() => {
                show("Export started");
                void download("/api/v2/changes.csv", show);
              }}
            >
              Everything
              <span className="text-xs text-muted-foreground">every change</span>
            </Menu.Item>
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
}
