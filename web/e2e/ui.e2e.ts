// Browser tests of the web UI against a running `simple-change serve`:
// URL state (reload, copied link, back/forward, bad params, deep links, two
// tabs) and layout at every width. Not part of `bun test` (it needs a
// browser and a server); run it with
//   E2E_BASE=http://127.0.0.1:8080 E2E_CHROME=/usr/bin/google-chrome bun run e2e
// (it runs under Node: Playwright's network-idle wait never fires under bun)
// against a store with at least two accounts and a few resource types (the
// gate uses a synthetic SimpleEvents store). E2E_SHOTS=<dir> saves the
// resize screenshots.
import { chromium, type Browser, type BrowserContext, type Page } from "playwright-core";
import { mkdirSync } from "node:fs";

const base = process.env.E2E_BASE ?? "http://127.0.0.1:8080";
const shots = process.env.E2E_SHOTS ?? "";
let passed = 0;
const failures: string[] = [];

function check(name: string, ok: boolean, detail = "") {
  if (ok) passed++;
  else failures.push(`${name}${detail ? `: ${detail}` : ""}`);
}

interface View {
  url: string;
  rows: string[];
  chips: string[];
  tiles: string[];
  bars: number;
  pager: string;
  sort: string;
}

// settled waits until the list shows the URL's data: no request in flight
// and the table not dimmed.
async function settled(page: Page) {
  await page.waitForLoadState("networkidle");
  await page.waitForFunction(() => !document.querySelector("table")?.className.includes("opacity-60") && !document.querySelector("[aria-busy=true]"));
  // The chart draws after its lazy chunk loads; wait for a stable bar count.
  let last = -1;
  let stable = 0;
  for (let i = 0; i < 40 && stable < 3; i++) {
    const bars = await page.locator(".recharts-bar-rectangle").count();
    stable = bars === last ? stable + 1 : 0;
    last = bars;
    await page.waitForTimeout(150);
  }
}

async function view(page: Page): Promise<View> {
  await settled(page);
  return page.evaluate(() => {
    const text = (sel: string) => [...document.querySelectorAll(sel)].map((e) => (e.textContent ?? "").trim());
    return {
      url: location.pathname + location.search,
      rows: [...document.querySelectorAll("tbody tr td a")].map((a) => a.getAttribute("href") ?? ""),
      chips: text("[aria-label='Active filters'] > span"),
      tiles: text("main .text-2xl"),
      bars: document.querySelectorAll(".recharts-bar-rectangle").length,
      pager: text("nav[aria-label=Pages] span").join(""),
      sort: text("th[aria-sort]").join("") + [...document.querySelectorAll("th[aria-sort]")].map((e) => e.getAttribute("aria-sort")).join(""),
    };
  });
}

const same = (a: View, b: View) => JSON.stringify(a) === JSON.stringify(b);
const diff = (a: View, b: View) =>
  (Object.keys(a) as (keyof View)[]).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).map((k) => `${k}: ${JSON.stringify(a[k]).slice(0, 120)} != ${JSON.stringify(b[k]).slice(0, 120)}`).join("; ");

async function newPage(browser: Browser, width = 1440, height = 1000): Promise<[BrowserContext, Page, string[]]> {
  const ctx = await browser.newContext({ viewport: { width, height } });
  await ctx.grantPermissions(["clipboard-read", "clipboard-write"]);
  const page = await ctx.newPage();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error" && !m.text().includes("Failed to load resource")) errors.push(m.text());
  });
  return [ctx, page, errors];
}

async function pick(page: Page, facet: string, n: number) {
  await page.locator("[role=toolbar] button", { hasText: facet }).click();
  await page.locator("[role=listbox] [role=option]").first().waitFor();
  for (let i = 0; i < n; i++) {
    await page.keyboard.press("Enter");
    await page.keyboard.press("ArrowDown");
    await settled(page);
  }
  await page.keyboard.press("Escape");
  await settled(page);
}

// Each step sets one piece of state through the UI.
const steps: [string, (p: Page) => Promise<void>][] = [
  ["type (two values)", (p) => pick(p, "Type", 2)],
  ["account", (p) => pick(p, "Account", 1)],
  ["who (two values)", (p) => pick(p, "Who", 2)],
  ["console toggle", async (p) => { await p.locator("[role=toolbar] button", { hasText: "Console only" }).click(); }],
  ["console toggle off", async (p) => { await p.locator("[role=toolbar] button", { hasText: "Console only" }).click(); }],
  ["sort by changes", async (p) => { await p.locator("th button", { hasText: "Changes" }).click(); }],
  ["sort direction", async (p) => { await p.locator("th button", { hasText: "Changes" }).click(); }],
  ["remove a chip", async (p) => { await p.locator("[aria-label='Active filters'] button[aria-label^=Remove]").first().click(); }],
  ["page 2", async (p) => { const next = p.locator("button[aria-label='Next page']"); if (await next.isEnabled()) await next.click(); }],
  ["search q", async (p) => { await p.locator("input[role=combobox]").first().fill("zz-no-such-resource"); await p.waitForTimeout(400); await p.keyboard.press("Enter"); }],
];

async function urlState(browser: Browser) {
  const [ctx, page, errors] = await newPage(browser);
  await page.goto(base + "/", { waitUntil: "networkidle" });
  const history: View[] = [await view(page)];
  for (const [name, act] of steps) {
    console.log(`  step: ${name}`);
    await act(page);
    const a = await view(page);
    // A step that changed nothing (Next on the last page) adds no history entry.
    if (a.url !== history[history.length - 1]?.url) history.push(a);
    // Reload keeps the view.
    await page.reload({ waitUntil: "networkidle" });
    const b = await view(page);
    check(`reload keeps the view after ${name}`, same(a, b), diff(a, b));
    // The copied link opens the same view in a fresh browser context.
    await page.locator("button", { hasText: "Copy link" }).click();
    const link = await page.evaluate(() => navigator.clipboard.readText());
    check(`copied link is the address after ${name}`, link === page.url(), `${link} vs ${page.url()}`);
    const [ctx2, fresh] = await newPage(browser);
    await fresh.goto(link, { waitUntil: "networkidle" });
    const c = await view(fresh);
    check(`copied link restores the view after ${name}`, same(a, c), diff(a, c));
    await ctx2.close();
  }
  // Back through every step, then forward again. A step that toggled two
  // values made two history entries, so step until the step's address.
  const travel = async (dir: "back" | "forward", want: View) => {
    for (let n = 0; n < 4; n++) {
      if (dir === "back") await page.goBack({ waitUntil: "networkidle" });
      else await page.goForward({ waitUntil: "networkidle" });
      if (new URL(page.url()).pathname + new URL(page.url()).search === want.url) break;
    }
    return view(page);
  };
  for (let i = history.length - 2; i >= 0; i--) {
    const want = history[i];
    if (!want) continue;
    const v = await travel("back", want);
    check(`back to step ${i}`, same(v, want), diff(v, want));
  }
  for (let i = 1; i < history.length; i++) {
    const want = history[i];
    if (!want) continue;
    const v = await travel("forward", want);
    check(`forward to step ${i}`, same(v, want), diff(v, want));
  }
  check("no page errors during URL state steps", errors.length === 0, errors.join(" | "));
  await ctx.close();
}

async function badParams(browser: Browser) {
  const urls = [
    "/?who=alien,person&sort=bogus&dir=up&page=-3",
    "/?type=,,,&account=&console=yes&unlisted=2",
    "/?page=99999",
    "/?q=%22%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/?type=not_a_type&account=000000000000",
    "/?page=abc&sort=&dir=",
    "/resources/not-an-id?node=x&who=y",
  ];
  // A path that is not one of the app's pages is the server's 404, not the app.
  const r = await fetch(`${base}/no/such/page?x=1`);
  check("a path outside the app is answered 404", r.status === 404, String(r.status));
  for (const u of urls) {
    const [ctx, page, errors] = await newPage(browser);
    await page.goto(base + u, { waitUntil: "networkidle" });
    await page.waitForTimeout(300);
    const hasFrame = await page.locator("nav[aria-label=Main]").first().isVisible();
    const alerted = await page.evaluate(() => document.title);
    check(`bad URL ${u} renders the frame without a crash`, hasFrame && errors.length === 0 && alerted === "SimpleChange", errors.join(" | "));
    await ctx.close();
  }
}

async function deepLinks(browser: Browser) {
  for (const qs of ["sort=name&page=3", "type=ec2_instance&sort=changes&dir=asc&page=2", "who=person,repo&page=2"]) {
    const [ctx, page, errors] = await newPage(browser);
    await page.goto(`${base}/?${qs}`, { waitUntil: "networkidle" });
    const v = await view(page);
    const api = (await (await fetch(`${base}/api/v2/resources?${qs}`)).json()) as { items: { id: string }[]; total: number };
    const want = api.items.map((i) => `/resources/${i.id}`);
    check(`deep link ${qs} shows that page's rows`, JSON.stringify(v.rows) === JSON.stringify(want) && v.rows.length > 0, `${v.rows.length} rows vs ${want.length}`);
    check(`deep link ${qs} keeps its URL`, v.url === `/?${qs}`, v.url);
    check(`deep link ${qs} without errors`, errors.length === 0, errors.join(" | "));
    await ctx.close();
  }
}

async function twoTabs(browser: Browser) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const a = await ctx.newPage();
  const b = await ctx.newPage();
  await a.goto(`${base}/?who=nobody`, { waitUntil: "networkidle" });
  await b.goto(`${base}/?sort=name`, { waitUntil: "networkidle" });
  const b0 = await view(b);
  await a.locator("[role=toolbar] button", { hasText: "Console only" }).click();
  await pick(a, "Type", 1);
  const a1 = await view(a);
  await b.bringToFront();
  const b1 = await view(b);
  check("another tab's filter changes do not touch this tab", same(b0, b1), diff(b0, b1));
  await b.reload({ waitUntil: "networkidle" });
  const b2 = await view(b);
  check("another tab's filter changes do not leak into a reload", same(b0, b2), diff(b0, b2));
  check("tab A kept its own state", a1.url.includes("who=nobody") && a1.url.includes("console=1") && !a1.url.includes("sort=name"), a1.url);
  await ctx.close();
}

// The export menu downloads every row of the view, in the view's order.
async function exportCSV(browser: Browser) {
  const qs = "who=person,nobody&sort=name";
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true });
  const page = await ctx.newPage();
  await page.goto(`${base}/?${qs}&page=2`, { waitUntil: "networkidle" });
  await settled(page);
  const api = (await (await fetch(`${base}/api/v2/resources?${qs}`)).json()) as { items: { subject: string }[]; total: number };
  await page.locator("button", { hasText: "Export CSV" }).click();
  const item = page.locator("[role=menuitem]", { hasText: "This view" });
  check("export menu shows the view's row count", (await item.innerText()).includes(`${api.total} rows`), await item.innerText());
  const [dl] = await Promise.all([page.waitForEvent("download"), item.click()]);
  const path = await dl.path();
  const { readFileSync } = await import("node:fs");
  const lines = readFileSync(path, "utf8").trimEnd().split("\n");
  check("exported CSV has a row per resource in the view, not one page", lines.length - 1 === api.total, `${lines.length - 1} vs ${api.total}`);
  check("exported CSV header is stable", lines[0]?.startsWith("type,type_label,name,arn,subject,account,region,") ?? false, lines[0]);
  check("exported CSV keeps the view's order", (lines[1] ?? "").includes(api.items[0]?.subject ?? "?"), lines[1]);
  check("exported file name", /^simplechange-resources-\d{8}-\d{6}\.csv$/.test(dl.suggestedFilename()), dl.suggestedFilename());
  await page.locator("button", { hasText: "Export CSV" }).click();
  const [all] = await Promise.all([page.waitForEvent("download"), page.locator("[role=menuitem]", { hasText: "Everything" }).click()]);
  const meta = (await (await fetch(`${base}/api/v2/meta`)).json()) as { changes: number };
  const allLines = readFileSync(await all.path(), "utf8").trimEnd().split("\n");
  check("Everything exports every change", allLines.length - 1 === meta.changes, `${allLines.length - 1} vs ${meta.changes}`);
  await ctx.close();
}

// Every count in the frame equals the total on the page it opens: the
// sidebar's Unexplained badge, the Unexplained page's own total, and the
// Unexplained and console tiles, whose links open that page.
async function totals(browser: Browser) {
  const [ctx, page, errors] = await newPage(browser);
  const num = (s: string | null) => Number((s ?? "").replace(/[^0-9]/g, ""));
  const api = async <T,>(path: string) => (await (await fetch(`${base}${path}`)).json()) as T;
  const meta = await api<{ changes: number; unexplained: number; clickops: number }>("/api/v2/meta");
  const summary = await api<{ changes: number; unexplained: number; clickops: number }>("/api/v2/summary");
  check("summary counts every change, as the header does", summary.changes === meta.changes, `${summary.changes} vs ${meta.changes}`);
  await page.goto(`${base}/`, { waitUntil: "networkidle" });
  await settled(page);
  const badge = num(await page.locator("a[href='/unexplained'] .rounded-full").first().textContent());
  const tiles = await page.evaluate(() =>
    [...document.querySelectorAll("main a")]
      .filter((a) => a.querySelector(".text-2xl"))
      .map((a) => ({ href: a.getAttribute("href") ?? "", value: a.querySelector(".text-2xl")?.textContent ?? "" })),
  );
  const tile = (path: string) => tiles.find((t) => t.href === path);
  check("sidebar badge is the Unexplained total", badge === meta.unexplained, `${badge} vs ${meta.unexplained}`);
  check("Unexplained tile equals the sidebar badge", num(tile("/unexplained")?.value ?? "") === badge, JSON.stringify(tiles));
  const consoleTile = tile("/unexplained?reason=clickops");
  check("console tile opens the console changes and equals their count", num(consoleTile?.value ?? "") === meta.clickops, JSON.stringify(tiles));
  for (const [path, want, name] of [
    ["/unexplained", badge, "Unexplained page total equals the sidebar badge"],
    ["/unexplained?reason=clickops", num(consoleTile?.value ?? ""), "console page total equals the console tile"],
  ] as const) {
    await page.goto(`${base}${path}`, { waitUntil: "networkidle" });
    const shown = num(await page.locator("main h2 .rounded-full").first().textContent());
    check(name, shown === want, `${shown} vs ${want}`);
  }
  check("no page errors while checking totals", errors.length === 0, errors.join(" | "));
  await ctx.close();
}

const widths = [360, 390, 768, 1024, 1280, 1440, 1920];

async function layout(page: Page, label: string) {
  const r = await page.evaluate(() => {
    const vw = window.innerWidth;
    const main = document.querySelector("main");
    const clipped = [...document.querySelectorAll("header button, header input, [role=toolbar] button, main button, main a, nav a")]
      .filter((e) => (e as HTMLElement).offsetParent !== null && !e.closest(".overflow-x-auto"))
      .filter((e) => {
        const b = e.getBoundingClientRect();
        return b.width > 0 && (b.left < -1 || b.right > vw + 1);
      })
      .map((e) => (e.textContent ?? e.getAttribute("aria-label") ?? e.tagName).trim().slice(0, 30));
    const wrapped = [...document.querySelectorAll("tbody tr")].flatMap((tr) =>
      [...tr.querySelectorAll("td")].filter((td, i) => (i === 2 || i === 3) && td.offsetParent !== null && td.getClientRects().length > 0).filter((td) => {
        const range = document.createRange();
        range.selectNodeContents(td);
        const lines = new Set([...range.getClientRects()].map((x) => Math.round(x.top)));
        return lines.size > 1;
      }).map((td) => td.textContent ?? ""),
    );
    return {
      pageOverflow: document.documentElement.scrollWidth - vw,
      mainOverflow: main ? main.scrollWidth - main.clientWidth : 0,
      clipped,
      wrapped,
    };
  });
  check(`${label}: no horizontal page overflow`, r.pageOverflow <= 0 && r.mainOverflow <= 0, `page +${r.pageOverflow}px, main +${r.mainOverflow}px`);
  check(`${label}: no clipped controls`, r.clipped.length === 0, r.clipped.join(", "));
  check(`${label}: Account and Region cells on one line`, r.wrapped.length === 0, r.wrapped.slice(0, 3).join(", "));
}

async function resize(browser: Browser) {
  if (shots) mkdirSync(shots, { recursive: true });
  const target = `${base}/?who=nobody,person&console=0&type=ec2_instance,iam_user`;
  for (const theme of ["dark", "light"] as const) {
    for (const w of widths) {
      const ctx = await browser.newContext({ viewport: { width: w, height: 900 }, colorScheme: theme });
      await ctx.addInitScript((t) => localStorage.setItem("simple-change.ui", JSON.stringify({ state: { theme: t, sidebarOpen: true }, version: 0 })), theme);
      const page = await ctx.newPage();
      await page.goto(target, { waitUntil: "networkidle" });
      await settled(page);
      await page.mouse.move(w - 20, 600);
      await page.mouse.wheel(0, 560);
      await page.waitForTimeout(200);
      await layout(page, `${theme} ${w}px`);
      if (shots) await page.screenshot({ path: `${shots}/${theme}-${w}.png` });
      await ctx.close();
    }
  }
  // A live page resized across breakpoints, with chips and an open dropdown.
  const [ctx, page, errors] = await newPage(browser, 1440, 900);
  await page.goto(target, { waitUntil: "networkidle" });
  await settled(page);
  await page.locator("[role=toolbar] button", { hasText: "Type" }).click();
  await page.locator("[role=listbox]").waitFor();
  for (const w of [1280, 1024, 768, 390, 360, 1920, 1440]) {
    await page.setViewportSize({ width: w, height: 900 });
    await page.waitForTimeout(250);
    await layout(page, `live resize to ${w}px`);
    if (w < 768) {
      await page.keyboard.press("Escape");
      const btn = page.locator("button", { hasText: "Filters" });
      check(`live ${w}px: the Filters button replaces the bar`, await btn.isVisible());
      await btn.click();
      const sheet = page.locator("[role=dialog]");
      await sheet.waitFor();
      const box = await sheet.boundingBox();
      check(`live ${w}px: the filter sheet fits the screen`, !!box && box.x >= -1 && box.x + box.width <= w + 1, JSON.stringify(box));
      if (shots && w === 360) await page.screenshot({ path: `${shots}/live-${w}-sheet.png` });
      await page.keyboard.press("Escape");
      await sheet.waitFor({ state: "hidden" });
    }
    if (shots && w >= 768) await page.screenshot({ path: `${shots}/live-${w}.png` });
  }
  check("no page errors while resizing", errors.length === 0, errors.join(" | "));
  await ctx.close();
}

const browser = await chromium.launch({ executablePath: process.env.E2E_CHROME ?? "/usr/bin/google-chrome", args: ["--no-sandbox"] });
const t0 = Date.now();
for (const [name, suite] of [["url state", urlState], ["bad params", badParams], ["deep links", deepLinks], ["two tabs", twoTabs], ["export", exportCSV], ["totals", totals], ["resize", resize]] as const) {
  const before = passed + failures.length;
  try {
    await suite(browser);
  } catch (e) {
    failures.push(`${name}: threw ${(e as Error).message.split("\n")[0]}`);
  }
  console.log(`${name}: ${passed + failures.length - before} checks`);
}
await browser.close();
console.log(`\n${passed} passed, ${failures.length} failed in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
for (const f of failures) console.log(`FAIL ${f}`);
process.exit(failures.length > 0 ? 1 : 0);
