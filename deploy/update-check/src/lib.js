// Update-check endpoint for simple-change: answers GET /simple-change/v1/latest with the latest release and counts
// the run as one Analytics Engine data point (version, OS, architecture, country, daily visitor hash, network,
// client address). It reads exactly these from a request: the User-Agent header, the client address Cloudflare
// passes in CF-Connecting-IP, and the country and network (autonomous system number and owner) Cloudflare derived
// for it. The address is stored as sent by Cloudflare, and also feeds the daily visitor hash.

const UA = /^simple-change\/([0-9A-Za-z.+-]{1,64}) \(([a-z0-9]{1,16})\/([a-z0-9]{1,16})\)$/;
const COUNTRY = /^[A-Z0-9]{2}$/;

export const PATH = "/simple-change/v1/latest";

export function parseUserAgent(ua) {
  const m = typeof ua === "string" ? UA.exec(ua) : null;
  if (!m) return { version: "unknown", os: "unknown", arch: "unknown" };
  return { version: m[1], os: m[2], arch: m[3] };
}

export function network(request) {
  const n = request.cf?.asn;
  const o = request.cf?.asOrganization;
  const asn = Number.isInteger(n) && n > 0 && n < 2 ** 32 ? "AS" + n : "unknown";
  const owner = typeof o === "string" && o.trim() !== "" ? o.trim().slice(0, 64) : "unknown";
  return [asn, owner];
}

export function clientAddress(address) {
  return typeof address === "string" && address.length <= 45 && /^[0-9A-Fa-f:.]+$/.test(address) ? address : "unknown";
}

export function country(request) {
  const c = request.cf?.country;
  return typeof c === "string" && COUNTRY.test(c) ? c : "unknown";
}

// A day's salt lives in KV for SALT_TTL seconds, then Cloudflare deletes it, so a visitor hash cannot be traced
// back to an address or linked to another day's hashes.
export const SALT_TTL = 48 * 3600;

const hex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");

export async function dailySalt(env, day) {
  if (!env.SALTS) return null;
  const key = "simple-change:salt:" + day;
  let salt = await env.SALTS.get(key);
  if (!salt) {
    salt = hex(crypto.getRandomValues(new Uint8Array(32)));
    await env.SALTS.put(key, salt, { expirationTtl: SALT_TTL });
  }
  return salt;
}

export async function visitor(salt, address, ua) {
  const data = new TextEncoder().encode(salt + "\n" + address + "\n" + ua);
  return hex(await crypto.subtle.digest("SHA-256", data)).slice(0, 16);
}

export async function handle(request, env, now = Date.now()) {
  const url = new URL(request.url);
  if (request.method !== "GET" || url.pathname !== PATH) {
    return new Response("not found\n", { status: 404, headers: { "Cache-Control": "no-store" } });
  }
  const ua = request.headers.get("user-agent");
  const { version, os, arch } = parseUserAgent(ua);
  let id = "unknown";
  const address = request.headers.get("cf-connecting-ip");
  try {
    const salt = address ? await dailySalt(env, new Date(now).toISOString().slice(0, 10)) : null;
    if (salt) id = await visitor(salt, address, ua ?? "");
  } catch {
    // A KV failure loses the visitor hash for this run, never the answer.
  }
  try {
    env.USAGE?.writeDataPoint({ blobs: [version, os, arch, country(request), id, ...network(request), clientAddress(address)], doubles: [1] });
  } catch {
    // Counting must never fail the answer.
  }
  const body = { latest: env.LATEST ?? "", min_supported: env.MIN_SUPPORTED ?? "", url: env.RELEASE_URL ?? "" };
  return new Response(JSON.stringify(body), {
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}
