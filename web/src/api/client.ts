// Fetching and parsing /api/v2 responses. Every response goes through its
// Zod schema: data that does not match the contract is an error on screen,
// not a silently wrong page.
import type { z } from "zod";
import { ApiError as ApiErrorSchema } from "./schemas";

// TOKEN_KEY holds the API token in sessionStorage when the server runs with
// several orgs (SIMPLE_CHANGE_API_TOKENS); a single-org server needs none.
const TOKEN_KEY = "simple-change.token";

export function getToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null): void {
  if (token) sessionStorage.setItem(TOKEN_KEY, token);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

type Params = Record<string, string | number | boolean | readonly string[] | null | undefined>;

// apiUrl builds an /api/v2 URL, leaving out empty parameters so equal
// queries share one cache entry.
export function apiUrl(path: string, params: Params = {}): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    if (Array.isArray(v)) {
      if (v.length > 0) q.set(k, v.join(","));
    } else {
      q.set(k, v === true ? "1" : String(v));
    }
  }
  const qs = q.toString();
  return `/api/v2/${path}${qs ? `?${qs}` : ""}`;
}

export async function apiGet<S extends z.ZodType>(
  schema: S,
  path: string,
  params: Params,
  signal?: AbortSignal,
): Promise<z.infer<S>> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(apiUrl(path, params), { headers, signal, credentials: "same-origin" });
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const parsed = ApiErrorSchema.safeParse(body);
    throw new ApiError(res.status, parsed.success ? parsed.data.error : `HTTP ${res.status}`);
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    throw new ApiError(0, `The server's answer did not match what this page expects: ${parsed.error.issues[0]?.message ?? "unknown"}`);
  }
  return parsed.data;
}
