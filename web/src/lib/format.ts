import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

const nf = new Intl.NumberFormat("en-US");
export function formatNumber(n: number): string {
  return nf.format(n);
}

// relativeTime is a short relative time ("2h ago"); utcTime is the exact
// time for its tooltip.
export function relativeTime(iso: string, now: number = Date.now()): string {
  const d = now - Date.parse(iso);
  if (d < 0) return "in the future";
  const s = Math.floor(d / 1000);
  if (s < 60) return "just now";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ago`;
  const days = Math.floor(h / 24);
  if (days < 60) return `${days}d ago`;
  const months = Math.floor(days / 30);
  if (months < 24) return `${months}mo ago`;
  return `${Math.floor(days / 365)}y ago`;
}

export function utcTime(iso: string): string {
  return new Date(iso).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

// middleTruncate cuts a long name in the middle, keeping both ends readable.
export function middleTruncate(s: string, max: number): string {
  if (s.length <= max) return s;
  const keep = max - 1;
  const head = Math.ceil(keep / 2);
  return `${s.slice(0, head)}…${s.slice(s.length - (keep - head))}`;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${formatNumber(n)} ${n === 1 ? one : many}`;
}

// durationWords is a duration in its largest sensible unit: "45 min",
// "6 h", "3 days".
export function durationWords(seconds: number): string {
  if (seconds < 3600) return `${Math.max(1, Math.round(seconds / 60))} min`;
  if (seconds < 48 * 3600) {
    const h = Math.round((seconds / 3600) * 10) / 10;
    return `${h} h`;
  }
  return plural(Math.round(seconds / 86400), "day");
}

const dayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const hmFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "UTC" });

// readSpanWords says what part of the log was read: the times it spans and
// how long the reads cover ("17:00–23:00 UTC on 16 Dec (6 h)"), so a few
// hours read in full never show as "0% of the window".
export function readSpanWords(fromIso: string, toIso: string, seconds: number): string {
  const from = new Date(fromIso);
  const to = new Date(toIso);
  const sameDay = dayFmt.format(from) === dayFmt.format(to);
  const span = sameDay
    ? `${hmFmt.format(from)}–${hmFmt.format(to)} UTC on ${dayFmt.format(from)}`
    : `${dayFmt.format(from)} ${hmFmt.format(from)} to ${dayFmt.format(to)} ${hmFmt.format(to)} UTC`;
  const covered = (to.getTime() - from.getTime()) / 1000;
  // Reads with gaps between them cover less than their span: say how much.
  const amount = seconds < covered - 60 ? `${durationWords(seconds)} read in that span` : durationWords(seconds);
  return `${span} (${amount})`;
}
