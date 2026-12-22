import { plural } from "./format";

// The interface is English, so dates are too, whatever language the browser is set to. What stays
// the reader's own is their kind of English, if they have one, and their 12 or 24 hour clock.
const reader = new Intl.DateTimeFormat(undefined, { hour: "numeric" }).resolvedOptions();
const locale = /^en\b/i.test(reader.locale) ? reader.locale : "en-GB";
const format = (options: Intl.DateTimeFormatOptions) =>
  new Intl.DateTimeFormat(locale, { hourCycle: reader.hourCycle, ...options });

const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
const abs = format({ dateStyle: "medium", timeStyle: "medium" });
const short = format({ month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 24 * 3600],
  ["month", 30 * 24 * 3600],
  ["week", 7 * 24 * 3600],
  ["day", 24 * 3600],
  ["hour", 3600],
  ["minute", 60],
  ["second", 1],
];

export function relativeTime(iso: string, now = Date.now()): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const diff = Math.round((t - now) / 1000);
  const a = Math.abs(diff);
  if (a < 45) return "just now";
  for (const [unit, secs] of UNITS) {
    if (a >= secs || unit === "second") return rtf.format(Math.round(diff / secs), unit);
  }
  return iso;
}

export function absoluteTime(iso: string): string {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : abs.format(t);
}

export function shortTime(iso: string): string {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : short.format(t);
}

/** "12 ms", "1.8 s", "2 min" */
export function duration(ms: number): string {
  if (ms < 1) return "under 1 ms";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.round(ms / 60_000)} min`;
}

const clock = format({ hour: "2-digit", minute: "2-digit" });
const day = format({ weekday: "long", day: "numeric", month: "long" });
const dayWithYear = format({ dateStyle: "full" });

/** The time of day, for lists that already name the day. */
export function clockTime(iso: string): string {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : clock.format(t);
}

/** Entries with the same key happened on the same day in the reader's time zone. */
export function dayKey(iso: string): string {
  const d = new Date(iso);
  return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
}

export function dayLabel(iso: string, now = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const text = (d.getFullYear() === now.getFullYear() ? day : dayWithYear).format(d);
  if (dayKey(iso) === dayKey(now.toISOString())) return `Today, ${text}`;
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (dayKey(iso) === dayKey(yesterday.toISOString())) return `Yesterday, ${text}`;
  return text;
}

const date = format({ day: "numeric", month: "long" });
const dateWithYear = format({ day: "numeric", month: "long", year: "numeric" });

/**
 * When something is going to happen: "on 7 January", "tomorrow", "today", or "at the next check"
 * when its time has come and bridgerr hasn't been there yet.
 */
export function dueTime(iso: string, now = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  if (d <= now) return "at the next check";
  if (dayKey(iso) === dayKey(now.toISOString())) return "today";
  const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1);
  if (dayKey(iso) === dayKey(tomorrow.toISOString())) return "tomorrow";
  return `on ${(d.getFullYear() === now.getFullYear() ? date : dateWithYear).format(d)}`;
}

/** A length of time in its largest whole unit: "7 days", "36 hours", "90 minutes" */
export function timeSpan(ms: number): string {
  const minutes = Math.max(1, Math.round(ms / 60_000));
  const [n, unit] =
    minutes % 1440 === 0 ? [minutes / 1440, "day"] : minutes % 60 === 0 ? [minutes / 60, "hour"] : [minutes, "minute"];
  return plural(n, unit);
}

/** A moment that stays correct while the page is open, unlike "just now". */
export function momentTime(iso: string): string {
  return dayKey(iso) === dayKey(new Date().toISOString()) ? clockTime(iso) : shortTime(iso);
}
