import type { LinkStatus } from "../api/types";

export const STATUS_LABEL: Record<LinkStatus, string> = {
  unlinked: "Not Linked",
  active: "Active",
  suspended: "Suspended",
  out_of_sync: "Out of Sync",
  error: "Error",
};

/** Render any JSON value readably; strings stay as they are. */
export function displayValue(value: unknown): string {
  if (value === undefined) return "—";
  if (typeof value === "string") return value;
  return JSON.stringify(value, null, 2) ?? String(value);
}

export function isEmoji(icon: string): boolean {
  // A short string without URL characters is treated as an emoji/glyph.
  return icon.length <= 8 && !/[/.:]/.test(icon);
}

export function initial(name: string): string {
  const ch = name.trim().charAt(0);
  return ch ? ch.toUpperCase() : "?";
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}
