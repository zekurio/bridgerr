import type { ActionDef, LinkStatus } from "../api/types";

export const STATUS_LABEL: Record<LinkStatus, string> = {
  unlinked: "Not set up",
  active: "Connected",
  suspended: "Suspended",
  out_of_sync: "Out of sync",
  error: "Needs attention",
};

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

const EVENT_TEXT: Record<string, string> = {
  register: "Account set up",
  update: "Account details updated",
  suspend: "Account suspended",
  resume: "Account resumed",
  delete: "Account deleted",
  adopt: "Existing account connected",
  unlink: "Account disconnected",
  resolve: "Marked as up to date",
  status: "Account checked",
};

const FAILED_TEXT: Record<string, string> = {
  register: "Couldn't set up the account",
  update: "Couldn't update the account details",
  suspend: "Couldn't suspend the account",
  resume: "Couldn't resume the account",
  delete: "Couldn't delete the account",
  adopt: "Couldn't connect the existing account",
  unlink: "Couldn't disconnect the account",
  status: "Couldn't check the account",
};

/** The same for an event that failed. */
export const failedEventText = (event: string, actions?: ActionDef[]): string =>
  FAILED_TEXT[event] ?? `${eventText(event, actions)} didn't work`;

/** An audit event in plain words. Actions use their button's label when it is known. */
export function eventText(event: string, actions: ActionDef[] = []): string {
  if (event.startsWith("action:")) {
    const id = event.slice("action:".length);
    const known = actions.find((a) => a.id === id);
    if (known) return known.label;
    const words = id.replace(/[_-]+/g, " ").trim();
    return words.charAt(0).toUpperCase() + words.slice(1);
  }
  return EVENT_TEXT[event] ?? event;
}
