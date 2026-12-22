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
  update: "Profile updated",
  suspend: "Suspended",
  resume: "Resumed",
  delete: "Deleted",
  adopt: "Connected",
  unlink: "Disconnected",
  resolve: "Marked up to date",
  status: "Checked",
};

const FAILED_TEXT: Record<string, string> = {
  register: "Setup failed",
  update: "Update failed",
  suspend: "Suspend failed",
  resume: "Resume failed",
  delete: "Delete failed",
  adopt: "Connect failed",
  unlink: "Disconnect failed",
  status: "Check failed",
};

/** The same for an event that failed. */
export const failedEventText = (event: string, actions?: ActionDef[]): string =>
  FAILED_TEXT[event] ?? `${eventText(event, actions)} failed`;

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
