// What a service's configuration and script mean, in words an administrator can act on.
import type { AdminService, LinkStatus } from "../api/types";
import { STATUS_LABEL } from "./format";
import { listed, type Sentence } from "./sentence";
import { duration, timeSpan } from "./time";

/** What waits for the administrator first, what works last; "unlinked" has no account to count. */
export const ACCOUNT_STATES = ["error", "out_of_sync", "suspended", "active"] as const satisfies
  readonly LinkStatus[];

/** "2 suspended", "1 needs attention" */
export function stateCount(status: LinkStatus, n: number): string {
  if (status === "error") return n === 1 ? "1 needs attention" : `${n} need attention`;
  return `${n} ${STATUS_LABEL[status].toLowerCase()}`;
}

export function accountTotal(s: AdminService): number {
  return ACCOUNT_STATES.reduce((n, st) => n + (s.counts[st] ?? 0), 0);
}

export function whoMayUse(s: AdminService): Sentence {
  return s.access_groups.length > 0
    ? ["People in ", ...listed(s.access_groups, "or")]
    : ["Everyone who can sign in"];
}

const REVOKED: Record<AdminService["on_revoke"] | "later", { short: string; sentence: string }> = {
  suspend: {
    short: "suspended when access ends",
    sentence: "When access ends, the account is suspended.",
  },
  delete: {
    short: "deleted when access ends",
    sentence: "When access ends, the account and what is in it are deleted at once.",
  },
  later: {
    short: "deleted {time} after access ends",
    sentence: "When access ends, the account is suspended, and {time} later it is deleted with what is in it.",
  },
  ignore: {
    short: "left alone when access ends",
    sentence: "When access ends, the account stays as it is.",
  },
};

function whenAccessEnds(s: AdminService, form: "short" | "sentence"): string {
  const after = s.on_revoke === "delete" ? (s.delete_after_ms ?? 0) : 0;
  return after > 0 ? REVOKED.later[form].replace("{time}", timeSpan(after)) : REVOKED[s.on_revoke][form];
}

/** The policy for a list, short enough to compare between services. */
export function policySummary(s: AdminService): string {
  const start = s.provision === "auto" ? "Set up automatically" : "Set up on request";
  return `${start}, ${whenAccessEnds(s, "short")}`;
}

export function policySentences(s: AdminService): Sentence {
  return [
    ...whoMayUse(s),
    s.load_error ? " can use it once its script loads. " : " can use it. ",
    s.provision === "auto"
      ? "bridgerr sets up their account without being asked. "
      : "They set up their own account. ",
    whenAccessEnds(s, "sentence"),
  ];
}

/** Hook health over the last 7 days, or null when nothing ran. */
export function hookHealth(s: AdminService): { runs: string; errors: string; median: string } | null {
  const { runs, errors, p50_ms } = s.hook_stats;
  if (runs === 0) return null;
  return {
    runs: `${runs} ${runs === 1 ? "run" : "runs"}`,
    errors: errors === 0 ? "none failed" : `${errors} failed`,
    median: p50_ms === null ? "" : `median ${duration(p50_ms)}`,
  };
}

interface HookInfo {
  id: string;
  /** What the script does with it. */
  does: string;
  /** What its absence means for the person running this server. */
  without: string;
}

/** Every hook an adapter can export, in the order an account meets them. */
export const HOOKS: readonly HookInfo[] = [
  {
    id: "options",
    does: "Works out what the app should know about a person.",
    without: "The app gets the username, email address and name unchanged.",
  },
  {
    id: "register",
    does: "Sets up an account.",
    without: "Nobody can get an account.",
  },
  {
    id: "update",
    does: "Applies profile changes to the account.",
    without:
      "Profile changes need you. The account goes out of sync until you make the change in the app and mark it as up to date.",
  },
  {
    id: "suspend",
    does: "Suspends an account.",
    without: "Accounts can't be suspended from here. Do it in the app.",
  },
  {
    id: "resume",
    does: "Brings a suspended account back.",
    without: "bridgerr can't bring a suspended account back. Do it in the app.",
  },
  {
    id: "delete",
    does: "Deletes an account.",
    without: "Accounts can't be deleted from here, neither by you nor by the person.",
  },
  {
    id: "status",
    does: "Checks that the account still exists in the app.",
    without: "bridgerr doesn't notice when an account disappears from the app.",
  },
  {
    id: "find",
    does: "Finds the account somebody already has in the app.",
    without: "To connect an existing account, you have to type its id.",
  },
];

/** What the script calls a connection. It can have more than one name for it. */
export function aliasesOf(s: AdminService | undefined, connection: string): string[] {
  return (s?.connections ?? []).filter((c) => c.connection === connection).map((c) => c.alias);
}

export function hasHook(s: AdminService, id: string): boolean {
  return s.hooks.includes(id) || (id === "find" && s.has_find);
}
