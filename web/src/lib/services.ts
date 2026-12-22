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
    ? ["Groups: ", ...listed(s.access_groups, "or")]
    : ["All signed-in users"];
}

const REVOKED: Record<AdminService["on_revoke"] | "later", { short: string; sentence: string }> = {
  suspend: {
    short: "suspend on revoke",
    sentence: "Suspends on revoke.",
  },
  delete: {
    short: "delete on revoke",
    sentence: "Deletes immediately on revoke.",
  },
  later: {
    short: "delete {time} after revoke",
    sentence: "Suspends on revoke, deletes after {time}.",
  },
  ignore: {
    short: "keep on revoke",
    sentence: "Keeps account on revoke.",
  },
};

function whenAccessEnds(s: AdminService, form: "short" | "sentence"): string {
  const after = s.on_revoke === "delete" ? (s.delete_after_ms ?? 0) : 0;
  return after > 0 ? REVOKED.later[form].replace("{time}", timeSpan(after)) : REVOKED[s.on_revoke][form];
}

/** The policy for a list, short enough to compare between services. */
export function policySummary(s: AdminService): string {
  const start = s.provision === "auto" ? "Auto-provision" : "Manual setup";
  return `${start} · ${whenAccessEnds(s, "short")}`;
}

export function policySentences(s: AdminService): Sentence {
  return [
    ...whoMayUse(s),
    " · ",
    s.provision === "auto" ? "Auto-provision" : "Manual setup",
    " · ",
    whenAccessEnds(s, "sentence"),
  ];
}

/** Hook health over the last 7 days, or null when nothing ran. */
export function hookHealth(s: AdminService): { runs: string; errors: string; median: string } | null {
  const { runs, errors, p50_ms } = s.hook_stats;
  if (runs === 0) return null;
  return {
    runs: `${runs} ${runs === 1 ? "run" : "runs"}`,
    errors: errors === 0 ? "0 errors" : `${errors} failed`,
    median: p50_ms === null ? "" : `p50 ${duration(p50_ms)}`,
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
    does: "Maps user profile to app fields.",
    without: "Passes username, email, and name unchanged.",
  },
  {
    id: "register",
    does: "Creates accounts.",
    without: "Can't create accounts.",
  },
  {
    id: "update",
    does: "Syncs profile changes.",
    without: "Profile changes require manual updates.",
  },
  {
    id: "suspend",
    does: "Suspends accounts.",
    without: "Can't suspend accounts.",
  },
  {
    id: "resume",
    does: "Resumes suspended accounts.",
    without: "Can't resume accounts.",
  },
  {
    id: "delete",
    does: "Deletes accounts.",
    without: "Can't delete accounts.",
  },
  {
    id: "status",
    does: "Checks if accounts still exist.",
    without: "Won't detect externally deleted accounts.",
  },
  {
    id: "find",
    does: "Searches for existing accounts.",
    without: "Connecting requires entering the ID manually.",
  },
];

/** What the script calls a connection. It can have more than one name for it. */
export function aliasesOf(s: AdminService | undefined, connection: string): string[] {
  return (s?.connections ?? []).filter((c) => c.connection === connection).map((c) => c.alias);
}

export function hasHook(s: AdminService, id: string): boolean {
  return s.hooks.includes(id) || (id === "find" && s.has_find);
}
