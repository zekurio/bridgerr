// The audit log as sentences, and the address of a view of it.
import type { ActionDef, AdminService, AuditActorType, AuditEntry, AuditOutcome } from "../api/types";
import { eventText } from "./format";
import { name, type Sentence } from "./sentence";

/** What the log is narrowed to. `entry` shows one entry among its neighbours instead. */
export interface AuditView {
  service?: string;
  user?: string;
  event?: string;
  outcome?: AuditOutcome;
  actor?: AuditActorType;
  entry?: number;
}

const OUTCOMES: readonly string[] = ["ok", "error", "skipped"] satisfies AuditOutcome[];
const ACTORS: readonly string[] = ["user", "admin", "scim", "system"] satisfies AuditActorType[];

/** The page's address for a view, e.g. auditHref({ user: sub }) or auditHref({ entry: 123 }). */
export function auditHref(view: AuditView): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(view)) if (v) sp.set(k, String(v));
  const q = sp.toString();
  return `/admin/audit${q ? `?${q}` : ""}`;
}

export function readAuditView(search: string): AuditView {
  const sp = new URLSearchParams(search);
  const outcome = sp.get("outcome") ?? "";
  const actor = sp.get("actor") ?? "";
  return {
    service: sp.get("service") || undefined,
    user: sp.get("user") || undefined,
    event: sp.get("event")?.trim() || undefined,
    outcome: OUTCOMES.includes(outcome) ? (outcome as AuditOutcome) : undefined,
    actor: ACTORS.includes(actor) ? (actor as AuditActorType) : undefined,
    entry: readEntryNumber(sp.get("entry") ?? "") ?? undefined,
  };
}

/** Accepts "123", "#123" and the "audit #123" that error messages show. */
export function readEntryNumber(text: string): number | null {
  const m = /^\D*(\d{1,15})\s*$/.exec(text);
  const n = m ? Number(m[1]) : 0;
  return n > 0 ? n : null;
}

/** Kinds of events for the filter: an event's name, or its beginning and a "*". */
export const EVENT_KINDS: readonly { value: string; label: string }[] = [
  { value: "login", label: "Sign-ins" },
  { value: "register", label: "Accounts set up" },
  { value: "update", label: "Updates" },
  { value: "suspend", label: "Suspensions" },
  { value: "resume", label: "Accounts resumed" },
  { value: "delete", label: "Deletions" },
  { value: "status", label: "Account checks" },
  { value: "action:*", label: "Actions" },
  { value: "find", label: "Searches for an existing account" },
  { value: "adopt", label: "Existing accounts connected" },
  { value: "unlink", label: "Accounts disconnected" },
  { value: "resolve", label: "Marked as up to date" },
  { value: "scim.*", label: "Identity provider changes" },
  { value: "connection.check", label: "Connection checks" },
  { value: "adapter.reload", label: "Script reloads" },
];

export function eventKindLabel(value: string, actions?: ActionDef[]): string {
  return EVENT_KINDS.find((k) => k.value === value)?.label ?? eventText(value, actions);
}

const possessive = (who: string) => name(`${who}'s`);

export function auditPerson(e: AuditEntry): string {
  return e.username || e.user_sub || "somebody";
}

/** What the engine writes first when losing access caused the change. */
const BY_POLICY = /^(access revoked|user deactivated|user deleted)/;

/** Who did what to whom and where. */
export function auditSentence(e: AuditEntry, services: readonly AdminService[]): Sentence {
  const service = services.find((s) => s.id === e.service_id);
  const where = name(service?.name ?? e.service_id);
  const person = auditPerson(e);
  const failed = e.outcome === "error";
  const self = e.actor_type === "user";
  const admin = e.actor_type === "admin" ? name(e.actor) : null;
  // People and the identity provider only cause changes; bridgerr carries them out.
  const doer = admin ?? "bridgerr";
  const account: Sentence = [possessive(person), " ", where, " account"];
  const cause =
    e.actor_type === "scim"
      ? " after a change in the identity provider"
      : e.actor_type === "system"
        ? " during a regular check"
        : "";
  const did = (past: string, base: string, tail = ""): Sentence => [
    doer,
    failed ? ` couldn't ${base} ` : ` ${past} `,
    ...account,
    tail + cause,
  ];

  if (e.event.startsWith("action:")) {
    const label = name(eventText(e.event, service?.actions));
    return failed
      ? [name(person), " tried ", label, " in ", where, ", but it failed"]
      : [name(person), " used ", label, " in ", where];
  }

  switch (e.event) {
    case "login":
      return [name(person), failed ? " couldn't sign in" : " signed in"];
    case "register":
      if (!self) return did("set up", "set up");
      return [name(person), failed ? " couldn't set up their " : " set up their ", where, " account"];
    case "update":
      if (e.outcome === "skipped") return [...account, ` needs an update by hand${cause}`];
      return did("updated", "update");
    case "suspend":
      return did("suspended", "suspend");
    case "resume":
      if (e.outcome === "skipped") return [doer, " released ", ...account, ", which stays suspended"];
      return did("resumed", "resume");
    case "delete":
      if (e.outcome === "skipped") return [...account, ` is going to be deleted${cause}`];
      if (self && !BY_POLICY.test(e.message))
        return [name(person), failed ? " couldn't delete their " : " deleted their ", where, " account"];
      return did("deleted", "delete");
    case "status":
      if (failed) return ["A check of ", ...account, " failed"];
      return self ? [name(person), " checked their ", where, " account"] : did("checked", "check");
    case "sync":
      return [...account, ` is back in sync${cause}`];
    case "options":
      return ["bridgerr couldn't work out ", possessive(person), " details for ", where, cause];
    case "find":
      return [doer, failed ? " couldn't look for " : " looked for ", possessive(person), " existing ", where, " account"];
    case "adopt":
      return [
        doer,
        failed ? " couldn't connect " : " connected ",
        name(person),
        " to an existing ",
        where,
        " account",
      ];
    case "unlink":
      return [doer, failed ? " couldn't unlink " : " unlinked ", ...account];
    case "resolve":
      return [doer, " marked ", ...account, " as up to date"];
    case "connection.check":
      return [doer, " checked a connection", failed ? ", and it failed" : ""];
    case "adapter.reload":
      return failed
        ? ["bridgerr couldn't load the new ", where, " script"]
        : ["bridgerr loaded a new ", where, " script"];
    case "scim.user.create":
      return ["The identity provider added ", name(person)];
    case "scim.user.update":
      return ["The identity provider changed ", possessive(person), " profile"];
    case "scim.user.delete":
      return ["The identity provider removed ", name(person)];
    case "scim.group.create":
      return ["The identity provider added a group"];
    case "scim.group.update":
      return ["The identity provider changed a group"];
    case "scim.group.delete":
      return ["The identity provider removed a group"];
  }
  // An event this version of the interface doesn't know still names its parts.
  return [
    doer,
    ": ",
    e.event,
    ...(e.user_sub ? [" for ", name(person)] : []),
    ...(e.service_id ? [" in ", where] : []),
    failed ? ", which failed" : "",
  ];
}

/** The line worth reading without opening the entry, or "" when the sentence says it all. */
export function auditSummary(e: AuditEntry): string {
  const says = /^(update|find|connection\.check)$|^scim\./.test(e.event);
  if (e.outcome === "ok" && !says) return "";
  return e.message.split("\n")[0] ?? "";
}

const isCheck = (e: AuditEntry) => e.event === "connection.check";

const sameSignIn = (a: AuditEntry, b: AuditEntry) =>
  a.event === "login" &&
  b.event === "login" &&
  a.outcome === "ok" &&
  b.outcome === "ok" &&
  a.user_sub === b.user_sub &&
  a.message === b.message;

const sameChecks = (a: AuditEntry, b: AuditEntry) =>
  isCheck(a) && isCheck(b) && a.actor_type === b.actor_type && a.actor === b.actor;

/**
 * The rows of a list: one for each entry, except that a person's repeated sign-ins share
 * one, and so do the connections somebody checked in one go.
 */
export function foldRepeats(entries: readonly AuditEntry[]): AuditEntry[][] {
  const rows: AuditEntry[][] = [];
  for (const e of entries) {
    const last = rows.at(-1);
    if (last?.[0] && (sameSignIn(last[0], e) || sameChecks(last[0], e))) last.push(e);
    else rows.push([e]);
  }
  return rows;
}

/** What a row of two or more entries says, before the time it began. */
export function repeatsSentence(row: readonly AuditEntry[]): Sentence {
  const newest = row[0]!;
  if (!isCheck(newest)) return [name(auditPerson(newest)), ` signed in ${row.length} times`];
  const doer = newest.actor_type === "admin" ? name(newest.actor) : "bridgerr";
  // The message is "connection <name>", then what went wrong.
  const checked = new Set(row.map((e) => e.message.split(":")[0]));
  return checked.size === row.length
    ? [doer, ` checked ${checked.size} connections`]
    : [doer, ` checked connections ${row.length} times`];
}

/** What went wrong in a row, once for each connection. */
export function repeatsFailures(row: readonly AuditEntry[]): string[] {
  return [...new Set(row.filter((e) => e.outcome === "error").map(auditSummary))];
}

export function auditCause(e: AuditEntry): string {
  switch (e.actor_type) {
    case "user":
      return `${auditPerson(e)}, signing in or using the portal`;
    case "admin":
      return `${e.actor}, as an administrator`;
    case "scim":
      return "A change in the identity provider";
    case "system":
      return "bridgerr, on its own";
  }
}
