// Shared admin pieces: what is wrong with an account in plain words, the operations
// on it with their consequences, and connecting an account that already exists.
import { Button } from "@ui-sdk/solid/button";
import { Field, FieldDescription, FieldError, FieldLabel } from "@ui-sdk/solid/field";
import { Input } from "@ui-sdk/solid/input";
import { Textarea } from "@ui-sdk/solid/textarea";
import { createSignal, flush, For, Match, Show, Switch } from "solid-js";
import { api, ApiError, errorMessage } from "../api/client";
import type {
  AdminLink,
  AdminLinkOp,
  AdminService,
  AdoptRequest,
  LinkStatus,
  OptionsDiffEntry,
} from "../api/types";
import { createQuery } from "../lib/query";
import { linkClick } from "../lib/router";
import { dueTime } from "../lib/time";
import { AuditRef } from "./AuditRef";
import { ask, type ConfirmRequest } from "./confirm";
import { IconExternal } from "./icons";
import { StatusGlyph } from "./Mark";
import { notify } from "./toasts";
import { ErrorState, ServiceIcon } from "./ui";

// ---- Names and addresses ----------------------------------------------------

export const needsAttention = (l: { status: LinkStatus }) =>
  l.status === "error" || l.status === "out_of_sync";

/** An administrator's hold on an app the person has no account in. It keeps them from setting one up. */
export const isBareHold = (l: { status: LinkStatus; held: boolean }) => l.held && l.status === "unlinked";

export const personName = (u: { name: string; username: string }) => u.name || u.username;

export const linkKey = (l: { user_sub: string; service_id: string }) =>
  `${l.user_sub}\u0000${l.service_id}`;

/** One person's page. With a service it opens at that account. */
export function personHref(sub: string, service?: string, connect = false): string {
  const page = `/admin/people/${encodeURIComponent(sub)}`;
  if (service === undefined) return page;
  return `${page}${connect ? "?connect" : ""}#${encodeURIComponent(service)}`;
}

/** An account together with what the wording needs to know about it. */
export interface Account {
  link: AdminLink;
  /** The person's name. */
  who: string;
  /** Undefined when the service is no longer in the configuration. */
  service: AdminService | undefined;
}

export const appName = (a: Account) => a.service?.name ?? a.link.service_id;

/** What people call the account in the app. Adapters put that name first in `info`. */
export const accountName = (l: AdminLink) => l.info[0]?.value || l.external_id;

/**
 * An app at list size, drawn like on the home screen: solid when connected, dashed
 * when not set up, paused when suspended, half when out of sync, ringed when broken.
 */
export function MiniTile(props: {
  icon: string | null;
  name: string;
  status: LinkStatus;
  /** The adapter doesn't load, so nothing works in this app. */
  broken?: boolean;
}) {
  return (
    <span class="mini" data-status={props.status} data-broken={props.broken ? "" : undefined}>
      <ServiceIcon icon={props.icon} name={props.name} size="sm" />
      {/* The pause sign. For the other two it replaces the drawing in forced colours. */}
      <Show when={props.status !== "active" && props.status !== "unlinked"}>
        <StatusGlyph status={props.status} />
      </Show>
    </span>
  );
}

/** Somebody's initials in a circle, so that people and apps never look alike. */
export function Initials(props: { name: string; faded?: boolean }) {
  const letters = () => {
    const words = props.name.trim().split(/\s+/);
    return [words[0], words.length > 1 ? words.at(-1) : ""].map((w) => [...(w ?? "")][0] ?? "").join("");
  };
  return (
    <span class="initials" data-faded={props.faded ? "" : undefined} aria-hidden="true">
      {letters().toUpperCase()}
    </span>
  );
}

// ---- What is wrong ----------------------------------------------------------

export type ProblemKind =
  | "access" // the person lost access and the account still works
  | "unfinished" // the setup was cut off, so the app may have an account already
  | "setup" // the account was never created
  | "change" // the app did not take a change
  | "missing" // the app no longer has the account
  | "mapping" // the adapter could not say what the account should look like
  | "unconfigured" // the service is gone from the configuration
  | "manual" // the adapter cannot change accounts at all
  | "other";

export function problemKind(a: Account): ProblemKind {
  const l = a.link;
  if (!a.service) return "unconfigured";
  if (l.status === "out_of_sync") return "manual";
  switch (l.error_kind) {
    case "revoke":
    case "delete":
      return "access";
    case "missing":
    case "unfinished":
      return l.error_kind;
    case "register":
      return "setup";
    case "update":
      return l.options_diff.length > 0 ? "change" : "mapping";
    default:
      return "other";
  }
}

const inWords = new Intl.ListFormat("en");

/** The options that change, as words: "email", "login and name", or "details" when there are many. */
function changed(a: Account): string {
  const keys = a.link.options_diff.map((d) => d.key.replace(/_/g, " "));
  return keys.length > 0 && keys.length < 4 ? inWords.format(keys) : "details";
}

/**
 * What didn't happen, to go on from a name: "Milo's" or "The", then this. Losing access
 * is about the person instead, so there the name stands without the 's.
 */
export function whatHappened(a: Account): { possessive: boolean; text: string } {
  const said = (text: string, possessive = true) => ({ possessive, text });
  switch (problemKind(a)) {
    case "access":
      if (a.link.error_kind === "delete") return said("lost access, but the account couldn't be deleted", false);
      return said(`${a.link.held ? "is suspended" : "lost access"}, but can still use ${appName(a)}`, false);
    case "unfinished":
      return said("account may be only half set up");
    case "setup":
      return said("account couldn't be set up");
    case "change":
      return said(`new ${changed(a)} didn't get through`);
    case "missing":
      return said("account is gone");
    case "mapping":
      return said("account details couldn't be worked out");
    case "unconfigured":
      return said("account is not looked after any more");
    case "manual":
      return said(`new ${changed(a)} ${a.link.options_diff.length === 1 ? "has" : "have"} to be entered by hand`);
    case "other":
      return said("account couldn't be checked");
  }
}

// How the server words what failed, and how it words a refused request. Only to shorten
// the text: an error in any other form is shown as it is.
const STEP = /^(?:(?:access revoked|user deactivated|user deleted), but \w+\(\) failed|options\(user\) failed): /;
const REFUSED = /^[A-Z]+ \S+ answered (\d{3}), expected [^:]*(?:: (.*))?$/s;

/** An adapter's error without what the headline says already, and a refused request in fewer words. */
export function readable(error: string, app: string): string {
  const text = error.replace(STEP, "").replace(/^\w*Error: /, "").trim();
  const refused = REFUSED.exec(text);
  if (!refused) return text;
  return refused[2] ? `${app} answered ${refused[1]}: ${refused[2]}` : `${app} answered ${refused[1]}.`;
}

/** Why it didn't happen. "" when what happened says it all. */
export function cause(a: Account): string {
  const app = appName(a);
  switch (problemKind(a)) {
    case "missing":
      return `${app} no longer has the account ${accountName(a.link)}.`;
    case "unfinished":
      return `The setup didn't finish properly, so ${app} may have an account that bridgerr doesn't know.`;
    case "unconfigured":
      return `${app} is no longer in the configuration.`;
    case "manual":
      return "";
    default:
      // What to do says so already.
      return a.service?.load_error ? "" : readable(a.link.last_error, app);
  }
}

/** What to do, where the buttons alone don't say it. The same for everybody in the same trouble. */
export function whatToDo(a: Account): string {
  const app = appName(a);
  if (a.service?.load_error) return `The adapter doesn't load, so bridgerr can't do anything in ${app} until that is fixed.`;
  switch (problemKind(a)) {
    case "access":
      return a.link.error_kind === "delete"
        ? `If trying again keeps failing, delete the account in ${app} by hand and mark it as up to date.`
        : `If trying again keeps failing, lock them out in ${app} by hand.`;
    case "unfinished":
      return "Connect the account if there is one. If there is none, try again.";
    case "missing":
      return a.service?.provision === "auto"
        ? "Disconnect it, and bridgerr sets up a new one at the next check."
        : "Disconnect it, and they can set up a new one.";
    case "mapping":
      return "Fix options(user) in the adapter, then try again.";
    case "unconfigured":
      return "Put the service back, or disconnect the account. It stays in the app either way.";
    case "manual":
      return `bridgerr can't change accounts in ${app}. Make the change there first, then mark the account as up to date.`;
    default:
      return "";
  }
}

// ---- Fixing it ---------------------------------------------------------------

/** An operation, or a way to somewhere: the app, the service, connecting an account. */
export type Fix = AdminLinkOp | "connect" | "open" | "service";

const FIXES: Record<ProblemKind, Fix[]> = {
  access: ["retry", "resolve"],
  unfinished: ["connect", "retry"],
  setup: ["retry", "connect"],
  change: ["retry", "resolve"],
  missing: ["unlink", "retry"],
  mapping: ["retry"],
  unconfigured: ["unlink"],
  manual: ["open", "resolve"],
  other: ["retry", "resolve"],
};

/** What helps with this problem, the thing to do first in front. */
export function fixes(a: Account): Fix[] {
  if (a.service?.load_error) return ["service"];
  return FIXES[problemKind(a)].filter((f) => f !== "open" || a.service?.url);
}

/**
 * One way to fix a problem, as a button or as a link to where it is fixed. The labels
 * repeat, so a screen reader also hears whose account it is.
 */
export function FixButton(props: {
  account: Account;
  fix: Fix;
  ops: LinkOps;
  primary: boolean;
  /** Opens the form on this page. Without it, "connect" leads to the person's page. */
  connect?: { open: boolean; toggle: () => void };
}) {
  const variant = () => (props.primary ? "primary" : undefined);
  const whose = () => (
    <span class="sr-only">
      {" "}
      for {props.account.who} in {appName(props.account)}
    </span>
  );
  const info = () => operations(props.account).find((o) => o.op === props.fix);
  return (
    <Switch>
      <Match when={props.fix === "open"}>
        <OpenApp service={props.account.service!} primary={props.primary} />
      </Match>
      <Match when={props.fix === "service"}>
        <a
          class="btn"
          data-size="sm"
          data-variant={variant()}
          href={`/admin/services/${encodeURIComponent(props.account.link.service_id)}`}
          onClick={linkClick}
        >
          See what's wrong
          <span class="sr-only"> with {appName(props.account)}</span>
        </a>
      </Match>
      <Match when={props.fix === "connect" && props.connect}>
        {(form) => (
          <button
            type="button"
            class="btn"
            data-size="sm"
            data-variant={form().open ? undefined : variant()}
            aria-expanded={form().open ? "true" : "false"}
            onClick={() => form().toggle()}
          >
            {form().open ? "Cancel" : "Connect existing account"}
            {whose()}
          </button>
        )}
      </Match>
      <Match when={props.fix === "connect"}>
        <a
          class="btn"
          data-size="sm"
          data-variant={variant()}
          href={personHref(props.account.link.user_sub, props.account.link.service_id, true)}
          onClick={linkClick}
        >
          Connect existing account
          {whose()}
        </a>
      </Match>
      <Match when={info()}>
        {(o) => (
          <Button
            class="btn"
            data-size="sm"
            data-variant={variant()}
            disabled={o().blocked || props.ops.busy(props.account.link)}
            focusableWhenDisabled
            onClick={() => void props.ops.run(props.account, o().op)}
          >
            {o().label}
            {whose()}
          </Button>
        )}
      </Match>
    </Switch>
  );
}

function OpenApp(props: { service: AdminService; primary: boolean }) {
  return (
    <a
      class="btn"
      data-size="sm"
      data-variant={props.primary ? "primary" : undefined}
      href={props.service.url ?? ""}
      target="_blank"
      rel="noopener noreferrer"
    >
      Open {props.service.name}
      <span class="sr-only"> in a new tab</span>
      <IconExternal />
    </a>
  );
}

// ---- Operations -------------------------------------------------------------

export interface OpInfo {
  op: AdminLinkOp;
  label: string;
  /** What it does, or why it can't be done. */
  effect: string;
  blocked: boolean;
  danger: boolean;
}

/** Everything an administrator can do with an account now, in the order it is likely to help. */
export function operations(a: Account): OpInfo[] {
  const { link: l, service: s, who } = a;
  const app = appName(a);
  const out: OpInfo[] = [];
  const add = (op: AdminLinkOp, label: string, effect: string, needs?: "suspend" | "resume" | "delete") => {
    let blockedBy = "";
    if (op !== "resolve" && op !== "unlink" && s?.load_error)
      blockedBy = `Not possible while ${app}'s adapter doesn't load.`;
    else if (needs && !s?.hooks.includes(needs))
      blockedBy =
        needs === "delete"
          ? `${app}'s adapter can't delete accounts. Delete it in ${app}, then disconnect it here.`
          : `${app}'s adapter can't ${needs} accounts. Do it in ${app} by hand.`;
    out.push({ op, label, effect: blockedBy || effect, blocked: !!blockedBy, danger: op === "delete" });
  };

  const forget = () =>
    add(
      "unlink",
      "Disconnect",
      l.delete_at
        ? `Saves the account from being deleted. bridgerr forgets it, and it stays in ${app} as it is.`
        : `bridgerr forgets the account and stops managing it. It stays in ${app} as it is.`,
    );
  if (!s) {
    forget();
    return out;
  }
  if (isBareHold(l)) {
    add(
      "resume",
      "Lift the hold",
      !l.has_access
        ? `Nothing changes for now, because ${who} has no access.`
        : s.provision === "auto"
          ? "bridgerr sets up a new account at the next check."
          : `${who} can set up a new account.`,
    );
    return out;
  }
  if (!l.external_id) {
    add(
      "retry",
      "Try again",
      l.error_kind === "unfinished"
        ? `Runs the setup from the start. If ${app} has an account already, this may create a second one.`
        : `Asks ${app} to create the account again.`,
    );
    add(
      "unlink",
      "Clear failed attempt",
      s.provision === "auto" && l.has_access
        ? "Removes this entry from bridgerr, which then sets the account up again at the next check."
        : `Removes this entry from bridgerr. Nothing changes in ${app}.`,
    );
    return out;
  }

  const kind = needsAttention(l) ? problemKind(a) : null;
  if (l.status === "suspended") {
    if (l.has_access)
      add("resume", "Resume", `Lets ${who} into ${app} again.`, "resume");
    else if (l.held)
      add(
        "resume",
        "Lift the hold",
        l.delete_at
          ? `The account stays suspended, because ${who} has no access, and is deleted ${dueTime(l.delete_at)}.`
          : `The account stays suspended for now, because ${who} has no access. It comes back when they regain it.`,
      );
    if (!l.held)
      add(
        "suspend",
        "Keep suspended",
        l.delete_at
          ? `Keeps ${who} locked out even if they regain access. The account is still deleted ${dueTime(l.delete_at)}.`
          : `Holds the account suspended until an administrator resumes it, even if ${who} regains access.`,
      );
  } else {
    if (kind === "manual" || kind === "missing")
      add("retry", "Check again", `Compares the account in ${app} with what the identity provider says.`);
    else if (kind) add("retry", "Try again", "Repeats the step that failed.");
    else add("retry", "Check now", `Compares the account in ${app} with what the identity provider says and applies changes.`);
    if (kind)
      add("resolve", "Mark as up to date", `For when you made the change in ${app} by hand. Nothing changes there.`);
    if (l.held) add("resume", "Resume", `Ends the suspension, so ${who} keeps the use of ${app}.`, "resume");
    else if (kind !== "missing")
      add("suspend", "Suspend", `Locks ${who} out of ${app} until an administrator resumes the account. Nothing is deleted.`, "suspend");
  }
  forget();
  if (kind !== "missing")
    add("delete", "Delete account", `Deletes the account ${accountName(l)} in ${app} and what ${who} keeps in it.`, "delete");
  return out;
}

/** The question before running a setup again that may have created an account the last time. */
export function secondAccount(who: string, app: string, confirmLabel: string): ConfirmRequest {
  return {
    title: `Set up ${who}'s ${app} account again?`,
    description: `The last setup didn't finish properly, so ${app} may have an account for ${who} already. Trying again may create a second one.`,
    note: `Look in ${app} first. If there is an account, connect it instead.`,
    confirmLabel,
  };
}

/** The question before an operation that is hard to take back, or null when there is none. */
function question(a: Account, op: AdminLinkOp): ConfirmRequest | null {
  const { link: l, service: s, who } = a;
  const app = appName(a);
  switch (op) {
    case "retry":
      return l.error_kind === "unfinished" ? secondAccount(who, app, "Try again") : null;
    case "resolve": {
      const keys = l.options_diff.map((d) => d.key).join(", ");
      return {
        title: `Mark ${who}'s ${app} account as up to date?`,
        description: `bridgerr takes ${keys ? `the new values for ${keys}` : "the account"} as correct and clears the problem. It does not check.`,
        note: `Nothing changes in ${app}. Fix the account there first.`,
        confirmLabel: "Mark as up to date",
      };
    }
    case "suspend":
      if (l.status === "suspended") return null;
      return {
        title: `Suspend ${who}'s ${app} account?`,
        description: `${who} can't use ${app} until an administrator resumes the account. Nothing in it is deleted.`,
        confirmLabel: "Suspend",
      };
    case "unlink": {
      if (!l.external_id) return null;
      // An automatic service would otherwise surprise the admin with a second account.
      const again =
        s?.provision === "auto" && l.has_access
          ? `${app} sets accounts up automatically, so bridgerr tries to create a new one at the next check.`
          : undefined;
      if (problemKind(a) === "missing")
        return {
          title: `Disconnect ${who}'s ${app} account?`,
          description: !l.has_access
            ? `${app} no longer has this account, so bridgerr only forgets it.`
            : s?.provision === "auto"
              ? `${app} no longer has this account. After disconnecting it, bridgerr sets up a new one at the next check.`
              : `${app} no longer has this account. Disconnecting it lets ${who} set up a new one.`,
          confirmLabel: "Disconnect",
        };
      return {
        title: `Disconnect ${who}'s ${app} account?`,
        description: `The account ${accountName(l)} stays in ${app} with everything in it, ${
          l.status === "suspended" ? "and stays suspended" : `and ${who} can keep using it`
        }. bridgerr no longer updates, suspends or deletes it, even if ${who} loses access.\n\nYou can connect it again with its id, ${l.external_id}.`,
        note: again,
        confirmLabel: "Disconnect",
      };
    }
    case "delete":
      return {
        title: `Delete ${who}'s ${app} account?`,
        description: `This deletes the account ${accountName(l)} in ${app} and what ${who} keeps in it. It can't be undone.\n\nTo keep the account and only stop managing it, disconnect it instead.`,
        note:
          s?.provision === "auto" && l.has_access
            ? `${app} sets accounts up automatically, so ${who} gets a new, empty account at the next check.`
            : undefined,
        confirmLabel: "Delete account",
        danger: true,
      };
    default:
      return null;
  }
}

/** What a button says when it did not do what it is called. */
const DIDNT: Record<string, string> = {
  "Try again": "Trying again didn't work.",
  "Check again": "Couldn't check the account.",
  "Check now": "Couldn't check the account.",
  "Mark as up to date": "Couldn't mark the account as up to date.",
  Suspend: "Couldn't suspend the account.",
  "Keep suspended": "Couldn't keep the account suspended.",
  Resume: "Couldn't resume the account.",
  "Lift the hold": "Couldn't lift the hold.",
  Disconnect: "Couldn't disconnect the account.",
  "Clear failed attempt": "Couldn't clear the failed attempt.",
  "Delete account": "Couldn't delete the account.",
};

/** An operation that didn't work, for the row of its account. */
export interface Failure {
  /** What the button didn't do. */
  what: string;
  why: string;
  auditId?: number;
}

/** What a retry came to, in terms of what was wrong before. */
function retried(a: Account, next: AdminLink | null): string {
  if (!needsAttention(a.link)) return "Account checked";
  switch (problemKind(a)) {
    case "setup":
    case "unfinished":
      return next ? "Account set up" : "Failed attempt cleared";
    case "access":
      if (!next) return "Account deleted";
      return next.status === "suspended" ? "Account suspended" : "Account checked";
    case "missing":
      return next ? "The account is there again" : "Account disconnected";
    default:
      return "Account is up to date";
  }
}

/** What to say after an operation succeeded. */
function report(a: Account, op: AdminLinkOp, next: AdminLink | null, message: string | null): void {
  const where = `${a.who} in ${appName(a)}.`;
  const detail = message ? `${where} ${message}` : where;
  switch (op) {
    case "retry":
      return notify.success(retried(a, next), detail);
    case "resolve":
      return notify.success("Marked as up to date", detail);
    case "suspend":
      return notify.success(a.link.status === "suspended" ? "Account stays suspended" : "Account suspended", detail);
    case "resume":
      if (!next) return notify.success("Hold lifted", where);
      return next.status === "suspended"
        ? notify.info("Hold lifted, account still suspended", detail)
        : notify.success("Account resumed", detail);
    case "unlink":
      return notify.success(a.link.external_id ? "Account disconnected" : "Failed attempt cleared", detail);
    case "delete":
      return notify.success("Account deleted", detail);
  }
}

export interface LinkOps {
  busy: (link: AdminLink) => boolean;
  /** For a live region: what is running now, or "". */
  running: () => string;
  /** Ask where needed, run the operation and report it. */
  run: (a: Account, op: AdminLinkOp) => Promise<void>;
  /** Retry several accounts one after another and report once. */
  retryAll: (accounts: Account[]) => Promise<void>;
  /** What went wrong with the last operation on this account, until the next one. */
  failure: (link: AdminLink) => Failure | undefined;
  /** After everything was loaded again, old failures say nothing. */
  forgetFailures: () => void;
}

/** Runs operations and hands every changed link (null: it is gone) to the page. */
export function createLinkOps(onLink: (key: string, link: AdminLink | null) => void): LinkOps {
  const [busy, setBusy] = createSignal<ReadonlyMap<string, string>>(new Map());
  // Plain: signal reads lag writes until the next flush, too late for a double click.
  const inFlight = new Set<string>();

  const [failures, setFailures] = createSignal<ReadonlyMap<string, Failure>>(new Map());
  const setFailure = (key: string, failure: Failure | undefined) =>
    setFailures((m) => {
      const next = new Map(m);
      if (failure) next.set(key, failure);
      else next.delete(key);
      return next;
    });

  /** Runs one operation. Returns the server's answer, or why it didn't work, or null after a sign-out. */
  async function call(a: Account, op: AdminLinkOp) {
    const key = linkKey(a.link);
    const app = appName(a);
    const label = operations(a).find((o) => o.op === op)?.label ?? "";
    inFlight.add(key);
    setBusy((m) => new Map(m).set(key, `Working on ${a.who}'s ${app} account`));
    setFailure(key, undefined);
    let failure: Failure | undefined;
    let link: AdminLink | null | undefined;
    let message: string | null = null;
    try {
      const r = await api.admin.linkOp(a.link.user_sub, a.link.service_id, op);
      ({ link, message } = r);
      // The server answers "ok" when it did what it could, which may be nothing.
      if (link && op === "retry" && needsAttention(link)) {
        const now = { ...a, link };
        failure = {
          what: label === "Try again" ? DIDNT[label]! : "Checked, and the problem is still there.",
          why: cause(now) || whatToDo(now),
        };
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return null;
      if (err instanceof ApiError) link = err.body?.link;
      failure = {
        what: DIDNT[label] ?? "That didn't work.",
        why: readable(errorMessage(err), app),
        auditId: err instanceof ApiError ? err.auditId : undefined,
      };
    } finally {
      inFlight.delete(key);
      setBusy((m) => {
        const next = new Map(m);
        next.delete(key);
        return next;
      });
    }
    setFailure(key, failure);
    // Last: the page looks where the keyboard is after it has drawn the rest.
    if (link !== undefined) onLink(key, link);
    return { failure, link: link ?? null, message };
  }

  return {
    busy: (link) => busy().has(linkKey(link)),
    running: () => [...busy().values()][0] ?? "",
    failure: (link) => failures().get(linkKey(link)),
    forgetFailures: () => setFailures(new Map()),
    async run(a, op) {
      if (inFlight.has(linkKey(a.link))) return;
      const q = question(a, op);
      if (q && !(await ask(q))) return;
      if (inFlight.has(linkKey(a.link))) return;
      const r = await call(a, op);
      if (r && !r.failure) report(a, op, r.link, r.message);
    },
    async retryAll(accounts) {
      const fixed: Account[] = [];
      for (const a of accounts) {
        if (inFlight.has(linkKey(a.link))) continue;
        const r = await call(a, "retry");
        if (!r) return;
        if (!r.failure) fixed.push(a);
      }
      if (fixed.length === 0) return;
      notify.success(
        fixed.length === accounts.length
          ? `${fixed.length === 2 ? "Both" : `All ${fixed.length}`} accounts are up to date`
          : `${fixed.length} of ${accounts.length} accounts are up to date`,
        `${inWords.format(fixed.length > 3 ? [`${fixed.length} people`] : fixed.map((a) => a.who))} in ${appName(accounts[0]!)}.`,
      );
    },
  };
}

/**
 * Says next to the buttons that the last one didn't work. `known` is the cause the row
 * shows anyway: it is read out again, but not printed twice.
 */
export function OpFailure(props: { failure: Failure | undefined; known: string }) {
  return (
    <Show when={props.failure}>
      {(f) => (
        <div role="alert" class="op-failure">
          <strong>{f().what}</strong>{" "}
          <span class={{ "sr-only": f().why === props.known }}>{f().why}</span>
          <Show when={f().auditId}>
            {(id) => (
              <>
                {" "}
                (<AuditRef id={id()} />)
              </>
            )}
          </Show>
        </div>
      )}
    </Show>
  );
}

// ---- Option values ----------------------------------------------------------

/** One option value on one line. Nothing and an empty text are said in words. */
export function OptionValue(props: { value: unknown }) {
  const words = () => {
    if (props.value === undefined || props.value === null) return "not set";
    return props.value === "" ? "empty" : null;
  };
  const text = () =>
    typeof props.value === "string" ? props.value : (JSON.stringify(props.value) ?? String(props.value));
  return (
    <Show when={words()} fallback={<code class="wrap-anywhere">{text()}</code>}>
      <span class="text-ink-3">{words()}</span>
    </Show>
  );
}

/** What changes, option by option, as old and new value. */
export function OptionChanges(props: { diff: OptionsDiffEntry[] }) {
  return (
    <Show when={props.diff.length > 0}>
      <dl class="kv changes">
        <For each={props.diff} keyed={(d) => d.key}>
          {(d) => (
            <>
              <dt>{d().key}</dt>
              <dd>
                <span class="sr-only">from </span>
                <del class="text-ink-3">
                  <OptionValue value={d().old} />
                </del>{" "}
                to{" "}
                <ins class="no-underline">
                  <OptionValue value={d().new} />
                </ins>
              </dd>
            </>
          )}
        </For>
      </dl>
    </Show>
  );
}

// ---- Connect an existing account ---------------------------------------------

/**
 * Links an account that is already in the app. Asks the adapter which one it is,
 * and falls back to typing the id when it can't say.
 */
export function ConnectAccount(props: {
  sub: string;
  who: string;
  /** Anybody can claim an address that nobody verified, and adapters search by address too. */
  unverifiedEmail: string | null;
  service: AdminService;
  onConnected: (link: AdminLink) => void;
}) {
  const app = () => props.service.name;
  const search = createQuery(async () =>
    props.service.has_find === false
      ? { supported: false, candidate: null, taken_by: null }
      : api.admin.candidate(props.sub, props.service.id),
  );
  const [typing, setTyping] = createSignal(false);
  let otherId: HTMLButtonElement | undefined;
  let idField: HTMLInputElement | undefined;
  // Each of the two buttons replaces itself with the other. The keyboard goes along.
  const type = (on: boolean) => {
    setFailure(null);
    setTyping(on);
    flush();
    (on ? idField : otherId)?.focus();
  };
  const [submitting, setSubmitting] = createSignal(false);
  const [failure, setFailure] = createSignal<unknown>(null);
  let inFlight = false; // plain: signal reads lag writes until flush

  const connect = async (body: AdoptRequest) => {
    if (inFlight) return;
    inFlight = true;
    setSubmitting(true);
    setFailure(null);
    try {
      const r = await api.admin.adopt(props.sub, props.service.id, body);
      notify.success("Existing account connected", `${props.who} in ${app()}.`);
      if (r.link) props.onConnected(r.link);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      setFailure(err);
    } finally {
      inFlight = false;
      setSubmitting(false);
    }
  };

  const searchError = () => {
    const st = search.state();
    return st.status === "error" ? st : null;
  };
  const found = () => search.data()?.candidate ?? null;
  const takenBy = () => search.data()?.taken_by ?? null;
  const free = () => (takenBy() ? null : found());
  const showForm = () => search.state().status !== "loading" && (!free() || typing());

  return (
    <div class="grid max-w-xl gap-4">
      <div role="status">
        <Switch>
          <Match when={search.state().status === "loading"}>
            <p class="m-0 flex items-center gap-2 text-ink-2">
              <span class="spinner" aria-hidden="true" />
              Looking in {app()} for an account that matches {props.who}
            </p>
          </Match>
          <Match when={takenBy()}>
            {(owner) => (
              <p class="m-0">
                <Show when={found()} fallback={`The account ${app()} has for ${props.who}`}>
                  {(c) => (
                    <>
                      Account <code>{c().external_id}</code>
                    </>
                  )}
                </Show>{" "}
                is already connected to{" "}
                <a class="link" href={personHref(owner().sub, props.service.id)} onClick={linkClick}>
                  {owner().username}
                </a>
                . If it belongs to {props.who}, disconnect it there first.
              </p>
            )}
          </Match>
          <Match when={free()}>
            <Show when={!typing()}>
              <p class="m-0">
                {app()} has an account that matches {props.who}.
              </p>
              <Show when={props.unverifiedEmail}>
                {(email) => (
                  <p class="callout m-0 mt-3" data-tone="warn">
                    Nobody verified that {email()} belongs to {props.who}. Make sure that this account is
                    really theirs.
                  </p>
                )}
              </Show>
            </Show>
          </Match>
          <Match when={search.data()?.supported === false}>
            <p class="m-0">{app()}'s adapter can't search for accounts. Enter the account's id instead.</p>
          </Match>
          <Match when={search.data()}>
            <p class="m-0">
              The adapter found no account for {props.who} in {app()}. If there is one, enter its id.
            </p>
          </Match>
        </Switch>
      </div>
      <Show when={searchError()}>
        {(st) => (
          <ErrorState title={`Couldn't search ${app()}`} error={shortened(st().error, app())} onRetry={search.reload} />
        )}
      </Show>
      <Show when={failure()}>
        {(err) => <ErrorState title="Couldn't connect the account" error={shortened(err(), app())} />}
      </Show>

      <Show when={typing() ? null : free()}>
        {(c) => (
          <>
            <dl class="kv">
              <dt>Account id</dt>
              <dd>
                <code>{c().external_id}</code>
              </dd>
              <For each={c().info} keyed={(i) => i.label}>
                {(i) => (
                  <>
                    <dt>{i().label}</dt>
                    <dd>{i().value}</dd>
                  </>
                )}
              </For>
            </dl>
            <Consequence app={app()} who={props.who} />
            <div class="flex flex-wrap gap-2">
              <Button
                class="btn"
                data-variant="primary"
                disabled={submitting()}
                focusableWhenDisabled
                onClick={() =>
                  void connect({ external_id: c().external_id, ...(c().state ? { state: c().state! } : {}) })
                }
              >
                Connect this account
              </Button>
              <Button
                class="btn"
                disabled={submitting()}
                focusableWhenDisabled
                ref={(el: HTMLButtonElement) => (otherId = el)}
                onClick={() => type(true)}
              >
                Enter another id
              </Button>
            </div>
          </>
        )}
      </Show>
      <Show when={showForm()}>
        <ConnectForm
          app={app()}
          who={props.who}
          submitting={submitting()}
          onSubmit={connect}
          idField={(el) => (idField = el)}
          onBack={free() ? () => type(false) : undefined}
        />
      </Show>
    </div>
  );
}

/** The same error with its text in fewer words. */
function shortened(err: unknown, app: string): unknown {
  const text = readable(errorMessage(err), app);
  if (!(err instanceof ApiError)) return new Error(text);
  return new ApiError(
    err.status,
    err.body ? { ...err.body, error: { ...err.body.error, message: text } } : null,
    text,
  );
}

function Consequence(props: { app: string; who: string }) {
  return (
    <p class="m-0 text-ink-2">
      Nothing in {props.app} changes now. From then on bridgerr updates the account, and suspends or
      deletes it when {props.who} loses access, as the service is configured.
    </p>
  );
}

function ConnectForm(props: {
  app: string;
  who: string;
  submitting: boolean;
  onSubmit: (body: AdoptRequest) => Promise<void>;
  idField: (el: HTMLInputElement) => void;
  /** Back to the account the adapter found, when there is one. */
  onBack: (() => void) | undefined;
}) {
  const [externalId, setExternalId] = createSignal("");
  const [stateText, setStateText] = createSignal("");
  const [errors, setErrors] = createSignal<{ id?: string; state?: string }>({});
  let idField: HTMLInputElement | undefined;
  let stateField: HTMLTextAreaElement | undefined;

  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    const found: { id?: string; state?: string } = {};
    const id = externalId().trim();
    if (!id) found.id = `Enter the id the account has in ${props.app}.`;
    let state: Record<string, unknown> | undefined;
    if (stateText().trim()) {
      try {
        const parsed: unknown = JSON.parse(stateText());
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
          found.state = 'The state has to be a JSON object, such as {"user_id": 42}.';
        else state = parsed as Record<string, unknown>;
      } catch (err) {
        found.state = `This isn't valid JSON: ${err instanceof Error ? err.message : "it can't be read"}`;
      }
    }
    setErrors(found);
    if (found.id) return idField?.focus();
    if (found.state) return stateField?.focus();
    void props.onSubmit({ external_id: id, ...(state ? { state } : {}) });
  };

  return (
    <form class="grid gap-4" novalidate onSubmit={submit}>
      <Field invalid={!!errors().id}>
        <FieldLabel class="field-label">Account id</FieldLabel>
        <Input
          ref={(el: HTMLInputElement) => {
            idField = el;
            props.idField(el);
          }}
          class="field-input mono"
          value={externalId()}
          onValueChange={(v) => {
            setExternalId(v);
            setErrors((x) => ({ ...x, id: undefined }));
          }}
          required
          autocomplete="off"
          autocapitalize="none"
          spellcheck={false}
        />
        <FieldDescription class="field-desc">
          What {props.app}'s adapter uses to tell accounts apart: a username, a number or a UUID.
          bridgerr checks that the account exists if the adapter can.
        </FieldDescription>
        <Show when={errors().id}>
          <FieldError class="field-error" match={true}>
            {errors().id}
          </FieldError>
        </Show>
      </Field>
      <Field invalid={!!errors().state}>
        <FieldLabel class="field-label">
          Adapter state as JSON <span class="font-normal text-ink-3">optional</span>
        </FieldLabel>
        <Textarea
          ref={(el: HTMLTextAreaElement) => (stateField = el)}
          class="field-input mono"
          value={stateText()}
          onValueChange={(v) => {
            setStateText(v);
            setErrors((x) => ({ ...x, state: undefined }));
          }}
          spellcheck={false}
          rows={3}
        />
        <FieldDescription class="field-desc">
          Leave this empty unless the adapter's documentation asks for it.
        </FieldDescription>
        <Show when={errors().state}>
          <FieldError class="field-error" match={true}>
            {errors().state}
          </FieldError>
        </Show>
      </Field>
      <Consequence app={props.app} who={props.who} />
      <div class="flex flex-wrap gap-2">
        <Button
          type="submit"
          class="btn"
          data-variant="primary"
          disabled={props.submitting}
          focusableWhenDisabled
        >
          Connect account
        </Button>
        <Show when={props.onBack}>
          {(back) => (
            <Button class="btn" disabled={props.submitting} focusableWhenDisabled onClick={() => back()()}>
              Use the account we found
            </Button>
          )}
        </Show>
      </div>
    </form>
  );
}
