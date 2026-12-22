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
      if (a.link.error_kind === "delete") return said("lost access, delete failed", false);
      return said(`${a.link.held ? "should be suspended" : "lost access"}, still active in ${appName(a)}`, false);
    case "unfinished":
      return said("setup didn't finish");
    case "setup":
      return said("setup failed");
    case "change":
      return said(`${changed(a)} update failed`);
    case "missing":
      return said("account is missing");
    case "mapping":
      return said("profile mapping failed");
    case "unconfigured":
      return said("account is unmanaged");
    case "manual":
      return said(`${changed(a)} ${a.link.options_diff.length === 1 ? "needs" : "need"} manual update`);
    case "other":
      return said("account check failed");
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
      return `Account ${accountName(a.link)} not found in ${app}.`;
    case "unfinished":
      return `Setup interrupted. An account may already exist in ${app}.`;
    case "unconfigured":
      return "Service removed from config.";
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
  if (a.service?.load_error) return `Fix the adapter to manage ${app}.`;
  switch (problemKind(a)) {
    case "access":
      return a.link.error_kind === "delete"
        ? `Delete manually in ${app}, then mark up to date.`
        : `Suspend manually in ${app} if retry keeps failing.`;
    case "unfinished":
      return "Connect if it exists, or retry.";
    case "missing":
      return a.service?.provision === "auto"
        ? "Disconnect to recreate on next check."
        : "Disconnect so they can set up a new one.";
    case "mapping":
      return "Fix options(user) in the adapter, then retry.";
    case "unconfigured":
      return "Restore the service or disconnect.";
    case "manual":
      return `Update in ${app}, then mark up to date.`;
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
          View error
          <span class="sr-only"> for {appName(props.account)}</span>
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
            {form().open ? "Cancel" : "Connect existing"}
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
          Connect existing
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
  const { link: l, service: s } = a;
  const app = appName(a);
  const out: OpInfo[] = [];
  const add = (op: AdminLinkOp, label: string, effect: string, needs?: "suspend" | "resume" | "delete") => {
    let blockedBy = "";
    if (op !== "resolve" && op !== "unlink" && s?.load_error)
      blockedBy = "Adapter failed to load.";
    else if (needs && !s?.hooks.includes(needs))
      blockedBy =
        needs === "delete"
          ? `No delete hook. Delete in ${app}, then disconnect.`
          : `No ${needs} hook. Do it in ${app}.`;
    out.push({ op, label, effect: blockedBy || effect, blocked: !!blockedBy, danger: op === "delete" });
  };

  const forget = () =>
    add(
      "unlink",
      "Disconnect",
      l.delete_at
        ? `Cancels deletion. Keeps account in ${app} unmanaged.`
        : `Stops managing. Keeps account in ${app}.`,
    );
  if (!s) {
    forget();
    return out;
  }
  if (isBareHold(l)) {
    add(
      "resume",
      "Lift hold",
      !l.has_access
        ? "No effect until access returns."
        : s.provision === "auto"
          ? "Auto-provisions on next check."
          : "Allows user to set up.",
    );
    return out;
  }
  if (!l.external_id) {
    add(
      "retry",
      "Retry",
      l.error_kind === "unfinished"
        ? "Restarts setup. May duplicate an existing account."
        : "Retries account creation.",
    );
    add(
      "unlink",
      "Clear attempt",
      s.provision === "auto" && l.has_access
        ? "Clears record. Retries on next check."
        : "Clears record in bridgerr.",
    );
    return out;
  }

  const kind = needsAttention(l) ? problemKind(a) : null;
  if (l.status === "suspended") {
    if (l.has_access) add("resume", "Resume", `Restores access in ${app}.`, "resume");
    else if (l.held)
      add(
        "resume",
        "Lift hold",
        l.delete_at
          ? `Stays suspended (no access). Deletes ${dueTime(l.delete_at)}.`
          : "Stays suspended until access returns.",
      );
    if (!l.held)
      add(
        "suspend",
        "Keep suspended",
        l.delete_at
          ? `Blocks auto-resume. Still deletes ${dueTime(l.delete_at)}.`
          : "Blocks auto-resume until an admin lifts it.",
      );
  } else {
    if (kind === "manual" || kind === "missing")
      add("retry", "Check", "Syncs with identity provider.");
    else if (kind) add("retry", "Retry", "Retries failed step.");
    else add("retry", "Check now", "Syncs with identity provider.");
    if (kind) add("resolve", "Mark up to date", `Clears issue without changing ${app}.`);
    if (l.held) add("resume", "Resume", `Restores access in ${app}.`, "resume");
    else if (kind !== "missing")
      add("suspend", "Suspend", "Blocks access until resumed. Keeps data.", "suspend");
  }
  forget();
  if (kind !== "missing")
    add("delete", "Delete account", `Permanently deletes ${accountName(l)} and its data.`, "delete");
  return out;
}

/** The question before running a setup again that may have created an account the last time. */
export function secondAccount(who: string, app: string, confirmLabel: string): ConfirmRequest {
  return {
    title: `Retry ${app} setup for ${who}?`,
    description: "The previous setup didn't finish. Retrying may create a duplicate account.",
    note: `Check ${app} first and connect the existing account if found.`,
    confirmLabel,
  };
}

/** The question before an operation that is hard to take back, or null when there is none. */
function question(a: Account, op: AdminLinkOp): ConfirmRequest | null {
  const { link: l, service: s, who } = a;
  const app = appName(a);
  switch (op) {
    case "retry":
      return l.error_kind === "unfinished" ? secondAccount(who, app, "Retry") : null;
    case "resolve": {
      const keys = l.options_diff.map((d) => d.key).join(", ");
      return {
        title: `Mark ${who}'s ${app} account up to date?`,
        description: `Clears the issue and accepts ${keys ? keys : "current state"} without checking.`,
        note: `Changes nothing in ${app}.`,
        confirmLabel: "Mark up to date",
      };
    }
    case "suspend":
      if (l.status === "suspended") return null;
      return {
        title: `Suspend ${who} in ${app}?`,
        description: "Blocks access until an admin resumes it. Data is kept.",
        confirmLabel: "Suspend",
      };
    case "unlink": {
      if (!l.external_id) return null;
      // An automatic service would otherwise surprise the admin with a second account.
      const again =
        s?.provision === "auto" && l.has_access
          ? "Auto-provision will create a new account on next check."
          : undefined;
      if (problemKind(a) === "missing")
        return {
          title: `Disconnect ${who}'s ${app} account?`,
          description: !l.has_access
            ? `Account is missing in ${app}. Removes record from bridgerr.`
            : s?.provision === "auto"
              ? "Removes record. A new account will be created on next check."
              : `Removes record so ${who} can set up a new account.`,
          confirmLabel: "Disconnect",
        };
      return {
        title: `Disconnect ${who}'s ${app} account?`,
        description: `Keeps ${accountName(l)} in ${app} (${
          l.status === "suspended" ? "suspended" : "active"
        }). bridgerr will stop managing it.\n\nReconnect anytime with ID ${l.external_id}.`,
        note: again,
        confirmLabel: "Disconnect",
      };
    }
    case "delete":
      return {
        title: `Delete ${who}'s ${app} account?`,
        description: `Permanently deletes ${accountName(l)} and its data in ${app}. Can't be undone.\n\nUse Disconnect to stop managing without deleting.`,
        note:
          s?.provision === "auto" && l.has_access
            ? "Auto-provision will create a fresh account on next check."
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
  Retry: "Retry failed.",
  Check: "Check failed.",
  "Check now": "Check failed.",
  "Mark up to date": "Couldn't mark up to date.",
  Suspend: "Couldn't suspend account.",
  "Keep suspended": "Couldn't hold suspension.",
  Resume: "Couldn't resume account.",
  "Lift hold": "Couldn't lift hold.",
  Disconnect: "Couldn't disconnect account.",
  "Clear attempt": "Couldn't clear attempt.",
  "Delete account": "Couldn't delete account.",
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
  if (!needsAttention(a.link)) return "Checked";
  switch (problemKind(a)) {
    case "setup":
    case "unfinished":
      return next ? "Account set up" : "Attempt cleared";
    case "access":
      if (!next) return "Account deleted";
      return next.status === "suspended" ? "Account suspended" : "Checked";
    case "missing":
      return next ? "Account found" : "Disconnected";
    default:
      return "Up to date";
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
      return notify.success("Marked up to date", detail);
    case "suspend":
      return notify.success(a.link.status === "suspended" ? "Suspension held" : "Suspended", detail);
    case "resume":
      if (!next) return notify.success("Hold lifted", where);
      return next.status === "suspended"
        ? notify.info("Hold lifted (still suspended)", detail)
        : notify.success("Resumed", detail);
    case "unlink":
      return notify.success(a.link.external_id ? "Disconnected" : "Attempt cleared", detail);
    case "delete":
      return notify.success("Deleted", detail);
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
          what: label === "Retry" ? DIDNT[label]! : "Issue still present.",
          why: cause(now) || whatToDo(now),
        };
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return null;
      if (err instanceof ApiError) link = err.body?.link;
      failure = {
        what: DIDNT[label] ?? "Operation failed.",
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
          ? `${fixed.length === 2 ? "Both" : `All ${fixed.length}`} up to date`
          : `${fixed.length} of ${accounts.length} up to date`,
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
      notify.success("Account connected", `${props.who} in ${app()}.`);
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
              Searching {app()}…
            </p>
          </Match>
          <Match when={takenBy()}>
            {(owner) => (
              <p class="m-0">
                <Show when={found()} fallback={`Matching account in ${app()}`}>
                  {(c) => (
                    <>
                      Account <code>{c().external_id}</code>
                    </>
                  )}
                </Show>{" "}
                is linked to{" "}
                <a class="link" href={personHref(owner().sub, props.service.id)} onClick={linkClick}>
                  {owner().username}
                </a>
                . Disconnect it there first.
              </p>
            )}
          </Match>
          <Match when={free()}>
            <Show when={!typing()}>
              <p class="m-0">Found matching account in {app()}.</p>
              <Show when={props.unverifiedEmail}>
                {(email) => (
                  <p class="callout m-0 mt-3" data-tone="warn">
                    Unverified email ({email()}). Verify ownership before connecting.
                  </p>
                )}
              </Show>
            </Show>
          </Match>
          <Match when={search.data()?.supported === false}>
            <p class="m-0">Adapter can't search. Enter the account ID.</p>
          </Match>
          <Match when={search.data()}>
            <p class="m-0">No match in {app()}. Enter the account ID manually.</p>
          </Match>
        </Switch>
      </div>
      <Show when={searchError()}>
        {(st) => (
          <ErrorState title={`Couldn't search ${app()}`} error={shortened(st().error, app())} onRetry={search.reload} />
        )}
      </Show>
      <Show when={failure()}>
        {(err) => <ErrorState title="Couldn't connect account" error={shortened(err(), app())} />}
      </Show>

      <Show when={typing() ? null : free()}>
        {(c) => (
          <>
            <dl class="kv">
              <dt>Account ID</dt>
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
            <Consequence app={app()} />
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
                Connect
              </Button>
              <Button
                class="btn"
                disabled={submitting()}
                focusableWhenDisabled
                ref={(el: HTMLButtonElement) => (otherId = el)}
                onClick={() => type(true)}
              >
                Enter ID manually
              </Button>
            </div>
          </>
        )}
      </Show>
      <Show when={showForm()}>
        <ConnectForm
          app={app()}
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

function Consequence(props: { app: string }) {
  return (
    <p class="m-0 text-ink-2">
      Doesn't modify {props.app} now. bridgerr will manage this account going forward.
    </p>
  );
}

function ConnectForm(props: {
  app: string;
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
    if (!id) found.id = "Account ID is required.";
    let state: Record<string, unknown> | undefined;
    if (stateText().trim()) {
      try {
        const parsed: unknown = JSON.parse(stateText());
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
          found.state = 'Must be a JSON object, e.g. {"user_id": 42}.';
        else state = parsed as Record<string, unknown>;
      } catch (err) {
        found.state = `Invalid JSON: ${err instanceof Error ? err.message : "parse error"}`;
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
        <FieldLabel class="field-label">Account ID</FieldLabel>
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
          ID used by the adapter (username, number, or UUID).
        </FieldDescription>
        <Show when={errors().id}>
          <FieldError class="field-error" match={true}>
            {errors().id}
          </FieldError>
        </Show>
      </Field>
      <Field invalid={!!errors().state}>
        <FieldLabel class="field-label">
          Adapter state (JSON) <span class="font-normal text-ink-3">optional</span>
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
          Only needed if required by the adapter.
        </FieldDescription>
        <Show when={errors().state}>
          <FieldError class="field-error" match={true}>
            {errors().state}
          </FieldError>
        </Show>
      </Field>
      <Consequence app={props.app} />
      <div class="flex flex-wrap gap-2">
        <Button
          type="submit"
          class="btn"
          data-variant="primary"
          disabled={props.submitting}
          focusableWhenDisabled
        >
          Connect
        </Button>
        <Show when={props.onBack}>
          {(back) => (
            <Button class="btn" disabled={props.submitting} focusableWhenDisabled onClick={() => back()()}>
              Use match
            </Button>
          )}
        </Show>
      </div>
    </form>
  );
}
