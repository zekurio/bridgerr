import { Button } from "@ui-sdk/solid/button";
import { createSignal, flush, For, Match, onSettled, Show, Switch, untrack } from "solid-js";
import { api, ApiError } from "../api/client";
import type { AdminLink, AdminService, AdminUser } from "../api/types";
import {
  type Account,
  accountName,
  appName,
  cause,
  ConnectAccount,
  createLinkOps,
  FixButton,
  fixes,
  isBareHold,
  type LinkOps,
  MiniTile,
  needsAttention,
  operations,
  OpFailure,
  OptionChanges,
  OptionValue,
  personName,
  whatHappened,
  whatToDo,
} from "../components/admin";
import { IconChevronDown, IconExternal } from "../components/icons";
import { notify } from "../components/toasts";
import {
  Empty,
  ErrorState,
  Loading,
  NotAuthorised,
  PageHeader,
  RelTime,
  StatusBadge,
} from "../components/ui";
import { rescueFocus } from "../lib/focus";
import { plural } from "../lib/format";
import { createQuery } from "../lib/query";
import { linkClick } from "../lib/router";
import { absoluteTime, dueTime } from "../lib/time";
import { createTitle } from "../lib/title";

export function AdminPerson(props: { sub: string; onChange: () => void }) {
  // Another person is another page: nothing of the last one may stay on screen.
  return (
    <Show when={props.sub} keyed>
      {(sub) => <Person sub={sub} onChange={() => props.onChange()} />}
    </Show>
  );
}

interface PersonData {
  user: AdminUser;
  services: AdminService[];
  /** Service ids, problems first. Fixed on load, so that solving one moves nothing. */
  order: string[];
}

/** The account the address points at: /admin/people/:sub?connect#gullwire */
function readTarget(): { service: string; connect: boolean } {
  let service = "";
  try {
    service = decodeURIComponent(window.location.hash.slice(1));
  } catch {
    /* a mangled address opens the page without a target */
  }
  return { service, connect: new URLSearchParams(window.location.search).has("connect") };
}

function Person(props: { sub: string; onChange: () => void }) {
  const target = readTarget();
  const query = createQuery(async (): Promise<PersonData> => {
    const [user, { services }] = await Promise.all([api.admin.user(props.sub), api.admin.services()]);
    const rank = (id: string) => {
      const link = user.links.find((l) => l.service_id === id);
      if (!link) return 3;
      return link.status === "error" ? 0 : link.status === "out_of_sync" ? 1 : 2;
    };
    const known = services.map((s) => s.id);
    const gone = user.links.map((l) => l.service_id).filter((id) => !known.includes(id));
    const order = [...known, ...gone]
      .filter((id) => rank(id) < 3 || user.eligible_services.includes(id))
      .sort((a, b) => rank(a) - rank(b));
    return { user, services, order };
  });
  createTitle(() => {
    const u = query.data()?.user;
    return u ? personName(u) : "People";
  });

  const setLink = (service: string, link: AdminLink | null) => {
    query.set((d) => ({
      ...d,
      user: {
        ...d.user,
        links: [...d.user.links.filter((l) => l.service_id !== service), ...(link ? [link] : [])],
      },
    }));
    props.onChange();
  };
  const ops = createLinkOps((key, link) => {
    const user = query.data()?.user;
    const service = key.slice(key.indexOf("\u0000") + 1);
    setLink(service, link);
    // With the last account the server forgets somebody the identity provider removed.
    if (!link && user?.deleted) void query.reload().then(rescueFocus);
    keepFocus(service);
  });

  const [checking, setChecking] = createSignal(false);
  let checkingNow = false; // plain: signal reads lag writes until flush
  const checkAll = async (who: string) => {
    if (checkingNow) return;
    checkingNow = true;
    setChecking(true);
    ops.forgetFailures();
    try {
      const user = await api.admin.reconcileUser(props.sub);
      query.set((d) => ({ ...d, user }));
      const left = user.links.filter(needsAttention).length;
      // The row of the account says what to do about it.
      const alone = user.links.filter((l) => l.message).map((l) => l.service_name);
      if (left === 0) notify.success(`Checked ${who}'s accounts`, "Nothing needs attention.");
      else
        notify.info(
          `Checked ${who}'s accounts`,
          `${plural(left, "account still needs", "accounts still need")} attention.` +
            (alone.length > 0
              ? ` bridgerr left ${alone.join(" and ")} alone, because the setup there didn't finish.`
              : ""),
        );
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      if (err instanceof ApiError && err.status === 404) {
        notify.info(`${who} is gone`, err.message);
        void query.reload().then(rescueFocus);
        return;
      }
      notify.error(err, `Couldn't check ${who}'s accounts`);
    } finally {
      checkingNow = false;
      setChecking(false);
      props.onChange();
    }
  };

  /** Whether checking everything can do anything: there is an account, or one to set up. */
  const checkable = (d: PersonData) =>
    d.user.links.some((l) => !isBareHold(l)) ||
    d.services.some(
      (s) =>
        s.provision === "auto" &&
        !s.load_error &&
        d.user.eligible_services.includes(s.id) &&
        !d.user.links.some((l) => l.service_id === s.id),
    );

  const failure = (status?: number) => {
    const st = query.state();
    if (st.status !== "error") return null;
    if (status !== undefined && !(st.error instanceof ApiError && st.error.status === status)) return null;
    return st;
  };

  return (
    <>
      <Show when={!failure(403)}>
        <p class="m-0 mb-4">
          <a class="link link-alone" href="/admin" onClick={linkClick}>
            All people
          </a>
        </p>
      </Show>
      <Switch>
        <Match when={query.state().status === "loading"}>
          <Loading label="Loading this person" rows={5} />
        </Match>
        <Match when={failure(403)}>
          <NotAuthorised />
        </Match>
        <Match when={failure(404)}>
          <PageHeader title="Nobody here" />
          <Empty title="bridgerr has no record of this person">
            <p class="m-0">
              Somebody the identity provider removed disappears from bridgerr together with their last
              account. What happened to them is still in the audit log.
            </p>
            <div class="mt-4">
              <AuditLink sub={props.sub} />
            </div>
          </Empty>
        </Match>
        <Match when={failure()}>
          {(s) => (
            <>
              <PageHeader title="Person" />
              <ErrorState title="Couldn't load this person" error={s().error} onRetry={query.reload} />
            </>
          )}
        </Match>
        <Match when={query.data()}>
          {(d) => {
            const user = () => d().user;
            const who = () => personName(user());
            return (
              <>
                <PageHeader
                  title={who()}
                  aside={
                    <div class="person-actions grid gap-2 sm:justify-items-end">
                      <div class="flex flex-wrap gap-2">
                        <AuditLink sub={props.sub} />
                        <Button
                          class="btn"
                          disabled={checking() || !checkable(d())}
                          focusableWhenDisabled
                          aria-describedby={checkable(d()) ? undefined : "check-why"}
                          onClick={() => void checkAll(who())}
                        >
                          Check everything now
                        </Button>
                      </div>
                      <Show when={!checkable(d())}>
                        <span id="check-why" class="text-ink-2">
                          There is no account to check.
                        </span>
                      </Show>
                    </div>
                  }
                >
                  <span class="wrap-anywhere">
                    {user().username}
                    <Show when={user().email}>, {user().email}</Show>
                    <Show when={unverifiedEmail(user())}> (not verified)</Show>
                  </span>
                  ,{" "}
                  <Show when={user().last_login_at} fallback="never signed in">
                    {(at) => (
                      <>
                        signed in <RelTime iso={at()} />
                      </>
                    )}
                  </Show>
                </PageHeader>
                <p class="sr-only" role="status">
                  {checking() ? `Checking ${who()}'s accounts` : ops.running()}
                </p>
                <Show when={user().deleted || !user().active}>
                  <p class="callout mt-0 mb-4" data-tone="warn">
                    <Show
                      when={user().deleted}
                      fallback="The identity provider has deactivated this person. They have no access to any service until it activates them again."
                    >
                      The identity provider has removed this person. bridgerr keeps the record until
                      their last account is deleted or disconnected.
                    </Show>
                  </p>
                </Show>
                <div class="bare person-page">
                  <section class="sheet person-part" aria-labelledby="accounts-h">
                    <h2 id="accounts-h">Accounts</h2>
                    <Show
                      when={d().order.length > 0}
                      fallback={
                        <p class="m-0 mt-2 text-ink-2">
                          {who()} has no accounts and no access to any service.
                        </p>
                      }
                    >
                      <ul class="accounts">
                        <For each={d().order}>
                          {(id) => (
                            <AccountRow
                              id={id}
                              user={user()}
                              service={d().services.find((s) => s.id === id)}
                              link={user().links.find((l) => l.service_id === id)}
                              targeted={target.service === id}
                              connect={target.service === id && target.connect}
                              ops={ops}
                              onConnected={(link) => {
                                setLink(id, link);
                                keepFocus(id);
                              }}
                            />
                          )}
                        </For>
                      </ul>
                    </Show>
                  </section>
                  <AboutPerson user={user()} services={d().services} />
                </div>
              </>
            );
          }}
        </Match>
      </Switch>
    </>
  );
}

/** The address, if the identity provider gives one without vouching for it. */
const unverifiedEmail = (u: AdminUser) => (u.email && u.email_verified === false ? u.email : null);

const headingId = (service: string) => `account-${service}`;

/** An operation can remove the button that started it. Keep the keyboard at the account. */
function keepFocus(service: string): void {
  flush();
  if (document.activeElement === document.body)
    document.getElementById(headingId(service))?.focus({ preventScroll: true });
}

function AuditLink(props: { sub: string }) {
  return (
    <a class="btn" href={`/admin/audit?user=${encodeURIComponent(props.sub)}`} onClick={linkClick}>
      Their audit log
    </a>
  );
}

// ---- Beside the accounts -----------------------------------------------------

/** Where access comes from, what is closed, and who this is to the identity provider. */
function AboutPerson(props: { user: AdminUser; services: AdminService[] }) {
  const u = () => props.user;
  // Without an active person the groups make no difference, and the page says so at the top.
  const closed = () =>
    u().active && !u().deleted
      ? props.services.filter(
          (s) => !u().eligible_services.includes(s.id) && !u().links.some((l) => l.service_id === s.id),
        )
      : [];
  return (
    <div class="sheet person-part about">
      <section aria-labelledby="groups-h">
        <h2 id="groups-h">Groups</h2>
        <Show when={u().groups.length > 0} fallback={<p class="m-0 text-ink-2">None</p>}>
          <Chips of={u().groups} />
        </Show>
      </section>
      <Show when={closed().length > 0}>
        <section aria-labelledby="closed-h">
          <h2 id="closed-h">No access</h2>
          <dl class="m-0 grid gap-2">
            <For each={closed()} keyed={(s) => s.id}>
              {(s) => (
                <div>
                  <dt>{s().name}</dt>
                  <dd class="m-0 flex flex-wrap items-baseline gap-1.5 text-ink-2">
                    needs {s().access_groups.length > 1 ? "one of" : ""}
                    <For each={s().access_groups}>{(g) => <span class="chip">{g}</span>}</For>
                  </dd>
                </div>
              )}
            </For>
          </dl>
        </section>
      </Show>
      <section aria-labelledby="record-h">
        <h2 id="record-h">Record</h2>
        <p class="m-0 text-ink-2">
          {u().source === "scim" ? "Kept up to date through SCIM" : "Taken from their last sign-in"}, changed{" "}
          <RelTime iso={u().updated_at} />.
        </p>
        <p class="m-0 mt-1 text-ink-2">
          Subject <code class="text-ink wrap-anywhere">{u().sub}</code>
        </p>
      </section>
    </div>
  );
}

function Chips(props: { of: string[] }) {
  return (
    <ul class="m-0 flex list-none flex-wrap gap-1.5 p-0">
      <For each={props.of}>{(g) => <li class="chip">{g}</li>}</For>
    </ul>
  );
}

// ---- Accounts ----------------------------------------------------------------

/**
 * One app: a line that opens. What is wrong and how to fix it stand below the line
 * without opening it.
 */
function AccountRow(props: {
  id: string;
  user: AdminUser;
  service: AdminService | undefined;
  link: AdminLink | undefined;
  targeted: boolean;
  connect: boolean;
  ops: LinkOps;
  onConnected: (link: AdminLink) => void;
}) {
  const who = () => personName(props.user);
  const app = () => props.service?.name ?? props.id;
  const account = (): Account | null =>
    props.link ? { link: props.link, who: who(), service: props.service } : null;
  const trouble = () => {
    const a = account();
    // A failed resume leaves the account suspended, with an error.
    return a && (needsAttention(a.link) || a.link.last_error) ? a : null;
  };

  // The account the address points at is open, unless the part to act on is in view anyway.
  const [open, setOpen] = createSignal(untrack(() => props.targeted && !trouble()));

  onSettled(() => {
    if (!props.targeted) return;
    const line = document.getElementById(headingId(props.id));
    line?.scrollIntoView({ block: "start" });
    line?.focus({ preventScroll: true });
  });

  return (
    <li class="account" aria-busy={props.link && props.ops.busy(props.link) ? "true" : undefined}>
      <h3>
        <button
          type="button"
          class="account-line"
          id={headingId(props.id)}
          aria-expanded={open() ? "true" : "false"}
          aria-controls={`details-${props.id}`}
          onClick={() => setOpen(!open())}
        >
          <MiniTile
            icon={props.service?.icon ?? null}
            name={app()}
            status={props.link?.status ?? "unlinked"}
            broken={!!props.service?.load_error}
          />
          <span class="account-name">{app()}</span>
          <span class="account-state">
            <StatusBadge status={props.link?.status ?? "unlinked"} held={props.link?.held} />
            <Show when={props.link && !props.link.has_access && props.link.status === "active"}>
              <span>without access</span>
            </Show>
            <Show when={props.link && accountName(props.link)}>
              {(name) => (
                <span class="wrap-anywhere">
                  as <span class="text-ink">{name()}</span>
                </span>
              )}
            </Show>
            <Show when={props.service?.load_error}>
              <span>adapter doesn't load</span>
            </Show>
          </span>
          <IconChevronDown class="account-chevron" />
        </button>
      </h3>
      <Show when={trouble()}>
        {(a) => (
          <Trouble
            account={a()}
            user={props.user}
            connect={props.connect}
            ops={props.ops}
            onConnected={props.onConnected}
          />
        )}
      </Show>
      <Show when={props.link && props.ops.failure(props.link)}>
        {(f) => (
          <div class="account-body">
            <OpFailure failure={f()} known={trouble() ? cause(trouble()!) : ""} />
          </div>
        )}
      </Show>
      <div id={`details-${props.id}`} hidden={!open()}>
        <Show when={open()}>
          <div class="account-body">
            <Show
              when={account()}
              fallback={
                <NoAccount
                  user={props.user}
                  who={who()}
                  service={props.service}
                  onConnected={props.onConnected}
                />
              }
            >
              {(a) => <Details account={a()} ops={props.ops} fixed={trouble() ? fixes(a()) : []} />}
            </Show>
          </div>
        </Show>
      </div>
    </li>
  );
}

/** What didn't happen, why, and the buttons that fix it. */
function Trouble(props: {
  account: Account;
  user: AdminUser;
  connect: boolean;
  ops: LinkOps;
  onConnected: (link: AdminLink) => void;
}) {
  const a = () => props.account;
  const l = () => a().link;
  const headline = () => {
    if (l().status === "suspended") return `${a().who} has access again, but the account couldn't be resumed`;
    const what = whatHappened(a());
    return `${what.possessive ? "The" : a().who} ${what.text}`;
  };
  const why = () => [cause(a()), whatToDo(a())].filter(Boolean).join(" ");
  const ways = () => (l().status === "suspended" ? (["resume"] as const) : fixes(a()));
  const [asked, setAsked] = createSignal<boolean | null>(null);
  const connecting = () => asked() ?? props.connect;
  const connectTo = () =>
    connecting() && !l().external_id && a().service && !a().service!.load_error ? a().service : undefined;
  return (
    <div class="account-body">
      <div class="grid gap-1">
        <p class="m-0 max-w-[65ch] font-semibold">{headline()}</p>
        <Show when={l().external_id}>
          <OptionChanges diff={l().options_diff} />
        </Show>
        <Show when={why()}>
          <p class="m-0 line-clamp-6 max-[20rem]:line-clamp-none max-w-[65ch] whitespace-pre-line text-ink-2 wrap-anywhere">{why()}</p>
        </Show>
      </div>
      <div class="flex flex-wrap gap-2">
        <For each={ways()}>
          {(fix, i) => (
            <FixButton
              account={a()}
              fix={fix}
              ops={props.ops}
              primary={i() === 0 && !connectTo()}
              connect={{ open: connecting(), toggle: () => setAsked(!connecting()) }}
            />
          )}
        </For>
      </div>
      <Show when={connectTo()}>
        {(s) => (
          <ConnectAccount
            sub={props.user.sub}
            who={a().who}
            unverifiedEmail={unverifiedEmail(props.user)}
            service={s()}
            onConnected={props.onConnected}
          />
        )}
      </Show>
    </div>
  );
}

/** Access, but no account yet. */
function NoAccount(props: {
  user: AdminUser;
  who: string;
  service: AdminService | undefined;
  onConnected: (link: AdminLink) => void;
}) {
  return (
    <Show when={props.service}>
      {(s) => (
        <Show when={!s().load_error} fallback={<BrokenAdapter service={s()} />}>
          <p class="m-0 max-w-[65ch] text-ink-2">
            {s().provision === "auto"
              ? "bridgerr sets this account up at the next check."
              : `${props.who} has access and can set the account up on their own page.`}
          </p>
          <ConnectAccount
            sub={props.user.sub}
            who={props.who}
            unverifiedEmail={unverifiedEmail(props.user)}
            service={s()}
            onConnected={props.onConnected}
          />
        </Show>
      )}
    </Show>
  );
}

function BrokenAdapter(props: { service: AdminService }) {
  return (
    <p class="m-0 max-w-[65ch]">
      The adapter doesn't load, so bridgerr can't do anything in {props.service.name}.{" "}
      <a class="link" href={`/admin/services/${encodeURIComponent(props.service.id)}`} onClick={linkClick}>
        See the service
      </a>
    </p>
  );
}

/** Why a working or suspended account is in its state, as far as the state alone doesn't say it. */
function reason(a: Account): string {
  const { link: l, who, service } = a;
  if (needsAttention(l)) return "";
  if (isBareHold(l)) return `There is no account, and an administrator's hold keeps ${who} from setting one up.`;
  if (!service) return `${appName(a)} is no longer in the configuration, so bridgerr can only forget the account.`;
  if (l.status === "suspended") {
    if (l.delete_at)
      return `${who} has no access. The account will be deleted ${dueTime(l.delete_at)}, unless they regain it before.${
        l.held ? " An administrator's hold keeps them out in any case." : ""
      }`;
    if (l.held)
      return l.has_access
        ? "It stays suspended until an administrator resumes it."
        : `It stays suspended until an administrator resumes it. ${who} also has no access.`;
    return l.has_access ? "" : `${who} has no access. The account comes back when they regain it.`;
  }
  if (l.has_access) return "";
  return service.on_revoke === "ignore"
    ? `${who} has no access, but ${service.name} is configured to leave accounts alone, so this one still works.`
    : "";
}

const host = (url: string) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

/** Everything else about one account, and everything else you can do with it. */
function Details(props: { account: Account; ops: LinkOps; fixed: string[] }) {
  const a = () => props.account;
  const l = () => a().link;
  const id = () => l().service_id;
  // The buttons next to the problem are not repeated.
  const more = () => operations(a()).filter((o) => !props.fixed.includes(o.op));
  const possible = () => more().filter((o) => !o.blocked);
  const impossible = () => [...new Set(more().filter((o) => o.blocked).map((o) => o.effect))];
  const url = () => (props.fixed.includes("open") || isBareHold(l()) ? null : a().service?.url);
  return (
    <>
      <Show when={!needsAttention(l()) && a().service?.load_error ? a().service : undefined}>
        {(s) => <BrokenAdapter service={s()} />}
      </Show>
      <Show when={reason(a())}>
        <p class="m-0 max-w-[65ch]">{reason(a())}</p>
      </Show>
      <Show when={url() || possible().length > 0 || impossible().length > 0}>
        <div>
          <ul class="ops">
            <Show when={url()}>
              {(href) => (
                <li>
                  <a class="btn" data-size="row" href={href()} target="_blank" rel="noopener noreferrer">
                    <span>
                      Open {appName(a())}
                      <span class="sr-only"> in a new tab</span>{" "}
                      <IconExternal class="inline align-[-0.2em]" />
                    </span>
                    <small>{host(href())}</small>
                  </a>
                </li>
              )}
            </Show>
            <For each={possible()} keyed={(o) => o.op}>
              {(o) => (
                <li>
                  <Button
                    class="btn"
                    data-size="row"
                    data-variant={o().danger ? "danger-outline" : undefined}
                    disabled={props.ops.busy(l())}
                    focusableWhenDisabled
                    aria-describedby={`effect-${id()}-${o().op}`}
                    onClick={() => void props.ops.run(a(), o().op)}
                  >
                    <span>
                      {o().label}
                      <span class="sr-only">
                        {" "}
                        for {a().who} in {appName(a())}
                      </span>
                    </span>
                    <small aria-hidden="true" id={`effect-${id()}-${o().op}`}>
                      {o().effect}
                    </small>
                  </Button>
                </li>
              )}
            </For>
          </ul>
          <Show when={impossible().length > 0}>
            <ul class="m-0 mt-3 list-none p-0 text-ink-2">
              <For each={impossible()}>{(why) => <li>{why}</li>}</For>
            </ul>
          </Show>
        </div>
      </Show>

      <dl class="kv">
        <dt>Account id</dt>
        <dd>
          <Show when={l().external_id} fallback={<span class="text-ink-2">None yet</span>}>
            <code>{l().external_id}</code>
          </Show>
        </dd>
        <dt>Last checked</dt>
        <dd>
          <RelTime iso={l().last_synced_at} />
        </dd>
        <dt>In bridgerr since</dt>
        <dd>{absoluteTime(l().created_at)}</dd>
        <For each={l().info} keyed={(i) => i.label}>
          {(i) => (
            <>
              <dt>{i().label}</dt>
              <dd>{i().value}</dd>
            </>
          )}
        </For>
      </dl>

      {/* For the other two, bridgerr itself found out. */}
      <Show when={l().error_kind !== "missing" && l().status !== "out_of_sync" && l().last_error}>
        <div>
          <h4 class="m-0 font-semibold">What the adapter reported</h4>
          <pre class="callout mt-2 mb-0 max-h-48 overflow-auto whitespace-pre-wrap wrap-anywhere" tabindex={0}>
            {l().last_error}
          </pre>
        </div>
      </Show>

      <Options link={l()} app={appName(a())} />

      <Show when={Object.keys(l().state).length > 0}>
        <div>
          <h4 class="m-0 font-semibold">Adapter state</h4>
          <pre class="callout mt-2 mb-0 max-h-64 overflow-auto whitespace-pre-wrap wrap-anywhere" tabindex={0}>
            {JSON.stringify(l().state, null, 2)}
          </pre>
        </div>
      </Show>
    </>
  );
}

/** Applied next to wanted options. When nothing is waiting they are the same, so one column does. */
function Options(props: { link: AdminLink; app: string }) {
  const applied = () => props.link.last_options;
  const wanted = () => props.link.desired_options;
  const keys = () => [...new Set([...Object.keys(applied() ?? {}), ...Object.keys(wanted() ?? {})])];
  const differs = (key: string) => props.link.options_diff.some((d) => d.key === key);
  return (
    <Show when={keys().length > 0}>
      <div>
        <h4 class="m-0 font-semibold">Options</h4>
        <p class="m-0 text-ink-2">
          {!applied()
            ? "What the account is set to when the setup works."
            : wanted()
              ? "What the account was last set to, and what the identity provider wants now."
              : "What the account was last set to. The identity provider wants the same."}
        </p>
        <div class="relative mt-2 overflow-x-auto" tabindex={0} role="region" aria-label={`Options in ${props.app}`}>
          <table class="w-full border-collapse">
            <thead>
              <tr>
                <th scope="col" class="py-1.5 pe-4 text-start">
                  Option
                </th>
                <Show when={applied()}>
                  <th scope="col" class="py-1.5 pe-4 text-start">
                    Applied
                  </th>
                </Show>
                <Show when={wanted()}>
                  <th scope="col" class="py-1.5 text-start">
                    Wanted
                  </th>
                </Show>
              </tr>
            </thead>
            <tbody>
              <For each={keys()}>
                {(key) => (
                  <tr class="border-t border-line align-top">
                    <th scope="row" class="py-1.5 pe-4 text-start font-normal text-ink-2">
                      {key}
                    </th>
                    <Show when={applied()}>
                      {(was) => (
                        <td class="min-w-32 py-1.5 pe-4">
                          <OptionValue value={was()[key]} />
                        </td>
                      )}
                    </Show>
                    <Show when={wanted()}>
                      {(w) => (
                        <td class="min-w-32 py-1.5">
                          <Show when={applied() && differs(key)} fallback={<OptionValue value={w()[key]} />}>
                            <strong>
                              <OptionValue value={w()[key]} />
                              <span class="sr-only">, changed</span>
                            </strong>
                          </Show>
                        </td>
                      )}
                    </Show>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </div>
      </div>
    </Show>
  );
}
