import { Button } from "@ui-sdk/solid/button";
import { Input } from "@ui-sdk/solid/input";
import {
  SegmentedControl,
  SegmentedControlIndicator,
  SegmentedControlItem,
} from "@ui-sdk/solid/segmented-control";
import {
  createTooltipController,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@ui-sdk/solid/tooltip";
import { createEffect, createMemo, createSignal, flush, For, Match, onSettled, Show, Switch } from "solid-js";
import { api, ApiError } from "../api/client";
import type { AdminLink, AdminOverview, AdminService, AdminUser, AdminUserFilter, LinkStatus } from "../api/types";
import {
  type Account,
  appName,
  cause,
  createLinkOps,
  type Fix,
  FixButton,
  fixes,
  Initials,
  linkKey,
  type LinkOps,
  MiniTile,
  needsAttention,
  OpFailure,
  OptionChanges,
  personHref,
  personName,
  type ProblemKind,
  problemKind,
  whatHappened,
  whatToDo,
} from "../components/admin";
import { IconSearch } from "../components/icons";
import {
  Empty,
  ErrorState,
  Loading,
  NotAuthorised,
  PageHeader,
  RelTime,
  SectionTitle,
  stateLabel,
} from "../components/ui";
import { plural } from "../lib/format";
import { createQuery } from "../lib/query";
import { linkClick, location, navigate } from "../lib/router";
import { dueTime } from "../lib/time";
import { createTitle } from "../lib/title";

type Filter = "all" | AdminUserFilter;

/** The view is in the address, so that it can be shared: /admin?q=tess&show=attention */
function readView(search: string): { q: string; show: Filter } {
  const sp = new URLSearchParams(search);
  const show = sp.get("show");
  return {
    q: sp.get("q") ?? "",
    show: show === "attention" || show === "inactive" ? show : "all",
  };
}

const isActive = (u: AdminUser) => u.active && !u.deleted;

/** The same fields the server searches, and account ids: "whose account is 1042?" */
function matches(u: AdminUser, needle: string): boolean {
  if (!needle) return true;
  return [u.name, u.username, u.email, u.sub, ...u.links.map((l) => l.external_id)].some((v) =>
    v.toLowerCase().includes(needle),
  );
}

export function AdminPeople(props: { onChange: () => void }) {
  createTitle(() => "People");

  // Everybody at once: bridgerr serves a household or a club, and one list means that
  // the problems, the grid and the search can never disagree.
  const query = createQuery(async () => {
    const [users, services, overview] = await Promise.all([
      api.admin.users(),
      api.admin.services(),
      api.admin.overview(),
    ]);
    return { users: users.users, services: services.services, overview };
  });

  const start = readView(window.location.search);
  const [q, setQ] = createSignal(start.q);
  const [show, setShow] = createSignal<Filter>(start.show);
  // Plain copy: signal reads lag writes until the next flush.
  const view = { ...start };
  let written = window.location.search;
  let timer: ReturnType<typeof setTimeout> | undefined;
  onSettled(() => () => clearTimeout(timer));

  const writeView = () => {
    clearTimeout(timer);
    const sp = new URLSearchParams();
    if (view.q.trim()) sp.set("q", view.q.trim());
    if (view.show !== "all") sp.set("show", view.show);
    const s = sp.toString();
    written = s ? `?${s}` : "";
    navigate(`/admin${written}`, { replace: true });
  };
  const search = (v: string) => {
    view.q = v;
    setQ(v);
    clearTimeout(timer);
    timer = setTimeout(writeView, 300);
  };
  const filter = (v: Filter) => {
    view.show = v;
    setShow(v);
    writeView();
  };
  // Somebody else changed the address: the People link, or back and forward.
  createEffect(
    () => location().search,
    (s) => {
      if (s === written) return;
      written = s;
      Object.assign(view, readView(s));
      setQ(view.q);
      setShow(view.show);
    },
  );

  let problemsSection: HTMLElement | undefined;
  let searchField: HTMLInputElement | undefined;
  const problemRows = () => [
    ...((problemsSection?.isConnected ? problemsSection : undefined)?.querySelectorAll<HTMLElement>("[data-account]") ??
      []),
  ];
  const ops = createLinkOps((key, link) => {
    const isIt = (row: HTMLElement) => row.dataset.account === key;
    const was = Math.max(0, problemRows().findIndex(isIt));
    query.set((d) => ({
      ...d,
      users: d.users
        .map((u) => ({
          ...u,
          links: u.links
            .map((l) => (linkKey(l) === key ? link : l))
            .filter((l): l is AdminLink => l !== null),
        }))
        // The server drops people the identity provider removed with their last account.
        .filter((u) => !u.deleted || u.links.length > 0),
    }));
    props.onChange();
    // A solved problem takes its button away. Go on at the next one, or at the title,
    // which then says that nothing is left.
    flush();
    if (document.activeElement !== document.body) return;
    const rows = problemRows();
    const next = rows.find(isIt) ?? rows[Math.min(was, rows.length - 1)];
    if (next) next.focus();
    else focusTitle();
  });

  const [refreshed, setRefreshed] = createSignal(false);
  let refreshedTimer: ReturnType<typeof setTimeout> | undefined;
  onSettled(() => () => clearTimeout(refreshedTimer));
  const refresh = async () => {
    clearTimeout(refreshedTimer);
    setRefreshed(false);
    ops.forgetFailures();
    props.onChange();
    await query.reload();
    flush();
    if (query.state().status !== "ok") return;
    setRefreshed(true);
    refreshedTimer = setTimeout(() => setRefreshed(false), 3000);
  };

  const needle = createMemo(() => q().trim().toLowerCase());
  const found = createMemo(() => (query.data()?.users ?? []).filter((u) => matches(u, needle())));
  const problems = createMemo(() => groupProblems(found(), query.data()?.services ?? []));
  /** Everybody's, whatever the search leaves on the page. */
  const affected = () =>
    (query.data()?.users ?? []).reduce((n, u) => n + u.links.filter(needsAttention).length, 0);
  const title = () => {
    if (affected() === 0) return "People";
    return affected() === 1 ? "1 account needs you" : `${affected()} accounts need you`;
  };
  const listed = createMemo(() =>
    found().filter((u) => {
      if (show() === "attention") return u.links.some(needsAttention);
      return show() === "all" || !isActive(u);
    }),
  );
  const columns = createMemo(() => gridColumns(query.data()));
  /** Accounts that wait to be deleted, the next one first. */
  const leaving = createMemo(() =>
    (query.data()?.users ?? [])
      .flatMap((u) => u.links.filter((l) => l.delete_at).map((link) => ({ who: personName(u), link })))
      .sort((a, b) => Date.parse(a.link.delete_at!) - Date.parse(b.link.delete_at!)),
  );

  const failure = () => {
    const st = query.state();
    return st.status === "error" ? st : null;
  };
  const forbidden = () => {
    const err = failure()?.error;
    return err instanceof ApiError && err.status === 403;
  };
  const refreshing = () => {
    const st = query.state();
    return st.status === "ok" && st.refreshing;
  };

  return (
    <Show when={!forbidden()} fallback={<NotAuthorised />}>
      <PageHeader
        title={title()}
        aside={
          <>
            <label class="relative min-w-0 flex-1 basis-56 sm:w-72 sm:flex-none">
              <span class="sr-only">Search people</span>
              <IconSearch class="pointer-events-none absolute start-2.5 top-1/2 size-4 -translate-y-1/2 text-ink-3" />
              <Input
                ref={(el: HTMLInputElement) => (searchField = el)}
                type="search"
                class="field-input people-search ps-8"
                placeholder="Name, email or account id"
                value={q()}
                onValueChange={search}
              />
            </label>
            <Button
              class="btn"
              disabled={refreshing() || query.state().status === "loading"}
              focusableWhenDisabled
              onClick={() => void refresh()}
            >
              {refreshing() ? "Refreshing" : refreshed() ? "Refreshed" : "Refresh"}
            </Button>
          </>
        }
      >
        <Show when={query.data()} fallback="Who has an account where, and what needs you.">
          {(d) => <Facts overview={d().overview} users={d().users} calm={affected() === 0} />}
        </Show>
      </PageHeader>
      <p class="sr-only" role="status">
        {ops.running() || (refreshed() ? `Refreshed. ${affected() === 0 ? "Nothing needs you" : title()}.` : "")}
      </p>

      <Switch>
        <Match when={query.state().status === "loading"}>
          <Loading label="Loading people" rows={6} />
        </Match>
        <Match when={failure()}>
          {(s) => (
            <ErrorState title="Couldn't load people" error={s().error} onRetry={query.reload} />
          )}
        </Match>
        <Match when={query.data()?.users.length === 0}>
          <Empty title="Nobody yet">
            <Show
              when={query.data()?.overview.scim_enabled}
              fallback="People appear here after they sign in for the first time."
            >
              People appear here after they sign in for the first time, or as soon as the identity
              provider sends them through SCIM.
            </Show>
          </Empty>
        </Match>
        <Match when={query.data()}>
          <Leaving accounts={leaving()} signIn={query.data()!.overview.groups_at_sign_in} />
          <Show when={problems().length > 0}>
            <section
              class="relative"
              aria-labelledby="problems-h"
              ref={(el) => (problemsSection = el)}
            >
              {/* The page's title says it already for everybody who can see it. */}
              <h2 id="problems-h" class="sr-only">
                What needs you
              </h2>
              <ul class="problems">
                <For each={problems()} keyed={(p) => p.service}>
                  {(p) => <AppProblems app={p()} ops={ops} />}
                </For>
              </ul>
            </section>
          </Show>

          <section aria-labelledby="grid-h">
            <SectionTitle
              id="grid-h"
              aside={
                <SegmentedControl
                  class="segmented people-filter"
                  value={show()}
                  aria-label="Which people to show"
                  onValueChange={(v) => filter((v ?? "all") as Filter)}
                >
                  <SegmentedControlIndicator class="segmented-indicator" />
                  <SegmentedControlItem value="all" class="segmented-item">
                    All
                  </SegmentedControlItem>
                  <SegmentedControlItem value="attention" class="segmented-item">
                    Needs you
                  </SegmentedControlItem>
                  <SegmentedControlItem value="inactive" class="segmented-item">
                    Inactive
                  </SegmentedControlItem>
                </SegmentedControl>
              }
            >
              Who has what
            </SectionTitle>
            <p class="sr-only" role="status">
              {plural(listed().length, "person", "people")} shown
            </p>
            <Show
              when={listed().length > 0}
              fallback={
                <Empty
                  title={
                    needle()
                      ? `Nobody matches "${q().trim()}"`
                      : show() === "inactive"
                        ? "Everybody is active"
                        : "Nobody has an account that needs you"
                  }
                >
                  <Show when={needle()}>
                    <Button
                      class="btn mt-2"
                      onClick={() => {
                        view.show = "all";
                        setShow("all");
                        search("");
                        searchField?.focus();
                      }}
                    >
                      Show everybody
                    </Button>
                  </Show>
                </Empty>
              }
            >
              <PeopleGrid users={listed()} columns={columns()} />
            </Show>
          </section>
        </Match>
      </Switch>
    </Show>
  );
}

/** The title changes with what is left to do, so it is a place to go when nothing is. */
function focusTitle(): void {
  const title = document.querySelector<HTMLElement>("#main h1");
  if (!title) return;
  title.tabIndex = -1;
  title.focus();
}

/** How many people there are, and how fresh all of this is. */
function Facts(props: { overview: AdminOverview; users: AdminUser[]; calm: boolean }) {
  const inactive = () => props.users.filter((u) => !isActive(u)).length;
  const due = () => {
    const next = props.overview.next_sweep_at;
    return next !== null && next !== undefined && Date.parse(next) - Date.now() > 45_000 ? next : null;
  };
  return (
    <>
      <Show when={props.calm && props.users.length > 0}>Nothing needs you. </Show>
      {plural(props.users.length, "person", "people")}
      <Show when={inactive() > 0}>, {inactive()} of them inactive</Show>.{" "}
      <Show
        when={props.overview.scim_enabled}
        fallback="SCIM is off, so changes arrive when people sign in. "
      >
        <Show when={props.overview.last_scim_push_at} fallback="SCIM is on, but nothing has arrived yet. ">
          Last SCIM push <RelTime iso={props.overview.last_scim_push_at} />.{" "}
        </Show>
      </Show>
      <Show when={props.overview.last_sweep_at}>
        {(at) => (
          <>
            Everybody was last checked <RelTime iso={at()} />
            <Show when={due()}>
              {(next) => (
                <>
                  , next time <RelTime iso={next()} />
                </>
              )}
            </Show>
            .
          </>
        )}
      </Show>
    </>
  );
}

/** What is about to be lost, while there is time to prevent it. */
function Leaving(props: { accounts: { who: string; link: AdminLink }[]; signIn: boolean }) {
  const n = () => props.accounts.length;
  const first = () => props.accounts[0]!;
  const Whose = (own: { who: string; link: AdminLink }) => (
    <a class="link" href={personHref(own.link.user_sub, own.link.service_id)} onClick={linkClick}>
      {own.who} in {own.link.service_name}
    </a>
  );
  return (
    <Show when={n() > 0}>
      <section class="callout leaving" data-tone="warn" aria-label="Accounts that will be deleted">
        <Show
          when={n() > 1}
          fallback={
            <p class="m-0 max-w-[75ch]">
              <Whose {...first()} /> has no access any more, so the account will be deleted {dueTime(first().link.delete_at!)}.{" "}
              {props.signIn
                ? "To keep it, give them access again and ask them to sign in here before that day."
                : "Give them access again to keep it."}
            </p>
          }
        >
          <p class="m-0 max-w-[75ch]">
            <strong>{n()} accounts will be deleted</strong>, because the people have no access any more. If that surprises you, look
            for a group that was renamed.{" "}
            {props.signIn
              ? "To keep the accounts, give the people access again and ask them to sign in here before that day."
              : "Give them access again to keep the accounts."}
          </p>
          <ul>
            <For each={props.accounts.slice(0, SHOWN)}>
              {(a) => (
                <li>
                  <Whose {...a} /> {dueTime(a.link.delete_at!)}
                </li>
              )}
            </For>
            <Show when={n() > SHOWN}>
              <li>and {n() - SHOWN} more</li>
            </Show>
          </ul>
        </Show>
      </section>
    </Show>
  );
}

// ---- Problems ----------------------------------------------------------------

/** Accounts with the same cause. A database that is down is one problem, not thirty. */
interface Trouble {
  cause: string;
  kind: ProblemKind;
  accounts: Account[];
}

/** Everything that is wrong in one app. */
interface AppTrouble {
  service: string;
  troubles: Trouble[];
}

// Somebody who should be locked out and isn't comes before anything that is only broken.
const URGENCY: ProblemKind[] = [
  "access",
  "unfinished",
  "setup",
  "change",
  "missing",
  "mapping",
  "other",
  "unconfigured",
  "manual",
];
const byUrgency = (a: Trouble, b: Trouble) => URGENCY.indexOf(a.kind) - URGENCY.indexOf(b.kind);

function groupProblems(users: AdminUser[], services: AdminService[]): AppTrouble[] {
  const apps = new Map<string, Map<string, Trouble>>();
  for (const u of users) {
    for (const link of u.links) {
      if (!needsAttention(link)) continue;
      const account: Account = {
        link,
        who: personName(u),
        service: services.find((s) => s.id === link.service_id),
      };
      const kind = problemKind(account);
      // Setting up and changing fail for the same reason when the app is down.
      const why = cause(account);
      const troubles = apps.get(link.service_id) ?? new Map<string, Trouble>();
      apps.set(link.service_id, troubles);
      const known = troubles.get(why || kind);
      if (!known) troubles.set(why || kind, { cause: why, kind, accounts: [account] });
      else {
        known.accounts.push(account);
        if (URGENCY.indexOf(kind) < URGENCY.indexOf(known.kind)) known.kind = kind;
      }
    }
  }
  return [...apps]
    .map(([service, troubles]) => ({ service, troubles: [...troubles.values()].sort(byUrgency) }))
    .sort((a, b) => byUrgency(a.troubles[0]!, b.troubles[0]!));
}

function AppProblems(props: { app: AppTrouble; ops: LinkOps }) {
  const first = () => props.app.troubles[0]!.accounts[0]!;
  const status = (): LinkStatus =>
    props.app.troubles.some((t) => t.accounts.some((a) => a.link.status === "error")) ? "error" : "out_of_sync";
  return (
    <li class="problem">
      <div class="flex items-center gap-3 self-start">
        <MiniTile
          icon={first().service?.icon ?? null}
          name={appName(first())}
          status={status()}
          broken={!!first().service?.load_error}
        />
        <h3 class="min-w-0 wrap-anywhere">{appName(first())}</h3>
      </div>
      <div class="problem-parts">
        <For each={props.app.troubles} keyed={(t) => t.cause || t.kind}>
          {(t) => <TroubleRow trouble={t()} ops={props.ops} />}
        </For>
      </div>
    </li>
  );
}

/** Enough to act on; one broken app must not push the grid off the page. */
const SHOWN = 5;

function TroubleRow(props: { trouble: Trouble; ops: LinkOps }) {
  const [all, setAll] = createSignal(false);
  const accounts = () => props.trouble.accounts;
  const first = () => accounts()[0]!;
  const visible = () => (all() ? accounts() : accounts().slice(0, SHOWN));
  const hidden = () => accounts().length - visible().length;
  // One button for everybody where one thing helps everybody.
  const shared = (): Fix | null => {
    const [fix] = fixes(first());
    return accounts().length > 1 &&
      (fix === "retry" || fix === "service" || fix === "open") &&
      accounts().every((a) => fixes(a)[0] === fix)
      ? fix
      : null;
  };
  let part: HTMLDivElement | undefined;
  const showAll = () => {
    setAll(true);
    flush();
    // The button is gone. Go on at the first person it has brought.
    part?.querySelectorAll<HTMLElement>("[data-account]")[SHOWN]?.focus();
  };
  const Why = () => {
    const why = () => [...new Set([props.trouble.cause, ...accounts().map(whatToDo)])].filter(Boolean).join(" ");
    return (
      <Show when={why()}>
        <p class="m-0 line-clamp-4 max-[20rem]:line-clamp-none max-w-[65ch] whitespace-pre-line text-ink-2 wrap-anywhere">{why()}</p>
      </Show>
    );
  };
  // The same failure for several people is said once.
  const failures = () => {
    const all = accounts()
      .map((a) => props.ops.failure(a.link))
      .filter((f) => f !== undefined);
    return all.filter((f, i) => all.findIndex((x) => x.what === f.what && x.why === f.why) === i);
  };
  const Failures = () => (
    <For each={failures()}>{(f) => <OpFailure failure={f} known={props.trouble.cause} />}</For>
  );
  const More = () => (
    <Show when={hidden() > 0}>
      <Button class="btn mt-1" data-size="sm" onClick={showAll}>
        Show {plural(hidden(), "more person", "more people")}
      </Button>
    </Show>
  );
  const Fixes = (own: { account: Account; ways: Fix[]; primary: boolean }) => (
    <div class="problem-fixes">
      <For each={own.ways}>
        {(fix, i) => (
          <FixButton account={own.account} fix={fix} ops={props.ops} primary={own.primary && i() === 0} />
        )}
      </For>
    </div>
  );
  return (
    <Switch>
      {/* What to do differs from one account to the next, or has a part for each of them. */}
      <Match when={accounts().length > 1 && (shared() === null || shared() === "open")}>
        <div class="problem-part" ref={(el) => (part = el)}>
          {/* First what to do and where, then the button that says it is done. */}
          <div class="problem-part">
            <Why />
            <Show when={shared()}>
              <Fixes account={first()} ways={["open"]} primary />
            </Show>
          </div>
          <ul class="problem-part">
            <For each={visible()} keyed={(a) => linkKey(a.link)}>
              {(a) => (
                <li
                  class="problem-part"
                  data-account={linkKey(a().link)}
                  tabindex={-1}
                  aria-busy={props.ops.busy(a().link) ? "true" : undefined}
                >
                  <div class="grid min-w-0 content-start gap-1.5">
                    <WhatHappened account={a()} />
                    <OpFailure failure={props.ops.failure(a().link)} known={props.trouble.cause} />
                  </div>
                  <Fixes
                    account={a()}
                    ways={fixes(a()).filter((f) => f !== shared())}
                    primary={shared() === null}
                  />
                </li>
              )}
            </For>
          </ul>
          <More />
        </div>
      </Match>
      <Match when={true}>
        <div class="problem-part" ref={(el) => (part = el)}>
          <div class="grid min-w-0 content-start justify-items-start gap-1.5">
            <ul class="m-0 grid list-none gap-1.5 p-0">
              <For each={visible()} keyed={(a) => linkKey(a.link)}>
                {(a) => (
                  <li
                    data-account={linkKey(a().link)}
                    tabindex={-1}
                    aria-busy={props.ops.busy(a().link) ? "true" : undefined}
                  >
                    <WhatHappened account={a()} />
                  </li>
                )}
              </For>
            </ul>
            <More />
            <Why />
            <Failures />
          </div>
          <Show
            when={shared() === "retry"}
            fallback={<Fixes account={first()} ways={shared() ? [shared()!] : fixes(first())} primary />}
          >
            <div class="problem-fixes">
              <Button
                class="btn"
                data-size="sm"
                data-variant="primary"
                disabled={accounts().some((a) => props.ops.busy(a.link))}
                focusableWhenDisabled
                onClick={() => void props.ops.retryAll(accounts())}
              >
                {accounts().length === 2 ? "Try both again" : `Try all ${accounts().length} again`}
                <span class="sr-only"> in {appName(first())}</span>
              </Button>
            </div>
          </Show>
        </div>
      </Match>
    </Switch>
  );
}

function WhatHappened(props: { account: Account }) {
  const l = () => props.account.link;
  const what = () => whatHappened(props.account);
  return (
    <div class="min-w-0">
      <p class="m-0 max-w-[65ch]">
        <a class="link link-alone font-semibold" href={personHref(l().user_sub, l().service_id)} onClick={linkClick}>
          {props.account.who}
        </a>
        {what().possessive ? "'s " : " "}
        {what().text}
      </p>
      {/* Before the first setup every option is new, which says nothing. */}
      <Show when={l().external_id}>
        <OptionChanges diff={l().options_diff} />
      </Show>
    </div>
  );
}

// ---- Grid --------------------------------------------------------------------

interface Column {
  id: string;
  name: string;
  icon: string | null;
  /** The adapter doesn't load. */
  broken: boolean;
}

/** The configured services, then any that are gone from the configuration but still hold accounts. */
function gridColumns(data: { users: AdminUser[]; services: AdminService[] } | undefined): Column[] {
  if (!data) return [];
  const columns = new Map(
    data.services.map((s): [string, Column] => [
      s.id,
      { id: s.id, name: s.name, icon: s.icon, broken: !!s.load_error },
    ]),
  );
  for (const u of data.users)
    for (const l of u.links)
      if (!columns.has(l.service_id))
        columns.set(l.service_id, { id: l.service_id, name: l.service_name, icon: null, broken: false });
  return [...columns.values()];
}

const NARROW = window.matchMedia("(max-width: 40rem)");

function PeopleGrid(props: { users: AdminUser[]; columns: Column[] }) {
  const [narrow, setNarrow] = createSignal(NARROW.matches);
  onSettled(() => {
    const update = () => setNarrow(NARROW.matches);
    NARROW.addEventListener("change", update);
    return () => NARROW.removeEventListener("change", update);
  });
  // One app for every drawing, so that only the state differs from one to the next. Best
  // one without an icon, because a letter leaves the fill visible.
  const sample = () => {
    const works = props.columns.filter((c) => !c.broken);
    return works.find((c) => !c.icon) ?? works[0];
  };
  const states = () =>
    STATES.filter((st) => props.users.some((u) => props.columns.some((c) => !c.broken && stateOf(u, c) === st)));
  const broken = () => {
    for (const column of props.columns.filter((c) => c.broken))
      for (const u of props.users) {
        const status = stateOf(u, column);
        if (status) return { column, status };
      }
    return null;
  };
  return (
    <>
      <Show when={narrow()} fallback={<WideGrid users={props.users} columns={props.columns} />}>
        <PeopleList users={props.users} columns={props.columns} />
      </Show>
      {/* What the tiles look like. Whoever can't see them hears the state of each one. */}
      <ul class="tile-key" aria-hidden="true">
        <For each={states()}>
          {(st) => (
            <li>
              <MiniTile icon={sample()?.icon ?? null} name={sample()?.name ?? ""} status={st} />
              {stateLabel(st)}
            </li>
          )}
        </For>
        <Show when={broken()}>
          {(b) => (
            <li>
              <MiniTile icon={b().column.icon} name={b().column.name} status={b().status} broken />
              Adapter doesn't load
            </li>
          )}
        </Show>
      </ul>
    </>
  );
}

const STATES: LinkStatus[] = ["active", "unlinked", "suspended", "out_of_sync", "error"];

const linkOf = (u: AdminUser, service: string) => u.links.find((l) => l.service_id === service);

/** Null without access to the app and without an account in it. */
function stateOf(u: AdminUser, c: Column): LinkStatus | null {
  return linkOf(u, c.id)?.status ?? (u.eligible_services.includes(c.id) ? "unlinked" : null);
}

function PersonLink(props: { user: AdminUser; tabindex?: 0 | -1; onFocus?: () => void }) {
  const u = () => props.user;
  return (
    <a
      class="person"
      href={personHref(u().sub)}
      tabindex={props.tabindex}
      onFocus={() => props.onFocus?.()}
      onClick={linkClick}
    >
      <Initials name={personName(u())} faded={!isActive(u())} />
      <span class="min-w-0">
        <span class="person-name">{personName(u())}</span>
        <span class="block text-ink-2">
          <Switch>
            <Match when={u().deleted}>Removed</Match>
            <Match when={!u().active}>Inactive</Match>
            <Match when={u().last_login_at}>
              {(at) => (
                <>
                  Signed in <RelTime iso={at()} />
                </>
              )}
            </Match>
            <Match when={true}>Never signed in</Match>
          </Switch>
        </span>
      </span>
    </a>
  );
}

/** What the tooltip says: the state of the account, then whose and where. */
interface Tip {
  state: string;
  where: string;
}

type TipController = ReturnType<typeof createTooltipController<Tip>>;

function TileTooltip(props: { controller: TipController }) {
  return (
    <Tooltip controller={props.controller} delay={250}>
      <TooltipContent<Tip> class="tip">
        {(state) => (
          <>
            <strong class="block">{state.payload?.state}</strong>
            {state.payload?.where}
          </>
        )}
      </TooltipContent>
    </Tooltip>
  );
}

/** One account as a tile that leads to it. */
function AccountTile(props: {
  user: AdminUser;
  column: Column;
  tip: TipController;
  tabindex?: 0 | -1;
  onFocus?: () => void;
}) {
  const link = () => linkOf(props.user, props.column.id);
  const status = () => link()?.status ?? "unlinked";
  const tip = (): Tip => {
    const l = link();
    const state = stateLabel(status(), l?.held);
    // The one thing a state alone hides: the account works, and the person has no access.
    const extra = l && !l.has_access && l.status !== "suspended" ? ", without access" : "";
    const leaves = l?.delete_at ? `, will be deleted ${dueTime(l.delete_at)}` : "";
    const broken = props.column.broken ? ", adapter doesn't load" : "";
    return { state: state + extra + leaves + broken, where: `${personName(props.user)} in ${props.column.name}` };
  };
  return (
    <TooltipTrigger
      controller={props.tip}
      payload={tip()}
      render={(p) => (
        <a
          {...p}
          // The link says the same itself. Nobody has to hear it twice.
          aria-describedby={undefined}
          class="tile-link"
          href={personHref(props.user.sub, props.column.id)}
          tabindex={props.tabindex}
          onFocus={(e) => {
            if (typeof p.onFocus === "function") p.onFocus(e);
            props.onFocus?.();
          }}
          onClick={linkClick}
        />
      )}
    >
      <MiniTile
        icon={props.column.icon}
        name={props.column.name}
        status={status()}
        broken={props.column.broken}
      />
      <span class="sr-only">
        {tip().state}, {tip().where}
      </span>
    </TooltipTrigger>
  );
}

/**
 * One tab stop for the whole grid. The arrow keys move between cells, Home and End along
 * the row, with Ctrl to the first and last person.
 */
function WideGrid(props: { users: AdminUser[]; columns: Column[] }) {
  // Column 0 is the person.
  const [at, setAt] = createSignal({ sub: "", col: 0 });
  // The search may take the current row away; then the first row is the way in.
  const stop = createMemo(() => {
    const row = props.users.some((u) => u.sub === at().sub) ? at().sub : (props.users[0]?.sub ?? "");
    return { sub: row, col: row === at().sub ? Math.min(at().col, props.columns.length) : 0 };
  });
  const tabindex = (sub: string, col: number) => (stop().sub === sub && stop().col === col ? 0 : -1);

  const onKeyDown = (e: KeyboardEvent & { currentTarget: HTMLTableSectionElement }) => {
    if (e.altKey || e.metaKey || e.shiftKey) return;
    const cell = (e.target as HTMLElement).closest<HTMLTableCellElement>("th, td");
    const row = cell?.parentElement as HTMLTableRowElement | undefined;
    if (!cell || !row) return;
    const rows = [...e.currentTarget.rows];
    let r = rows.indexOf(row);
    let c = cell.cellIndex;
    const lastCol = row.cells.length - 1;
    if (e.key === "ArrowRight" && !e.ctrlKey) c++;
    else if (e.key === "ArrowLeft" && !e.ctrlKey) c--;
    else if (e.key === "ArrowDown" && !e.ctrlKey) r++;
    else if (e.key === "ArrowUp" && !e.ctrlKey) r--;
    else if (e.key === "Home") {
      c = 0;
      if (e.ctrlKey) r = 0;
    } else if (e.key === "End") {
      c = lastCol;
      if (e.ctrlKey) r = rows.length - 1;
    } else return;
    e.preventDefault();
    rows[Math.max(0, Math.min(r, rows.length - 1))]?.cells[Math.max(0, Math.min(c, lastCol))]
      ?.querySelector<HTMLElement>("[tabindex]")
      ?.focus();
  };

  const tip = createTooltipController<Tip>();
  // While everything fits, the page scrolls and the header sticks to the window. With more
  // apps than fit, the grid scrolls in a box of its own instead of the page.
  const [boxed, setBoxed] = createSignal(false);
  let box: HTMLDivElement | undefined;
  let table: HTMLTableElement | undefined;
  onSettled(() => {
    const measure = () => setBoxed(table!.offsetWidth > box!.offsetWidth);
    const observer = new ResizeObserver(measure);
    observer.observe(box!);
    observer.observe(table!);
    return () => observer.disconnect();
  });

  return (
    <div class="people-box" data-boxed={boxed() ? "" : undefined} ref={(el) => (box = el)}>
      <table
        class="people"
        role="grid"
        aria-labelledby="grid-h"
        aria-describedby="grid-hint"
        ref={(el) => (table = el)}
      >
        <caption id="grid-hint" class="sr-only">
          People by service. Use the arrow keys to move between cells and Enter to open an account.
        </caption>
        <thead>
          <tr>
            <th scope="col">
              <span class="sr-only">Person</span>
            </th>
            <For each={props.columns} keyed={(c) => c.id}>
              {(c) => <th scope="col">{c().name}</th>}
            </For>
          </tr>
        </thead>
        <tbody onKeyDown={onKeyDown}>
          <For each={props.users} keyed={(u) => u.sub}>
            {(u) => (
              <tr>
                <th scope="row">
                  <PersonLink
                    user={u()}
                    tabindex={tabindex(u().sub, 0)}
                    onFocus={() => setAt({ sub: u().sub, col: 0 })}
                  />
                </th>
                <For each={props.columns} keyed={(c) => c.id}>
                  {(c, i) => (
                    <td>
                      <Show
                        when={stateOf(u(), c())}
                        fallback={
                          <span
                            class="tile-link"
                            tabindex={tabindex(u().sub, i() + 1)}
                            onFocus={() => setAt({ sub: u().sub, col: i() + 1 })}
                          >
                            <span class="sr-only">No access</span>
                          </span>
                        }
                      >
                        <AccountTile
                          user={u()}
                          column={c()}
                          tip={tip}
                          tabindex={tabindex(u().sub, i() + 1)}
                          onFocus={() => setAt({ sub: u().sub, col: i() + 1 })}
                        />
                      </Show>
                    </td>
                  )}
                </For>
              </tr>
            )}
          </For>
        </tbody>
      </table>
      <TileTooltip controller={tip} />
    </div>
  );
}

/** The grid for narrow screens: the same tiles, one person after another. */
function PeopleList(props: { users: AdminUser[]; columns: Column[] }) {
  const tip = createTooltipController<Tip>();
  return (
    <>
      <ul class="m-0 list-none divide-y divide-line p-0">
        <For each={props.users} keyed={(u) => u.sub}>
          {(u) => {
            const open = () => props.columns.filter((c) => stateOf(u(), c));
            return (
              <li class="relative py-3">
                <h3>
                  <PersonLink user={u()} />
                </h3>
                <Show
                  when={open().length > 0}
                  fallback={<p class="m-0 ms-13 text-ink-2">No access to any service</p>}
                >
                  <ul class="tile-row">
                    <For each={open()} keyed={(c) => c.id}>
                      {(c) => (
                        <li>
                          <AccountTile user={u()} column={c()} tip={tip} />
                        </li>
                      )}
                    </For>
                  </ul>
                </Show>
              </li>
            );
          }}
        </For>
      </ul>
      <TileTooltip controller={tip} />
    </>
  );
}
