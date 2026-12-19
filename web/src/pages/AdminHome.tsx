import { Button } from "@ui-sdk/solid/button";
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from "@ui-sdk/solid/collapsible";
import { Input } from "@ui-sdk/solid/input";
import {
  SegmentedControl,
  SegmentedControlIndicator,
  SegmentedControlItem,
} from "@ui-sdk/solid/segmented-control";
import { createSignal, For, Match, onSettled, Show, Switch } from "solid-js";
import { api, ApiError } from "../api/client";
import type {
  AdminLink,
  AdminLinkOp,
  AdminOverview,
  AdminUser,
  AdminUserFilter,
} from "../api/types";
import { LINK_STATUSES } from "../api/types";
import {
  AdoptDialog,
  adoptDialog,
  detailsDialog,
  LinkDetailsDialog,
  LinkMenu,
  linkKey,
  OptionsDiff,
  runLinkOp,
} from "../components/admin";
import { IconChevron, IconSearch } from "../components/icons";
import { notify } from "../components/toasts";
import {
  Empty,
  ErrorState,
  Loading,
  Mono,
  NotAuthorised,
  PageHeader,
  RelTime,
  SectionTitle,
  StatusBadge,
} from "../components/ui";
import { plural } from "../lib/format";
import { createQuery, type Query } from "../lib/query";

const ATTENTION: AdminLink["status"][] = ["out_of_sync", "error"];

export function AdminHome() {
  const overview = createQuery(() => api.admin.overview());
  const attention = createQuery(() => api.admin.links({ status: ATTENTION }));
  const services = createQuery(() => api.admin.services());
  // Signal reads lag writes until the next flush, so the request reads these plain
  // copies; the signals drive the controls.
  const params = { q: "", filter: "all" as "all" | AdminUserFilter };
  const [q, setQ] = createSignal("");
  const [filter, setFilter] = createSignal<"all" | AdminUserFilter>("all");
  const users = createQuery(() =>
    api.admin.users(
      params.q.trim() || undefined,
      params.filter === "all" ? undefined : params.filter,
    ),
  );
  const [busy, setBusy] = createSignal<ReadonlySet<string>>(new Set());
  const inFlight = new Set<string>(); // plain: signal reads lag writes until flush

  let searchTimer: ReturnType<typeof setTimeout> | undefined;
  onSettled(() => () => clearTimeout(searchTimer));

  const forbidden = () => {
    const st = overview.state();
    return st.status === "error" && st.error instanceof ApiError && st.error.status === 403;
  };

  /** Patch every view after a link changed (null = gone). */
  const onLinkChanged = (key: string, link: AdminLink | null) => {
    attention.set((d) => ({
      links: d.links
        .map((l) => (linkKey(l) === key ? link : l))
        .filter((l): l is AdminLink => !!l && ATTENTION.includes(l.status)),
    }));
    users.set((d) => ({
      users: d.users.map((u) => ({
        ...u,
        links: u.links
          .map((l) => (linkKey(l) === key ? link : l))
          .filter((l): l is AdminLink => l !== null),
      })),
    }));
    void overview.reload();
    // A link that newly needs attention (failed retry) shows up after a refresh.
    if (link && ATTENTION.includes(link.status) && !attention.data()?.links.some((l) => linkKey(l) === key))
      void attention.reload();
  };

  const op = async (link: AdminLink, which: AdminLinkOp) => {
    const key = linkKey(link);
    if (inFlight.has(key)) return;
    inFlight.add(key);
    setBusy((s) => new Set([...s, key]));
    try {
      await runLinkOp(link, which, onLinkChanged);
    } finally {
      inFlight.delete(key);
      setBusy((s) => {
        const n = new Set(s);
        n.delete(key);
        return n;
      });
    }
  };

  const reconcile = async (u: AdminUser) => {
    try {
      const next = await api.admin.reconcileUser(u.sub);
      users.set((d) => ({ users: d.users.map((x) => (x.sub === next.sub ? next : x)) }));
      void attention.reload();
      void overview.reload();
      notify.success(`Reconciled ${next.username}`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      notify.error(err, `Couldn't reconcile ${u.username}`);
    }
  };

  const onSearch = (v: string) => {
    setQ(v);
    params.q = v;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => void users.reload(), 250);
  };

  return (
    <Show when={!forbidden()} fallback={<NotAuthorised />}>
      <PageHeader title="Users & links">
        Who has accounts where, and which links need a hand.
      </PageHeader>

      <OverviewStrip query={overview} />

      <section class="mt-8" aria-labelledby="attention-h">
        <SectionTitle
          id="attention-h"
          aside={
            <Button class="btn" data-size="sm" onClick={() => attention.reload()}>
              Refresh
            </Button>
          }
        >
          Needs attention
        </SectionTitle>
        <Switch>
          <Match when={attention.state().status === "loading"}>
            <Loading rows={2} />
          </Match>
          <Match when={(() => { const s = attention.state(); return s.status === "error" ? s : null; })()}>
            {(s) => <ErrorState error={s().error} onRetry={() => attention.reload()} />}
          </Match>
          <Match when={attention.data()}>
            {(d) => (
              <Show
                when={d().links.length > 0}
                fallback={
                  <p class="panel m-0 px-4 py-3 text-ink-2">
                    Nothing needs attention. Every link matches what the identity provider wants.
                  </p>
                }
              >
                <ul class="m-0 grid list-none gap-3 p-0">
                  <For each={d().links} keyed={(l) => linkKey(l)}>
                    {(l) => (
                      <AttentionItem
                        link={l()}
                        busy={busy().has(linkKey(l()))}
                        onOp={(which) => op(l(), which)}
                      />
                    )}
                  </For>
                </ul>
              </Show>
            )}
          </Match>
        </Switch>
      </section>

      <section class="mt-10" aria-labelledby="users-h">
        <SectionTitle id="users-h">Users</SectionTitle>
        <div class="mb-3 flex flex-wrap items-center gap-3">
          <label class="relative min-w-[14rem] flex-1 sm:max-w-sm">
            <span class="sr-only">Search users</span>
            <IconSearch class="pointer-events-none absolute start-2.5 top-1/2 size-4 -translate-y-1/2 text-ink-3" />
            <Input
              type="search"
              class="field-input ps-8"
              placeholder="Search name, username, email or subject"
              value={q()}
              onValueChange={onSearch}
            />
          </label>
          <SegmentedControl
            class="segmented"
            value={filter()}
            aria-label="Show"
            onValueChange={(v) => {
              const next = (v ?? "all") as "all" | AdminUserFilter;
              setFilter(next);
              params.filter = next;
              void users.reload();
            }}
          >
            <SegmentedControlIndicator class="segmented-indicator" />
            <SegmentedControlItem value="all" class="segmented-item">
              All
            </SegmentedControlItem>
            <SegmentedControlItem value="attention" class="segmented-item">
              Needs attention
            </SegmentedControlItem>
            <SegmentedControlItem value="inactive" class="segmented-item">
              Inactive
            </SegmentedControlItem>
          </SegmentedControl>
          <Show when={(() => { const st = users.state(); return st.status === "ok" && st.refreshing; })()}>
            <span class="spinner text-ink-3" role="status" aria-label="Updating" />
          </Show>
        </div>
        <Switch>
          <Match when={users.state().status === "loading"}>
            <Loading rows={4} />
          </Match>
          <Match when={(() => { const s = users.state(); return s.status === "error" ? s : null; })()}>
            {(s) => <ErrorState error={s().error} onRetry={() => users.reload()} />}
          </Match>
          <Match when={users.data()}>
            {(d) => (
              <Show
                when={d().users.length > 0}
                fallback={<Empty title="No users match">Try another search or filter.</Empty>}
              >
                <UsersTable
                  users={d().users}
                  busy={busy()}
                  onOp={op}
                  onReconcile={reconcile}
                />
              </Show>
            )}
          </Match>
        </Switch>
      </section>

      <LinkDetailsDialog />
      <AdoptDialog
        services={services.data()?.services}
        onAdopted={(sub, link) => {
          users.set((d) => ({
            users: d.users.map((u) => (u.sub === sub ? { ...u, links: [...u.links, link] } : u)),
          }));
          void overview.reload();
        }}
      />
    </Show>
  );
}

function OverviewStrip(props: { query: Query<AdminOverview> }) {
  const err = () => {
    const st = props.query.state();
    return st.status === "error" ? st : null;
  };
  return (
    <Switch>
      <Match when={props.query.state().status === "loading"}>
        <div class="skeleton h-[5.5rem]" aria-hidden="true" />
      </Match>
      <Match when={err()}>
        {(s) => <ErrorState error={s().error} onRetry={() => props.query.reload()} />}
      </Match>
      <Match when={props.query.data()}>
        {(o) => (
          <dl class="panel m-0 grid grid-cols-2 divide-line md:grid-cols-[auto_1fr_auto_auto] md:divide-x">
            <div class="px-4 py-3">
              <dt class="text-[0.8125rem] text-ink-3">Users</dt>
              <dd class="m-0 mt-0.5">
                <span class="tnum text-lg font-[650]">{o().users.active}</span>
                <span class="text-ink-2"> active of {o().users.total}</span>
              </dd>
            </div>
            <div class="order-last col-span-2 border-t border-line px-4 py-3 md:order-none md:col-span-1 md:border-t-0">
              <dt class="text-[0.8125rem] text-ink-3">
                Links across {plural(o().services, "service")}
              </dt>
              <dd class="m-0 mt-1.5 flex flex-wrap gap-x-4 gap-y-1.5">
                <For each={LINK_STATUSES.filter((s) => s !== "unlinked")}>
                  {(s) => (
                    <span class="inline-flex items-center gap-1.5" data-status={s}>
                      <span class="tnum font-[650]">{o().links[s]}</span>
                      <StatusBadge status={s} />
                    </span>
                  )}
                </For>
              </dd>
            </div>
            <div class="px-4 py-3">
              <dt class="text-[0.8125rem] text-ink-3">Needs attention</dt>
              <dd class="m-0 mt-0.5">
                <span
                  class={["tnum text-lg font-[650]", { "text-[var(--st-error)]": o().attention > 0 }]}
                >
                  {o().attention}
                </span>
                <span class="text-ink-2"> {o().attention === 1 ? "link" : "links"}</span>
              </dd>
            </div>
            <div class="px-4 py-3">
              <dt class="text-[0.8125rem] text-ink-3">SCIM provisioning</dt>
              <dd class="m-0 mt-0.5">
                <Show when={o().scim_enabled} fallback={<span class="font-semibold">Off</span>}>
                  <span class="font-semibold">On</span>
                  <span class="text-ink-2">
                    , last push <RelTime iso={o().last_scim_push_at} fallback="never" />
                  </span>
                </Show>
              </dd>
            </div>
          </dl>
        )}
      </Match>
    </Switch>
  );
}

function AttentionItem(props: { link: AdminLink; busy: boolean; onOp: (op: AdminLinkOp) => void }) {
  const l = () => props.link;
  return (
    <li class="panel rail grid gap-3 px-4 py-3.5 ps-5" data-status={l().status} aria-busy={props.busy ? "true" : undefined}>
      <div class="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <h3 class="m-0 text-[0.9375rem] font-[650]">
              {l().service_name}
              <span class="font-normal text-ink-2"> for </span>
              {l().username}
            </h3>
            <StatusBadge status={l().status} held={l().held} />
          </div>
          <p class="m-0 mt-0.5 text-[0.8125rem] text-ink-3">
            {l().email}
            <Show when={l().external_id}>
              {" "}
              <span>account</span> <Mono class="text-ink-2">{l().external_id}</Mono>
            </Show>
            {", "}last synced <RelTime iso={l().last_synced_at} fallback="never" />
          </p>
        </div>
        <div class="flex flex-wrap gap-2">
          <Button class="btn" data-variant="primary" data-size="sm" disabled={props.busy} onClick={() => props.onOp("retry")}>
            <Show when={props.busy}>
              <span class="spinner" aria-hidden="true" />
            </Show>
            Retry
          </Button>
          <Button class="btn" data-size="sm" disabled={props.busy} onClick={() => props.onOp("resolve")}>
            Mark resolved…
          </Button>
          <Button class="btn" data-variant="ghost" data-size="sm" onClick={() => void detailsDialog.open({ payload: props.link })}>
            Details
          </Button>
        </div>
      </div>
      <Show when={l().last_error}>
        <pre class="mono callout m-0 max-h-40 overflow-auto whitespace-pre-wrap break-words" data-tone="danger">
          {l().last_error}
        </pre>
      </Show>
      <OptionsDiff diff={l().options_diff} />
    </li>
  );
}

function UsersTable(props: {
  users: AdminUser[];
  busy: ReadonlySet<string>;
  onOp: (l: AdminLink, op: AdminLinkOp) => void;
  onReconcile: (u: AdminUser) => Promise<void>;
}) {
  return (
    <div class="panel overflow-hidden">
      <div
        class="hidden grid-cols-[minmax(14rem,1.6fr)_minmax(8rem,1fr)_8rem_7rem_minmax(10rem,1fr)] gap-4 border-b border-line bg-surface-2 px-4 py-2 text-[0.8125rem] font-semibold text-ink-2 lg:grid"
        aria-hidden="true"
      >
        <span class="ps-7">User</span>
        <span>Groups</span>
        <span>State</span>
        <span>Last login</span>
        <span>Links</span>
      </div>
      <ul class="m-0 list-none divide-y divide-line p-0" aria-label="Users">
        <For each={props.users} keyed={(u) => u.sub}>
          {(u) => (
            <UserRow
              user={u()}
              busy={props.busy}
              onOp={props.onOp}
              onReconcile={() => props.onReconcile(u())}
            />
          )}
        </For>
      </ul>
    </div>
  );
}

function UserRow(props: {
  user: AdminUser;
  busy: ReadonlySet<string>;
  onOp: (l: AdminLink, op: AdminLinkOp) => void;
  onReconcile: () => Promise<void>;
}) {
  const u = () => props.user;
  const attention = () => u().links.filter((l) => ATTENTION.includes(l.status)).length;
  return (
    <li>
      <Collapsible>
        <div class="grid gap-x-4 gap-y-1.5 px-4 py-3 lg:grid-cols-[minmax(14rem,1.6fr)_minmax(8rem,1fr)_8rem_7rem_minmax(10rem,1fr)] lg:items-center">
          <CollapsibleTrigger class="group flex min-w-0 items-start gap-2 rounded-md border-0 bg-transparent p-0 text-start text-ink cursor-pointer">
            <IconChevron class="mt-0.5 size-5 flex-none text-ink-3 transition-transform group-data-[open]:rotate-90" />
            <span class="min-w-0">
              <span class="block truncate font-semibold">
                {u().name || u().username}
                <span class="font-normal text-ink-2"> {u().username}</span>
              </span>
              <span class="block truncate text-[0.8125rem] text-ink-3">{u().email}</span>
            </span>
          </CollapsibleTrigger>
          <div class="flex flex-wrap gap-1 ps-7 lg:ps-0">
            <span class="sr-only lg:hidden">Groups: </span>
            <For each={u().groups} fallback={<span class="text-[0.8125rem] text-ink-3">No groups</span>}>
              {(g) => <span class="chip">{g}</span>}
            </For>
          </div>
          <div class="flex flex-wrap items-center gap-1.5 ps-7 text-[0.8125rem] lg:ps-0">
            <Switch>
              <Match when={u().deleted}>
                <span class="status" data-status="error">Deleted at IdP</span>
              </Match>
              <Match when={!u().active}>
                <span class="status" data-status="suspended">Inactive</span>
              </Match>
              <Match when={true}>
                <span class="status" data-status="active">Active</span>
              </Match>
            </Switch>
            <span class="chip" title="Where this record last came from">
              {u().source === "scim" ? "SCIM" : "OIDC"}
            </span>
          </div>
          <div class="ps-7 text-[0.8125rem] text-ink-2 lg:ps-0">
            <span class="lg:hidden">Last login </span>
            <RelTime iso={u().last_login_at} />
          </div>
          <div class="flex flex-wrap items-center gap-1.5 ps-7 text-[0.8125rem] lg:ps-0">
            <span class="text-ink-2">{plural(u().links.length, "link")}</span>
            <Show when={attention() > 0}>
              <span class="status" data-status="error">
                {attention()} need{attention() === 1 ? "s" : ""} attention
              </span>
            </Show>
          </div>
        </div>
        <CollapsiblePanel class="border-t border-dashed border-line bg-surface-2 px-4 py-3 lg:ps-11">
          <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
            <p class="m-0 text-[0.8125rem] text-ink-3">
              Subject <Mono class="text-ink-2">{u().sub}</Mono>
            </p>
            <div class="flex flex-wrap gap-2">
              <Button class="btn" data-size="sm" onClick={props.onReconcile}>
                Reconcile all
              </Button>
              <button
                type="button"
                class="btn"
                data-size="sm"
                onClick={() => void adoptDialog.open({ payload: props.user })}
              >
                Adopt existing account…
              </button>
            </div>
          </div>
          <Show
            when={u().links.length > 0}
            fallback={<p class="m-0 text-ink-3">No links. Accounts appear here once the user activates a service.</p>}
          >
            <ul class="m-0 grid list-none gap-1.5 p-0" aria-label={`Links of ${u().username}`}>
              <For each={u().links} keyed={(l) => linkKey(l)}>
                {(l) => (
                  <li class="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-line bg-surface px-3 py-2">
                    <span class="min-w-[7rem] font-semibold">{l().service_name}</span>
                    <StatusBadge status={l().status} held={l().held} />
                    <Mono class="min-w-0 flex-1 truncate text-[0.8125rem] text-ink-2">
                      {l().external_id || "no account"}
                    </Mono>
                    <Show when={!l().has_access}>
                      <span class="chip">no access</span>
                    </Show>
                    <span class="text-[0.8125rem] text-ink-3">
                      synced <RelTime iso={l().last_synced_at} fallback="never" />
                    </span>
                    <LinkMenu
                      link={l()}
                      busy={props.busy.has(linkKey(l()))}
                      onOp={(which) => props.onOp(l(), which)}
                      onDetails={() => void detailsDialog.open({ payload: l() })}
                    />
                  </li>
                )}
              </For>
            </ul>
          </Show>
        </CollapsiblePanel>
      </Collapsible>
    </li>
  );
}

