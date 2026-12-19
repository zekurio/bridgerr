import { Button } from "@ui-sdk/solid/button";
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from "@ui-sdk/solid/collapsible";
import { Field, FieldLabel } from "@ui-sdk/solid/field";
import { Input } from "@ui-sdk/solid/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectTrigger,
  SelectValue,
} from "@ui-sdk/solid/select";
import { createSignal, For, Match, onSettled, Show, Switch } from "solid-js";
import { api, ApiError } from "../api/client";
import type { AuditActorType, AuditEntry, AuditOutcome, AuditQuery } from "../api/types";
import { IconAlert, IconCheck, IconChevron, IconChevronDown, IconUnlinked } from "../components/icons";
import { Empty, ErrorState, Loading, Mono, NotAuthorised, PageHeader } from "../components/ui";
import { createQuery } from "../lib/query";
import { absoluteTime, shortTime } from "../lib/time";

const PAGE = 50;
const ANY = "__any";

interface Option {
  value: string;
  label: string;
}

function FilterSelect(props: {
  label: string;
  value: string;
  options: Option[];
  onChange: (v: string) => void;
}) {
  const items = () => [{ value: ANY, label: "Any" }, ...props.options];
  return (
    <Field class="min-w-[9rem] flex-1 sm:flex-none">
      <FieldLabel class="field-label text-[0.8125rem]">{props.label}</FieldLabel>
      <Select
        value={props.value}
        items={items()}
        onValueChange={(v) => props.onChange(typeof v === "string" ? v : ANY)}
      >
        <SelectTrigger class="field-input flex items-center justify-between gap-2 text-start">
          <SelectValue class="truncate" />
          <IconChevronDown class="size-4 flex-none text-ink-3" />
        </SelectTrigger>
        <SelectContent class="popup min-w-(--anchor-width)">
          <For each={items()}>
            {(o) => (
              <SelectItem value={o.value} class="popup-item">
                <span class="flex-1">{o.label}</span>
                <SelectItemIndicator>
                  <IconCheck />
                </SelectItemIndicator>
              </SelectItem>
            )}
          </For>
        </SelectContent>
      </Select>
    </Field>
  );
}

function Outcome(props: { outcome: AuditOutcome }) {
  return (
    <Switch>
      <Match when={props.outcome === "ok"}>
        <span class="status" data-status="active">
          <IconCheck />
          OK
        </span>
      </Match>
      <Match when={props.outcome === "error"}>
        <span class="status" data-status="error">
          <IconAlert />
          Error
        </span>
      </Match>
      <Match when={props.outcome === "skipped"}>
        <span class="status" data-status="unlinked">
          <IconUnlinked />
          Skipped
        </span>
      </Match>
    </Switch>
  );
}

export function AdminAudit() {
  const services = createQuery(() => api.admin.services());
  const users = createQuery(() => api.admin.users());

  const [service, setService] = createSignal(ANY);
  const [outcome, setOutcome] = createSignal(ANY);
  const [actorType, setActorType] = createSignal(ANY);
  const [user, setUser] = createSignal(ANY);
  const [event, setEvent] = createSignal("");

  const [entries, setEntries] = createSignal<AuditEntry[]>([]);
  const [nextBefore, setNextBefore] = createSignal<number | null>(null);
  const [state, setState] = createSignal<"loading" | "ready" | "error">("loading");
  const [error, setError] = createSignal<unknown>(null);
  const [moreError, setMoreError] = createSignal<unknown>(null);
  let seq = 0;
  let eventTimer: ReturnType<typeof setTimeout> | undefined;

  // Requests read these plain copies: signal reads lag writes until the next flush.
  const f = { service: ANY, outcome: ANY, actorType: ANY, user: ANY, event: "" };
  const query = (before?: number): AuditQuery => ({
    limit: PAGE,
    before,
    service: f.service === ANY ? undefined : f.service,
    outcome: f.outcome === ANY ? undefined : (f.outcome as AuditOutcome),
    actor_type: f.actorType === ANY ? undefined : (f.actorType as AuditActorType),
    user: f.user === ANY ? undefined : f.user,
    event: f.event.trim() || undefined,
  });

  const load = async () => {
    const id = ++seq;
    setState("loading");
    setMoreError(null);
    try {
      const page = await api.admin.audit(query());
      if (id !== seq) return;
      setEntries(page.entries);
      setNextBefore(page.next_before);
      setState("ready");
    } catch (e) {
      if (id !== seq) return;
      setError(e);
      setState("error");
    }
  };

  const loadMore = async () => {
    const before = nextBefore();
    if (before === null) return;
    const id = seq;
    setMoreError(null);
    try {
      const page = await api.admin.audit(query(before));
      if (id !== seq) return; // filters changed meanwhile
      setEntries((e) => [...e, ...page.entries]);
      setNextBefore(page.next_before);
    } catch (e) {
      if (id === seq) setMoreError(e);
    }
  };

  onSettled(() => {
    void load();
    return () => clearTimeout(eventTimer);
  });

  const change = (key: "service" | "outcome" | "actorType" | "user", set: (v: string) => void) => (v: string) => {
    set(v);
    f[key] = v;
    void load();
  };

  const forbidden = () => {
    const e = error();
    return state() === "error" && e instanceof ApiError && e.status === 403;
  };

  const serviceName = (id: string) =>
    services.data()?.services.find((s) => s.id === id)?.name ?? id;

  const filtersActive = () =>
    service() !== ANY || outcome() !== ANY || actorType() !== ANY || user() !== ANY || event().trim() !== "";

  return (
    <Show when={!forbidden()} fallback={<NotAuthorised />}>
      <PageHeader title="Audit log">
        Every hook run, sign-in, SCIM change and administrator action, newest first.
      </PageHeader>

      <form
        class="panel mb-4 flex flex-wrap items-end gap-3 px-4 py-3"
        aria-label="Filter the audit log"
        onSubmit={(e) => {
          e.preventDefault();
          clearTimeout(eventTimer);
          void load();
        }}
      >
        <FilterSelect
          label="Service"
          value={service()}
          options={(services.data()?.services ?? []).map((s) => ({ value: s.id, label: s.name }))}
          onChange={change("service", setService)}
        />
        <FilterSelect
          label="User"
          value={user()}
          options={(users.data()?.users ?? []).map((u) => ({ value: u.sub, label: u.username }))}
          onChange={change("user", setUser)}
        />
        <FilterSelect
          label="Outcome"
          value={outcome()}
          options={[
            { value: "ok", label: "OK" },
            { value: "error", label: "Error" },
            { value: "skipped", label: "Skipped" },
          ]}
          onChange={change("outcome", setOutcome)}
        />
        <FilterSelect
          label="Actor"
          value={actorType()}
          options={[
            { value: "user", label: "User" },
            { value: "admin", label: "Administrator" },
            { value: "scim", label: "SCIM" },
            { value: "system", label: "System" },
          ]}
          onChange={change("actorType", setActorType)}
        />
        <Field class="min-w-[12rem] flex-[2]">
          <FieldLabel class="field-label text-[0.8125rem]">Event contains</FieldLabel>
          <Input
            type="search"
            class="field-input mono"
            placeholder="update, action:, scim.user"
            value={event()}
            onValueChange={(v) => {
              setEvent(v);
              f.event = v;
              clearTimeout(eventTimer);
              eventTimer = setTimeout(() => void load(), 300);
            }}
          />
        </Field>
        <Show when={filtersActive()}>
          <button
            type="button"
            class="btn"
            data-variant="ghost"
            onClick={() => {
              setService(ANY);
              setOutcome(ANY);
              setActorType(ANY);
              setUser(ANY);
              setEvent("");
              Object.assign(f, { service: ANY, outcome: ANY, actorType: ANY, user: ANY, event: "" });
              void load();
            }}
          >
            Clear filters
          </button>
        </Show>
      </form>

      <Switch>
        <Match when={state() === "loading" && entries().length === 0}>
          <Loading rows={6} />
        </Match>
        <Match when={state() === "error"}>
          <ErrorState error={error()} onRetry={load} />
        </Match>
        <Match when={state() !== "error"}>
          <Show
            when={entries().length > 0}
            fallback={
              <Empty title={filtersActive() ? "No entries match these filters" : "The audit log is empty"} />
            }
          >
            <div class={["panel overflow-hidden", { "opacity-60": state() === "loading" }]} aria-busy={state() === "loading" ? "true" : undefined}>
              <div
                class="hidden grid-cols-[8.5rem_5.5rem_minmax(9rem,1.2fr)_minmax(7rem,1fr)_minmax(7rem,1fr)_minmax(7rem,1fr)_4.5rem] gap-3 border-b border-line bg-surface-2 px-4 py-2 text-[0.8125rem] font-semibold text-ink-2 lg:grid"
                aria-hidden="true"
              >
                <span class="ps-6">Time</span>
                <span>Outcome</span>
                <span>Event</span>
                <span>Service</span>
                <span>User</span>
                <span>Actor</span>
                <span class="text-end">Took</span>
              </div>
              <ol class="m-0 list-none divide-y divide-line p-0" aria-label="Audit entries">
                <For each={entries()} keyed={(e) => e.id}>
                  {(e) => <AuditRow entry={e()} serviceName={serviceName(e().service_id)} />}
                </For>
              </ol>
            </div>
            <div class="mt-4 flex flex-wrap items-center justify-center gap-3">
              <Show
                when={nextBefore() !== null}
                fallback={<p class="m-0 text-[0.8125rem] text-ink-3">End of the log.</p>}
              >
                <Button class="btn" onClick={loadMore}>
                  {(s) => (
                    <>
                      <Show when={s.pending}>
                        <span class="spinner" aria-hidden="true" />
                      </Show>
                      {s.pending ? "Loading…" : "Load more"}
                    </>
                  )}
                </Button>
              </Show>
              <Show when={moreError()}>
                {(e) => (
                  <span class="text-[0.8125rem] text-danger" role="alert">
                    {e() instanceof Error ? (e() as Error).message : "Couldn't load more."}
                  </span>
                )}
              </Show>
            </div>
          </Show>
        </Match>
      </Switch>
    </Show>
  );
}

function AuditRow(props: { entry: AuditEntry; serviceName: string }) {
  const e = () => props.entry;
  const actor = () => {
    const x = e();
    if (x.actor_type === "admin") return `admin ${x.actor}`;
    if (x.actor_type === "user") return x.actor;
    return x.actor_type === "scim" ? "SCIM" : "System";
  };
  return (
    <li>
      <Collapsible>
        <CollapsibleTrigger class="group grid w-full cursor-pointer grid-cols-[auto_1fr] items-center gap-x-3 gap-y-1 border-0 bg-transparent px-4 py-2.5 text-start text-ink hover:bg-surface-2 lg:grid-cols-[8.5rem_5.5rem_minmax(9rem,1.2fr)_minmax(7rem,1fr)_minmax(7rem,1fr)_minmax(7rem,1fr)_4.5rem]">
          <span class="flex items-center gap-1.5 text-[0.8125rem] text-ink-2">
            <IconChevron class="size-4.5 flex-none text-ink-3 transition-transform group-data-[open]:rotate-90" />
            <time datetime={e().ts} title={absoluteTime(e().ts)} class="tnum whitespace-nowrap">
              {shortTime(e().ts)}
            </time>
          </span>
          <span class="justify-self-end lg:justify-self-start">
            <Outcome outcome={e().outcome} />
          </span>
          <Mono class="col-span-2 ps-6 lg:col-span-1 lg:ps-0">{e().event}</Mono>
          <span class="col-span-2 flex flex-wrap gap-x-3 ps-6 text-[0.8125rem] text-ink-2 lg:contents">
            <span class="truncate">{e().service_id ? props.serviceName : <span class="text-ink-3">no service</span>}</span>
            <span class="truncate">{e().username || e().user_sub || <span class="text-ink-3">no user</span>}</span>
            <span class="truncate">
              <span class="lg:hidden">by </span>
              {actor()}
            </span>
            <span class="tnum text-ink-3 lg:text-end">{e().duration_ms} ms</span>
          </span>
        </CollapsibleTrigger>
        <CollapsiblePanel class="border-t border-dashed border-line bg-surface-2 px-4 py-3 lg:ps-10">
          <dl class="kv text-[0.8125rem]">
            <dt>Message</dt>
            <dd class="whitespace-pre-wrap">{e().message || <span class="text-ink-3">None</span>}</dd>
            <dt>Entry</dt>
            <dd>
              <Mono>#{e().id}</Mono>, {absoluteTime(e().ts)}
            </dd>
            <Show when={e().user_sub}>
              <dt>Subject</dt>
              <dd>
                <Mono>{e().user_sub}</Mono>
              </dd>
            </Show>
          </dl>
          <h3 class="m-0 mt-3 mb-1.5 text-[0.8125rem] font-semibold text-ink-2">Script log</h3>
          <Show
            when={e().logs.length > 0}
            fallback={<p class="m-0 text-[0.8125rem] text-ink-3">The script logged nothing.</p>}
          >
            <ol class="mono m-0 list-none overflow-x-auto rounded-md border border-line bg-surface p-0">
              <For each={e().logs}>
                {(l) => (
                  <li
                    class={[
                      "flex gap-3 px-3 py-1 whitespace-pre-wrap break-words",
                      { "bg-warn-soft": l.level === "warn" },
                    ]}
                  >
                    <span
                      class={[
                        "w-10 flex-none font-semibold uppercase",
                        l.level === "warn" ? "text-warn-ink" : "text-ink-3",
                      ]}
                    >
                      {l.level}
                    </span>
                    <span class="min-w-0">{l.msg}</span>
                  </li>
                )}
              </For>
            </ol>
          </Show>
        </CollapsiblePanel>
      </Collapsible>
    </li>
  );
}
