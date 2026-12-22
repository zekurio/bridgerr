import { Button } from "@ui-sdk/solid/button";
import { Field, FieldError, FieldLabel } from "@ui-sdk/solid/field";
import { Input } from "@ui-sdk/solid/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectTrigger,
  SelectValue,
} from "@ui-sdk/solid/select";
import { createEffect, createSignal, flush, For, Match, onCleanup, Show, Switch } from "solid-js";
import { api, ApiError } from "../api/client";
import type { AuditActorType, AuditEntry, AuditOutcome, AuditQuery } from "../api/types";
import { AuditItem, auditItemId, auditRowId, RepeatsItem } from "../components/AuditItem";
import { IconCheck, IconChevronDown } from "../components/icons";
import { Empty, ErrorState, Loading, NotAuthorised, PageHeader } from "../components/ui";
import {
  auditHref,
  type AuditView,
  EVENT_KINDS,
  eventKindLabel,
  foldRepeats,
  readAuditView,
  readEntryNumber,
} from "../lib/audit";
import { plural } from "../lib/format";
import { createQuery } from "../lib/query";
import { linkClick, location, navigate } from "../lib/router";
import { dayKey, dayLabel } from "../lib/time";
import { createTitle } from "../lib/title";

const PAGE = 50;
/** How many newer entries to show above the one somebody looked up. */
const NEWER = 20;
const ANY = "__any";

interface Loaded {
  /** What these entries were asked for. The address may already be ahead of them. */
  of: AuditView;
  entries: AuditEntry[];
  /** Cursor for the next older page, null at the end of the log. */
  older: number | null;
  /** Whether entries newer than the first one may exist. */
  newer: boolean;
}

type Log =
  | { status: "loading" }
  | { status: "error"; error: unknown }
  | ({ status: "ok"; refreshing: boolean } & Loaded);

/** What the reader opened, by entry. A row of several goes by any of its entries. */
interface Opened {
  entries: Set<number>;
  rows: Set<number>;
}

// Going back to the log finds it as it was left: as far down, with the same entries open.
// Each visit is named in its history entry, so a click on "Audit log" still starts afresh.
const left = new Map<string, { opened: Opened; scrollY: number } & Loaded>();
const MAX_LEFT = 10;
let visits = 0;
// History outlives a reload and this module doesn't, so the name includes the page's start.
const newVisit = () => `${performance.timeOrigin}/${++visits}`;
const visitOfHistory = (): string =>
  (window.history.state as { visit?: string } | null)?.visit ?? "";

const queryOf = (view: AuditView): AuditQuery =>
  view.entry
    ? // Ids count up without gaps, so this page holds the entry and its neighbours.
      { limit: PAGE, before: view.entry + NEWER + 1 }
    : {
        limit: PAGE,
        service: view.service,
        user: view.user,
        event: view.event,
        outcome: view.outcome,
        actor_type: view.actor,
      };

/** Why the entry somebody looked up isn't among these, or null when it is. */
function missingIn(d: Pick<Loaded, "of" | "entries">): string | null {
  const wanted = d.of.entry;
  if (!wanted || d.entries.some((e) => e.id === wanted)) return null;
  const newest = d.entries[0]?.id;
  return newest && newest < wanted
    ? `There is no entry ${wanted} yet. The newest is ${newest}.`
    : `Entry ${wanted} is no longer in the log. bridgerr removes old entries after the time set by database.audit_retention.`;
}

const isNarrowed = (view: AuditView) => Object.values(view).some(Boolean);

export function AdminAudit() {
  const services = createQuery(() => api.admin.services());
  const users = createQuery(() => api.admin.users());
  const [log, setLog] = createSignal<Log>({ status: "loading" });
  const [moreError, setMoreError] = createSignal<unknown>(null);
  const [announcement, setAnnouncement] = createSignal("");
  createTitle(() => "Audit log");

  const search = () => (location().path === "/admin/audit" ? location().search : null);
  const view = () => readAuditView(search() ?? "");

  const data = () => {
    const l = log();
    return l.status === "ok" ? l : null;
  };
  const entries = () => data()?.entries ?? [];
  const failure = () => {
    const l = log();
    return l.status === "error" ? l : null;
  };
  const forbidden = () => {
    const e = failure()?.error;
    return e instanceof ApiError && e.status === 403;
  };
  // Sentences name services, so the first rows wait for the names instead of changing later.
  const loading = () => log().status === "loading" || services.state().status === "loading";
  const serviceList = () => services.data()?.services ?? [];

  // Plain: rows read it when they appear, and the page when it is left.
  let opened: Opened = { entries: new Set(), rows: new Set() };
  let visit = "";
  let current: Loaded | null = null;
  let shownBefore = false; // one view of the log can lead to another
  let seq = 0;

  const show = (next: Loaded) => {
    current = next;
    shownBefore = true;
    setLog({ status: "ok", refreshing: false, ...next });
  };

  const load = async (q: string) => {
    const id = ++seq;
    const follows = shownBefore;
    const wanted = readAuditView(q);
    setMoreError(null);
    setLog((l) => (l.status === "ok" ? { ...l, refreshing: true } : { status: "loading" }));
    try {
      const page = await api.admin.audit(queryOf(wanted));
      if (id !== seq) return;
      opened = { entries: new Set(wanted.entry ? [wanted.entry] : []), rows: new Set() };
      show({
        of: wanted,
        entries: page.entries,
        older: page.next_before,
        newer: !!wanted.entry && page.entries[0]?.id === wanted.entry + NEWER,
      });
      const count = plural(page.entries.length, "entry", "entries");
      const missing = missingIn({ of: wanted, entries: page.entries });
      setAnnouncement(missing ?? (page.next_before ? `${count}, more below` : count));
      if (wanted.entry && !missing) void reveal(wanted.entry);
      else if (follows) {
        flush();
        // The link that led here is gone with its row; don't leave the keyboard nowhere.
        if (document.activeElement === document.body)
          document.getElementById("main")?.focus({ preventScroll: true });
      }
    } catch (error) {
      if (id !== seq) return;
      current = null;
      setLog({ status: "error", error });
    }
  };

  // Rows wait for the service names, and so does everything that looks for a row.
  let rowsMayShow = () => {};
  const namesKnown = new Promise<void>((resolve) => (rowsMayShow = resolve));
  createEffect(
    () => services.state().status !== "loading",
    (known) => {
      if (known) rowsMayShow();
    },
  );

  /** The element that shows an entry: its own, or the closed row it is in. */
  const rowOf = (id: number) => {
    const row = days()
      .flatMap((d) => d.rows)
      .find((r) => r.some((e) => e.id === id));
    return document.getElementById(auditItemId(id)) ?? (row && document.getElementById(auditRowId(row)));
  };

  /** Scroll to an entry and put the focus on it, once it is on the page. */
  const reveal = async (id: number) => {
    await namesKnown;
    flush();
    const row = rowOf(id);
    row?.scrollIntoView({ block: "start" });
    row?.focus({ preventScroll: true });
  };

  /** Put the rows on screen aside for a way back. */
  const leave = () => {
    seq++; // a late answer has nowhere to go
    if (current) left.set(visit, { ...current, opened, scrollY: lastScroll });
    const oldest = left.keys().next().value;
    if (left.size > MAX_LEFT && oldest !== undefined) left.delete(oldest);
    current = null;
    opened = { entries: new Set(), rows: new Set() };
  };

  createEffect(search, (q) => {
    if (q === null) return;
    leave();
    const kept = left.get(visitOfHistory());
    if (kept) {
      visit = visitOfHistory();
      opened = kept.opened;
      show({ of: kept.of, entries: kept.entries, older: kept.older, newer: kept.newer });
      void namesKnown.then(() => {
        flush();
        window.scrollTo({ top: kept.scrollY });
      });
    } else {
      visit = newVisit();
      window.history.replaceState({ visit }, "");
      void load(q);
    }
  });

  onCleanup(() => {
    leave();
    window.removeEventListener("scroll", rememberScroll);
  });
  // A click on a link scrolls to the top before anybody asks for the position.
  let lastScroll = window.scrollY;
  const rememberScroll = () => {
    if (window.location.pathname === "/admin/audit") lastScroll = window.scrollY;
  };
  window.addEventListener("scroll", rememberScroll, { passive: true });

  const loadOlder = async () => {
    if (!current?.older) return;
    const id = seq;
    setMoreError(null);
    try {
      const page = await api.admin.audit({ ...queryOf(view()), before: current.older });
      if (id !== seq || !current) return; // the filters changed meanwhile
      show({
        ...current,
        entries: [...current.entries, ...page.entries],
        older: page.next_before,
      });
      flush();
      // Continue at the first new entry: the button is now below all of them.
      const first = page.entries[0];
      if (first) rowOf(first.id)?.focus({ preventScroll: true });
      setAnnouncement(`${plural(page.entries.length, "older entry", "older entries")} loaded`);
    } catch (e) {
      if (id === seq) setMoreError(e);
    }
  };

  const loadNewer = async () => {
    const top = current?.entries[0];
    if (!current || !top) return;
    const id = seq;
    setMoreError(null);
    try {
      const page = await api.admin.audit({ limit: PAGE, before: top.id + PAGE + 1 });
      if (id !== seq || !current) return;
      const fresh = page.entries.filter((e) => e.id > top.id);
      const before = rowOf(top.id)?.getBoundingClientRect().top ?? 0;
      show({ ...current, entries: [...fresh, ...current.entries], newer: fresh.length === PAGE });
      flush();
      // The entry being read stays where it is; the new ones are above it.
      const row = rowOf(top.id);
      if (row) window.scrollBy({ top: row.getBoundingClientRect().top - before });
      row?.focus({ preventScroll: true });
      setAnnouncement(`${plural(fresh.length, "newer entry", "newer entries")} loaded`);
    } catch (e) {
      if (id === seq) setMoreError(e);
    }
  };

  const days = () => {
    const out: { key: string; label: string; entries: AuditEntry[] }[] = [];
    for (const e of entries()) {
      const key = dayKey(e.ts);
      const last = out.at(-1);
      if (last?.key === key) last.entries.push(e);
      else out.push({ key, label: dayLabel(e.ts), entries: [e] });
    }
    return out.map((day) => ({ ...day, rows: foldRepeats(day.entries) }));
  };

  const keepOpen = (set: Set<number>, id: number, isOpen: boolean) =>
    isOpen ? set.add(id) : set.delete(id);
  const isRowOpen = (row: AuditEntry[]) =>
    row.some((e) => opened.rows.has(e.id) || opened.entries.has(e.id));
  const keepRowOpen = (row: AuditEntry[], isOpen: boolean) => {
    for (const e of row) {
      keepOpen(opened.rows, e.id, isOpen);
      if (!isOpen) opened.entries.delete(e.id); // closing the row closes what is in it
    }
  };

  const missingEntry = () => {
    const d = data();
    return d && missingIn(d);
  };

  /** Filters replace each other in the address, so Back leaves the log in one step. */
  const narrow = (change: Partial<AuditView>) =>
    navigate(auditHref({ ...view(), entry: undefined, ...change }), { replace: true });

  return (
    <Show when={!forbidden()} fallback={<NotAuthorised />}>
      <PageHeader title="Audit log" aside={<EntryFinder />}>
        What people, administrators, the identity provider and bridgerr did, newest first.
      </PageHeader>

      <div
        role="search"
        aria-label="Filter the audit log"
        class="grid grid-cols-[repeat(auto-fit,minmax(min(100%,9.25rem),1fr))] items-end gap-3"
      >
        <FilterSelect
          label="Person"
          any="Anybody"
          value={view().user}
          options={(users.data()?.users ?? []).map((u) => ({
            value: u.sub,
            label: u.name ? `${u.name} (${u.username})` : u.username,
          }))}
          onChange={(user) => narrow({ user })}
        />
        <FilterSelect
          label="Service"
          any="Any service"
          value={view().service}
          options={serviceList().map((s) => ({ value: s.id, label: s.name }))}
          onChange={(service) => narrow({ service })}
        />
        <FilterSelect
          label="Event"
          any="Any event"
          value={view().event}
          valueLabel={(v) =>
            eventKindLabel(v, serviceList().find((s) => s.id === view().service)?.actions)
          }
          options={EVENT_KINDS}
          onChange={(event) => narrow({ event })}
        />
        <FilterSelect
          label="Outcome"
          any="Any outcome"
          value={view().outcome}
          options={[
            { value: "ok", label: "Succeeded" },
            { value: "error", label: "Failed" },
            { value: "skipped", label: "Skipped" },
          ]}
          onChange={(outcome) => narrow({ outcome: outcome as AuditOutcome | undefined })}
        />
        <FilterSelect
          label="Started by"
          any="Anybody"
          value={view().actor}
          options={[
            { value: "user", label: "The person" },
            { value: "admin", label: "An administrator" },
            { value: "scim", label: "The identity provider" },
            { value: "system", label: "bridgerr" },
          ]}
          onChange={(actor) => narrow({ actor: actor as AuditActorType | undefined })}
        />
      </div>

      <Show when={isNarrowed(view())}>
        <p class="m-0 px-1 py-1">
          <Show when={!missingEntry() && data()?.of.entry}>
            {(n) => <>Entry {n()} and what happened around it. </>}
          </Show>
          <a class="link link-alone" href="/admin/audit" onClick={linkClick}>
            Show the whole log
          </a>
        </p>
      </Show>
      <p class="sr-only" role="status">
        {announcement()}
      </p>

      <Switch>
        <Match when={failure()}>
          {(f) => <ErrorState error={f().error} onRetry={() => load(search() ?? "")} />}
        </Match>
        <Match when={loading()}>
          <Loading label="Loading the audit log" rows={6} />
        </Match>
        <Match when={data()}>
          {(d) => (
            <div aria-busy={d().refreshing ? "true" : undefined}>
              <Show when={missingEntry()}>
                {(reason) => <p class="callout m-0 mb-4">{reason()}</p>}
              </Show>
              <Show
                when={entries().length > 0}
                fallback={
                  <Show when={!missingEntry()}>
                    <Empty title={isNarrowed(d().of) ? "Nothing matches" : "Nothing has happened yet"}>
                      {isNarrowed(d().of)
                        ? "No entry fits all of these filters."
                        : "Sign-ins, account changes and checks appear here."}
                    </Empty>
                  </Show>
                }
              >
                <Show when={d().newer}>
                  <Button class="btn mb-4" onClick={loadNewer}>
                    Load newer entries
                  </Button>
                </Show>
                <For each={days()} keyed={(day) => day.key}>
                  {(day) => (
                    <section aria-labelledby={`day-${day().key}`} class="mb-7">
                      <h2 id={`day-${day().key}`} class="sticky top-0 z-1 bg-bg py-2">
                        {day().label}
                      </h2>
                      <ol class="log">
                        <For each={day().rows} keyed={(row) => row[0]?.id}>
                          {(row) => (
                            <Show
                              when={row().length > 1}
                              fallback={
                                <AuditItem
                                  entry={row()[0]!}
                                  services={serviceList()}
                                  startOpen={opened.entries.has(row()[0]!.id)}
                                  onOpenChange={(o) => keepOpen(opened.entries, row()[0]!.id, o)}
                                />
                              }
                            >
                              <RepeatsItem
                                row={row()}
                                services={serviceList()}
                                startOpen={isRowOpen(row())}
                                onOpenChange={(o) => keepRowOpen(row(), o)}
                                isEntryOpen={(id) => opened.entries.has(id)}
                                onEntryOpenChange={(id, o) => keepOpen(opened.entries, id, o)}
                              />
                            </Show>
                          )}
                        </For>
                      </ol>
                    </section>
                  )}
                </For>
                <Show
                  when={d().older !== null}
                  fallback={<p class="m-0 text-ink-2">This is where the log begins.</p>}
                >
                  <Button class="btn" pendingAnnouncement="Loading older entries" onClick={loadOlder}>
                    {(s) => (
                      <>
                        <Show when={s.pending}>
                          <span class="spinner" aria-hidden="true" />
                        </Show>
                        Load older entries
                      </>
                    )}
                  </Button>
                </Show>
              </Show>
              <Show when={moreError()}>
                {(error) => (
                  <div class="mt-4">
                    <ErrorState title="Couldn't load more entries" error={error()} />
                  </div>
                )}
              </Show>
            </div>
          )}
        </Match>
      </Switch>
    </Show>
  );
}

/** Error messages point to entries by number; this finds them. */
function EntryFinder() {
  const [text, setText] = createSignal("");
  const [invalid, setInvalid] = createSignal(false);
  let typed = ""; // plain: signal reads lag writes until flush
  return (
    <form
      class="flex flex-wrap items-end gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        const entry = readEntryNumber(typed);
        setInvalid(entry === null);
        if (entry !== null) navigate(auditHref({ entry }));
      }}
    >
      <Field invalid={invalid()} class="w-40">
        <FieldLabel class="field-label">Entry number</FieldLabel>
        <Input
          class="field-input"
          placeholder="audit #123"
          autocomplete="off"
          value={text()}
          onValueChange={(v) => {
            typed = v;
            setText(v);
            setInvalid(false);
          }}
        />
        <Show when={invalid()}>
          <FieldError class="field-error">Type a number, such as 123.</FieldError>
        </Show>
      </Field>
      <button type="submit" class="btn">
        Find entry
      </button>
    </form>
  );
}

function FilterSelect(props: {
  label: string;
  any: string;
  value: string | undefined;
  options: readonly { value: string; label: string }[];
  /** Names a value that is not among the options, e.g. one from a link. */
  valueLabel?: (value: string) => string;
  onChange: (value: string | undefined) => void;
}) {
  const items = () => {
    const v = props.value;
    const known = !v || props.options.some((o) => o.value === v);
    return [
      { value: ANY, label: props.any },
      ...props.options,
      ...(known ? [] : [{ value: v, label: props.valueLabel?.(v) ?? v }]),
    ];
  };
  return (
    <Field class="min-w-0">
      <FieldLabel class="field-label">{props.label}</FieldLabel>
      <Select
        value={props.value ?? ANY}
        items={items()}
        onValueChange={(v) => props.onChange(typeof v === "string" && v !== ANY ? v : undefined)}
      >
        <SelectTrigger class="field-input flex items-center justify-between gap-2 text-start">
          <SelectValue class="truncate" />
          <IconChevronDown class="size-4 flex-none text-ink-3" />
        </SelectTrigger>
        <SelectContent class="popup min-w-(--anchor-width)">
          <For each={items()} keyed={(o) => o.value}>
            {(o) => (
              <SelectItem value={o().value} class="popup-item">
                <span class="flex-1">{o().label}</span>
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
