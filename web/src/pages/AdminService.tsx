import type { JSX } from "@solidjs/web";
import { For, Show } from "solid-js";
import { api } from "../api/client";
import type {
  ActionDef,
  AdminLink,
  AdminService as Service,
  AdminUser,
  InputField,
  LinkStatus,
} from "../api/types";
import {
  cause,
  isBareHold,
  needsAttention,
  personHref,
  personName,
  whatHappened,
} from "../components/admin";
import { AuditItem } from "../components/AuditItem";
import { ConnectionRow } from "../components/ConnectionRow";
import { IconExternal } from "../components/icons";
import { Loaded } from "../components/Loaded";
import { LoadFailure } from "../components/LoadFailure";
import { StatusGlyph } from "../components/Mark";
import { SentenceText } from "../components/SentenceText";
import { HookHealth, lookAgain } from "../components/ServiceFacts";
import { Mono, SectionTitle, ServiceTile } from "../components/ui";
import { auditHref } from "../lib/audit";
import { createChecks } from "../lib/checks";
import { plural } from "../lib/format";
import { createQuery } from "../lib/query";
import { linkClick } from "../lib/router";
import { dueTime } from "../lib/time";
import {
  ACCOUNT_STATES,
  accountTotal,
  aliasesOf,
  hasHook,
  HOOKS,
  policySentences,
  stateCount,
} from "../lib/services";
import { createTitle } from "../lib/title";

const RECENT = 8;

/** Another service is another page: its requests start over. */
export function AdminService(props: { id: string }) {
  return (
    <Show when={props.id} keyed>
      {(id) => <ServicePage id={id} />}
    </Show>
  );
}

function ServicePage(props: { id: string }) {
  const services = createQuery(() => api.admin.services());
  const service = () => services.data()?.services.find((s) => s.id === props.id);
  createTitle(() => service()?.name ?? "Service");
  return (
    <>
      <p class="m-0 mb-4">
        <a class="link link-alone" href="/admin/services" onClick={linkClick}>
          All services
        </a>
      </p>
      <Loaded query={services} label="Loading the service" rows={5}>
        {(data) => (
          <Show
            when={service()}
            fallback={
              <div class="page-head">
                <div>
                  <h1>There is no such service</h1>
                  <p>
                    The configuration has no service with the id <Mono>{props.id}</Mono>. If you
                    removed it, what happened there is still in the{" "}
                    <a class="link" href={auditHref({ service: props.id })} onClick={linkClick}>
                      audit log
                    </a>
                    .
                  </p>
                </div>
              </div>
            }
          >
            {(s) => (
              <Details
                service={s()}
                services={data().services}
                onCheck={() => lookAgain(services, s().id)}
              />
            )}
          </Show>
        )}
      </Loaded>
    </>
  );
}

function Section(props: { id: string; title: string; aside?: JSX.Element; children: JSX.Element }) {
  return (
    <section aria-labelledby={props.id}>
      <SectionTitle id={props.id} aside={props.aside}>
        {props.title}
      </SectionTitle>
      {props.children}
    </section>
  );
}

function Details(props: { service: Service; services: Service[]; onCheck: () => Promise<void> }) {
  const s = () => props.service;
  return (
    <>
      <div class="page-head">
        <div class="service-head">
          <span class="plate" data-available={s().load_error ? "false" : undefined}>
            <ServiceTile icon={s().icon} name={s().name} />
          </span>
          <h1>{s().load_error ? `${s().name} doesn't load` : s().name}</h1>
          <div>
            <Show when={s().description}>
              <p>{s().description}</p>
            </Show>
            <p>
              <SentenceText of={policySentences(s())} />
            </p>
          </div>
        </div>
        <Show when={s().url}>
          {(url) => (
            <a class="btn" href={url()} target="_blank" rel="noopener noreferrer">
              Open
              <span class="sr-only"> {s().name} in a new tab</span>
              <IconExternal />
            </a>
          )}
        </Show>
      </div>

      <Show when={s().load_error}>
        {(error) => (
          <section aria-label="What is wrong with the script">
            <LoadFailure service={s()} error={error()} onCheck={props.onCheck} />
          </section>
        )}
      </Show>

      <Section
        id="accounts-h"
        title={accountTotal(s()) > 0 ? plural(accountTotal(s()), "account") : "No accounts yet"}
      >
        <Accounts service={s()} />
      </Section>

      <Section id="script-h" title="Script">
        <Script service={s()} />
      </Section>

      <Show when={!s().load_error}>
        <Section id="actions-h" title="Actions">
          <Show
            when={s().actions.length > 0}
            fallback={
              <p class="m-0 max-w-[65ch] text-ink-2">
                None. People can set up their account and check it, but the script offers them no
                other buttons.
              </p>
            }
          >
            <ul class="rows">
              <For each={s().actions} keyed={(a) => a.id}>
                {(a) => <Action action={a()} serviceId={s().id} />}
              </For>
            </ul>
          </Show>
        </Section>
      </Show>

      <Section id="connections-h" title="Connections">
        <Connections service={s()} />
      </Section>

      <Section
        id="recent-h"
        title="Recent activity"
        aside={
          <a class="link" href={auditHref({ service: s().id })} onClick={linkClick}>
            All entries for {s().name}
          </a>
        }
      >
        <Recent service={s()} services={props.services} />
      </Section>
    </>
  );
}

// ---- Accounts ---------------------------------------------------------------

interface Holder {
  user: AdminUser;
  link: AdminLink | null; // null: may use the service and has no account
}

/** Accounts as on the list of services, then the people who could have one. */
const ORDER: readonly LinkStatus[] = [...ACCOUNT_STATES, "unlinked"];

function Accounts(props: { service: Service }) {
  const users = createQuery(() => api.admin.users());
  const holders = (list: AdminUser[], status: LinkStatus): Holder[] =>
    list.flatMap((user): Holder[] => {
      const link = user.links.find((l) => l.service_id === props.service.id);
      if (link) return link.status === status ? [{ user, link }] : [];
      return status === "unlinked" && user.eligible_services.includes(props.service.id)
        ? [{ user, link: null }]
        : [];
    });
  return (
    <Loaded query={users} label="Loading the people with an account" rows={3}>
      {(data) => (
        <div class="mt-4">
          <For
            each={ORDER.filter((st) => holders(data().users, st).length > 0)}
            fallback={<p class="m-0 text-ink-2">Nobody has access to it either.</p>}
          >
            {(status) => (
              <div class="holders" data-status={status}>
                <h3 class="status self-start" id={`holders-${status}`}>
                  <StatusGlyph status={status} />
                  {stateCount(status, holders(data().users, status).length)}
                </h3>
                <ul aria-labelledby={`holders-${status}`}>
                  <For each={holders(data().users, status)} keyed={(h) => h.user.sub}>
                    {(h) => <HolderItem holder={h()} service={props.service} />}
                  </For>
                </ul>
              </div>
            )}
          </For>
        </div>
      )}
    </Loaded>
  );
}

function HolderItem(props: { holder: Holder; service: Service }) {
  const u = () => props.holder.user;
  const link = () => props.holder.link;
  const notes = () => {
    const l = link();
    const out: string[] = [];
    if (l?.held)
      out.push(isBareHold(l) ? "blocked by an administrator" : "suspended by an administrator");
    if (u().deleted) out.push("removed in the identity provider");
    else if (!u().active) out.push("deactivated");
    else if (l && !l.has_access) out.push("no longer has access");
    if (l?.delete_at) out.push(`will be deleted ${dueTime(l.delete_at)}`);
    return out.join(", ");
  };
  const isNamed = () => !!(link()?.info[0]?.value || link()?.external_id);
  /** What is wrong with the account and why, as the people pages say it. */
  const trouble = () => {
    const l = link();
    if (!l || !needsAttention(l)) return null;
    const account = { link: l, who: personName(u()), service: props.service };
    const { possessive, text } = whatHappened(account);
    return { text: `${possessive ? "Their" : "They"} ${text}.`, cause: cause(account) };
  };
  return (
    <li class="wrap-anywhere">
      <div>
        <a
          class="link link-alone font-semibold"
          href={personHref(u().sub, link() ? props.service.id : undefined)}
          onClick={linkClick}
        >
          {personName(u())}
        </a>
        <Show when={isNamed() || notes()}>
          <span class="block text-ink-2">
            <Show when={link()}>{(l) => <NameThere link={l()} />}</Show>
            {isNamed() && notes() ? ", " : ""}
            {notes()}
          </span>
        </Show>
      </div>
      <Show when={trouble()}>
        {(t) => (
          <div class="trouble">
            {t().text}
            <Show when={t().cause}>
              <span class="block text-ink-2">{t().cause}</span>
            </Show>
          </div>
        )}
      </Show>
    </li>
  );
}

/** Who somebody is in the app: the first thing its script says about the account, or its id. */
function NameThere(props: { link: AdminLink }) {
  return (
    <Show
      when={props.link.info[0]?.value}
      fallback={
        <Show when={props.link.external_id}>
          {(id) => (
            <>
              Account <Mono>{id()}</Mono>
            </>
          )}
        </Show>
      }
    >
      {(who) => <>{who()}</>}
    </Show>
  );
}

// ---- Script -----------------------------------------------------------------

function Script(props: { service: Service }) {
  const s = () => props.service;
  const missing = () => HOOKS.filter((h) => !hasHook(s(), h.id));
  const present = () => HOOKS.filter((h) => hasHook(s(), h.id));
  return (
    // Without a loaded script nobody knows its hooks; listing them as missing would be wrong.
    <Show
      when={!s().load_error}
      fallback={
        <p class="m-0 max-w-[65ch] text-ink-2">
          bridgerr can't tell which hooks and actions it has until it loads.
        </p>
      }
    >
      <div class="halves">
        <div class="grid gap-4">
          <Mono>{s().script}</Mono>
          <HookHealth service={s()} />
          <Show
            when={missing().length > 0}
            fallback={<p class="m-0">It has every hook bridgerr knows.</p>}
          >
            <div>
              <h3>What it leaves to you</h3>
              <ul class="m-0 mt-2 grid list-none gap-3 p-0">
                <For each={missing()}>
                  {(h) => (
                    <li>
                      <strong>
                        No <Mono>{h.id}</Mono> hook:
                      </strong>{" "}
                      {h.without}
                    </li>
                  )}
                </For>
              </ul>
            </div>
          </Show>
        </div>
        <div>
          <h3>What it does</h3>
          <dl class="kv mt-2">
            <For each={present()}>
              {(h) => (
                <>
                  <dt>
                    <Mono>{h.id}</Mono>
                  </dt>
                  <dd>{h.does}</dd>
                </>
              )}
            </For>
          </dl>
        </div>
      </div>
    </Show>
  );
}

// ---- Actions ----------------------------------------------------------------

const INPUT_TYPE: Record<InputField["type"], string> = {
  text: "text",
  password: "password",
  email: "email address",
  number: "number",
  textarea: "longer text",
  select: "choice",
  checkbox: "checkbox",
};

/** "password, optional, at least 10 characters" */
function inputRules(i: InputField): string {
  const out = [INPUT_TYPE[i.type]];
  if (i.type !== "checkbox") out.push(i.required ? "required" : "optional");
  if (i.options) out.push(i.options.map((o) => o.label).join(" / "));
  if (i.min_length !== null && i.max_length !== null)
    out.push(`${i.min_length} to ${i.max_length} characters`);
  else if (i.min_length !== null) out.push(`at least ${i.min_length} characters`);
  else if (i.max_length !== null) out.push(`at most ${i.max_length} characters`);
  if (i.min !== null && i.max !== null) out.push(`${i.min} to ${i.max}`);
  else if (i.min !== null) out.push(`at least ${i.min}`);
  else if (i.max !== null) out.push(`at most ${i.max}`);
  if (i.pattern !== null) out.push(`must match ${i.pattern}`);
  if (i.type === "checkbox") out.push(i.default === true ? "on by default" : "off by default");
  else if (i.default !== null && i.default !== "") {
    const label = i.options?.find((o) => o.value === i.default)?.label ?? String(i.default);
    out.push(`starts as ${label}`);
  }
  return out.join(", ");
}

function Action(props: { action: ActionDef; serviceId: string }) {
  const a = () => props.action;
  return (
    <li class="halves">
      <div>
        <h3>{a().label}</h3>
        <Show when={a().description}>
          <p class="m-0 mt-0.5 text-ink-2">{a().description}</p>
        </Show>
        <Show when={a().dangerous}>
          <p class="m-0 mt-0.5 text-danger">Marked as dangerous.</p>
        </Show>
        <Show when={a().confirm}>
          <p class="m-0 mt-0.5">Asks first: "{a().confirm}"</p>
        </Show>
        <a
          class="link link-alone mt-1 inline-block"
          href={auditHref({ service: props.serviceId, event: `action:${a().id}` })}
          onClick={linkClick}
        >
          Past uses<span class="sr-only"> of {a().label}</span>
        </a>
      </div>
      <Show
        when={a().inputs.length > 0}
        fallback={<p class="m-0 text-ink-2">Runs without asking for input.</p>}
      >
        <dl class="kv">
          <For each={a().inputs} keyed={(i) => i.name}>
            {(i) => (
              <>
                <dt>{i().label}</dt>
                <dd>{inputRules(i())}</dd>
              </>
            )}
          </For>
        </dl>
      </Show>
    </li>
  );
}

// ---- Connections and activity -------------------------------------------------

function Connections(props: { service: Service }) {
  const connections = createQuery(() => api.admin.connections());
  const checks = createChecks(connections);
  const bound = () =>
    connections.data()?.connections.filter((c) => c.services.includes(props.service.id)) ?? [];
  return (
    <Loaded query={connections} label="Loading connections" rows={1}>
      {() => (
        <Show
          when={bound().length > 0}
          fallback={
            <p class="m-0 text-ink-2">None. The script can't reach a database or an API.</p>
          }
        >
          <ul class="rows">
            <For each={bound()} keyed={(c) => c.name}>
              {(c) => (
                <ConnectionRow connection={c()} checks={checks}>
                  In the script:{" "}
                  <For each={aliasesOf(props.service, c().name)}>
                    {(alias, i) => (
                      <>
                        {i() > 0 ? ", " : ""}
                        <Mono>ctx.conn.{alias}</Mono>
                      </>
                    )}
                  </For>
                </ConnectionRow>
              )}
            </For>
          </ul>
        </Show>
      )}
    </Loaded>
  );
}

function Recent(props: { service: Service; services: Service[] }) {
  const recent = createQuery(() => api.admin.audit({ service: props.service.id, limit: RECENT }));
  return (
    <Loaded query={recent} label="Loading recent activity" rows={3}>
      {(data) => (
        <Show
          when={data().entries.length > 0}
          fallback={<p class="m-0 text-ink-2">Nothing has happened here yet.</p>}
        >
          <ol class="log">
            <For each={data().entries} keyed={(e) => e.id}>
              {(e) => <AuditItem entry={e()} services={props.services} dated />}
            </For>
          </ol>
        </Show>
      )}
    </Loaded>
  );
}
