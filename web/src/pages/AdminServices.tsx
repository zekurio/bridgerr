import { For, Match, Show, Switch } from "solid-js";
import { api, ApiError } from "../api/client";
import type { AdminService } from "../api/types";
import { LINK_STATUSES } from "../api/types";
import { IconAlert } from "../components/icons";
import {
  Empty,
  ErrorState,
  Loading,
  Mono,
  NotAuthorised,
  PageHeader,
  ServiceIcon,
  StatusBadge,
} from "../components/ui";
import { createQuery } from "../lib/query";

const REVOKE: Record<AdminService["on_revoke"], string> = {
  suspend: "Suspend the account",
  delete: "Delete the account",
  ignore: "Leave the account alone",
};

function Chips(props: { items: string[]; empty: string; mono?: boolean }) {
  return (
    <For each={props.items} fallback={<span class="text-ink-3">{props.empty}</span>}>
      {(x) => <span class={["chip me-1 mb-1", { mono: props.mono }]}>{x}</span>}
    </For>
  );
}

export function AdminServices() {
  const services = createQuery(() => api.admin.services());
  const err = () => {
    const s = services.state();
    return s.status === "error" ? s : null;
  };
  return (
    <Show
      when={!(err()?.error instanceof ApiError && (err()!.error as ApiError).status === 403)}
      fallback={<NotAuthorised />}
    >
      <PageHeader title="Services">
        What each service script declares, as loaded from the configuration files. Change a
        service by editing its file; this page only reads.
      </PageHeader>
      <Switch>
        <Match when={services.state().status === "loading"}>
          <Loading rows={3} />
        </Match>
        <Match when={err()}>
          {(s) => <ErrorState error={s().error} onRetry={() => services.reload()} />}
        </Match>
        <Match when={services.data()}>
          {(d) => (
            <Show
              when={d().services.length > 0}
              fallback={<Empty title="No services configured">Add a service script to the configuration directory and restart bridgerr.</Empty>}
            >
              <div class="grid gap-4">
                <For each={d().services} keyed={(s) => s.id}>
                  {(s) => <ServicePanel service={s()} />}
                </For>
              </div>
            </Show>
          )}
        </Match>
      </Switch>
    </Show>
  );
}

function ServicePanel(props: { service: AdminService }) {
  const s = () => props.service;
  const total = () => LINK_STATUSES.reduce((n, st) => n + (s().counts[st] ?? 0), 0);
  return (
    <article class="panel overflow-hidden" aria-labelledby={`as-${s().id}`}>
      <header class="flex flex-wrap items-start gap-3 px-4 pt-4">
        <ServiceIcon icon={s().icon} name={s().name} />
        <div class="min-w-0 flex-1">
          <h2 id={`as-${s().id}`} class="m-0 text-[0.9375rem] font-[650]">
            {s().name} <Mono class="text-[0.75rem] font-normal text-ink-3">{s().id}</Mono>
          </h2>
          <Show when={s().description}>
            <p class="m-0 text-ink-2">{s().description}</p>
          </Show>
        </div>
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[0.8125rem]">
          <span class="text-ink-3">{total()} {total() === 1 ? "link" : "links"}</span>
          <For each={LINK_STATUSES.filter((st) => st !== "unlinked" && (s().counts[st] ?? 0) > 0)}>
            {(st) => (
              <span class="inline-flex items-center gap-1">
                <span class="tnum font-semibold">{s().counts[st]}</span>
                <StatusBadge status={st} />
              </span>
            )}
          </For>
        </div>
      </header>

      <Show when={s().load_error}>
        {(e) => (
          <div class="mx-4 mt-3 callout flex gap-2.5" data-tone="danger" role="alert">
            <IconAlert class="mt-0.5 size-4 flex-none text-danger" />
            <div class="min-w-0">
              <p class="m-0 font-semibold">The script failed to load. This service is offline.</p>
              <pre class="mono m-0 mt-1 overflow-auto whitespace-pre-wrap break-words">{e()}</pre>
            </div>
          </div>
        )}
      </Show>

      <dl class="kv m-0 px-4 py-4 text-[0.8125rem] sm:grid-cols-[10rem_1fr]">
        <dt>Script</dt>
        <dd>
          <Mono>{s().script}</Mono>
        </dd>
        <dt>Provisioning</dt>
        <dd>
          {s().provision === "auto"
            ? "Automatic: accounts are created when an eligible user signs in"
            : "Manual: each user activates their own account"}
        </dd>
        <dt>When access ends</dt>
        <dd>{REVOKE[s().on_revoke]}</dd>
        <dt>Access groups</dt>
        <dd>
          <Show when={s().access_groups.length > 0} fallback={<span>Every active user</span>}>
            <Chips items={s().access_groups} empty="" />
          </Show>
        </dd>
        <dt>Connections</dt>
        <dd>
          <Chips items={s().connections} empty="None" mono />
        </dd>
        <dt>Hooks</dt>
        <dd>
          <Chips items={s().hooks} empty="None exported" mono />
        </dd>
        <dt>Custom actions</dt>
        <dd>
          <Show when={s().actions.length > 0} fallback={<span class="text-ink-3">None</span>}>
            <ul class="m-0 grid list-none gap-1 p-0">
              <For each={s().actions}>
                {(a) => (
                  <li>
                    <span class="font-semibold">{a.label}</span>{" "}
                    <Mono class="text-ink-3">{a.id}</Mono>
                    <Show when={a.dangerous}>
                      <span class="chip ms-1.5 text-danger">destructive</span>
                    </Show>
                    <Show when={a.confirm}>
                      <span class="chip ms-1.5">asks to confirm</span>
                    </Show>
                    <Show when={a.inputs.length > 0}>
                      <span class="ms-1.5 text-ink-3">
                        inputs: {a.inputs.map((i) => i.name).join(", ")}
                      </span>
                    </Show>
                  </li>
                )}
              </For>
            </ul>
          </Show>
        </dd>
        <Show when={s().url}>
          <dt>App</dt>
          <dd>
            <a class="link" href={s().url!} target="_blank" rel="noopener noreferrer">
              {s().url}
            </a>
          </dd>
        </Show>
      </dl>
    </article>
  );
}
