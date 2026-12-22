// What the list of services and a service's own page both say about it.
import { For, Show } from "solid-js";
import { api } from "../api/client";
import type { AdminService, AdminServiceList } from "../api/types";
import type { Query } from "../lib/query";
import { ACCOUNT_STATES, accountTotal, hookHealth, stateCount } from "../lib/services";
import { StatusGlyph } from "./Mark";
import { notify } from "./toasts";

/** Fetch the services again after somebody edited a script, and say what became of it. */
export async function lookAgain(query: Query<AdminServiceList>, id: string): Promise<void> {
  try {
    const fresh = await api.admin.services();
    query.set(() => fresh);
    const s = fresh.services.find((x) => x.id === id);
    if (s?.load_error) notify.info(`${s.name} still doesn't load`);
    else if (s) notify.success(`${s.name} loads again`);
  } catch (err) {
    notify.error(err, "Couldn't look again");
  }
}

/** Above this many accounts nobody counts tiles any more. */
const MAX_TILES = 24;

/** One small tile for each account, drawn in its state, and the same in words. */
export function AccountTiles(props: { service: AdminService }) {
  const s = () => props.service;
  const total = () => accountTotal(s());
  const present = () => ACCOUNT_STATES.filter((st) => s().counts[st] > 0);
  const tiles = () => present().flatMap((st) => Array.from({ length: s().counts[st] }, () => st));
  return (
    <Show when={total() > 0} fallback={<p class="m-0 text-ink-2">No accounts yet</p>}>
      <div class="account-tiles">
        <Show when={total() <= MAX_TILES}>
          <span class="tiles">
            <For each={tiles()} keyed={false}>
              {(st) => (
                <span data-status={st()}>
                  <StatusGlyph status={st()} />
                </span>
              )}
            </For>
          </span>
        </Show>
        <p class="m-0">
          <Show
            when={s().counts.active !== total()}
            fallback={
              total() === 1
                ? "1 account, connected"
                : total() === 2
                  ? "Both accounts connected"
                  : `All ${total()} accounts connected`
            }
          >
            <For each={present()}>
              {(st, i) => (
                <>
                  {i() > 0 ? ", " : ""}
                  <span class={["whitespace-nowrap", { "font-semibold text-danger": st === "error" }]}>
                    {stateCount(st, s().counts[st])}
                  </span>
                </>
              )}
            </For>
          </Show>
        </p>
      </div>
    </Show>
  );
}

export function HookHealth(props: { service: AdminService }) {
  return (
    <p class="m-0 tnum">
      <Show when={hookHealth(props.service)} fallback="No runs in the last 7 days">
        {(h) => (
          <>
            {h().runs} in the last 7 days
            <span class="block text-ink-2">
              <span class={{ "font-semibold text-danger": props.service.hook_stats.errors > 0 }}>
                {h().errors}
              </span>
              <Show when={h().median}>, {h().median}</Show>
            </span>
          </>
        )}
      </Show>
    </p>
  );
}
