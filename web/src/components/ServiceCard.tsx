import { Button } from "@ui-sdk/solid/button";
import { createSignal, For, Show } from "solid-js";
import { api, ApiError } from "../api/client";
import type { ActionDef, ActionInputValue, OperationResult, ServiceView } from "../api/types";
import { ActionForm } from "./ActionForm";
import { ask } from "./confirm";
import { IconExternal, IconInfo } from "./icons";
import { revealSecrets } from "./secrets";
import { notify } from "./toasts";
import { Mono, RelTime, ServiceIcon, StatusBadge } from "./ui";

type Busy = "activate" | "sync" | "delete" | `action:${string}` | null;

export function ServiceCard(props: { service: ServiceView; onUpdate: (s: ServiceView) => void }) {
  const [busy, setBusy] = createSignal<Busy>(null);
  const s = () => props.service;
  const locked = () => busy() !== null;
  // Guard against double submits with a plain flag: signal reads lag writes until flush.
  let inFlight = false;

  /**
   * Run an operation; replaces the card from the response either way.
   * With `inForm`, errors the person can fix by changing their input
   * (invalid_input, or the adapter refusing with hook_failed) are rethrown
   * so the open form can show them instead of a toast.
   */
  async function perform(
    kind: Exclude<Busy, null>,
    run: () => Promise<OperationResult>,
    done: string,
    failed: string,
    inForm = false,
  ): Promise<void> {
    if (inFlight) return;
    inFlight = true;
    setBusy(kind);
    try {
      const r = await run();
      props.onUpdate(r.service);
      if (r.secrets.length) revealSecrets([{ serviceName: r.service.name, secrets: r.secrets }]);
      notify.success(r.message ?? done);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.body?.service) props.onUpdate(err.body.service);
        if (inForm && (err.code === "invalid_input" || err.code === "hook_failed")) throw err;
        if (err.status === 401) return;
      }
      notify.error(err, failed);
    } finally {
      inFlight = false;
      setBusy(null);
    }
  }

  const activate = () =>
    perform(
      "activate",
      () => api.activate(s().id),
      `Your ${s().name} account is active`,
      `Couldn't activate ${s().name}`,
    );

  const sync = () =>
    perform("sync", () => api.sync(s().id), `${s().name} is in sync`, `Couldn't sync ${s().name}`);

  const del = async () => {
    const name = s().name;
    const ok = await ask({
      title: `Delete your ${name} account?`,
      description: `This deletes your account in ${name}, along with what you keep there. bridgerr then forgets the link. You can activate a new, empty account later.`,
      confirmLabel: `Delete ${name} account`,
      danger: true,
    });
    if (!ok) return;
    await perform(
      "delete",
      () => api.deleteAccount(s().id),
      `Your ${name} account was deleted`,
      `Couldn't delete your ${name} account`,
    );
  };

  const runAction = (a: ActionDef, input: Record<string, ActionInputValue>, inForm = false) =>
    perform(
      `action:${a.id}`,
      () => api.runAction(s().id, a.id, input),
      `${a.label}: done`,
      `${a.label} failed`,
      inForm,
    );

  const runSimpleAction = async (a: ActionDef) => {
    if (a.confirm) {
      const ok = await ask({
        title: `${a.label}?`,
        description: a.confirm,
        confirmLabel: a.label,
        danger: a.dangerous,
      });
      if (!ok) return;
    }
    await runAction(a, {});
  };

  const label = (kind: Exclude<Busy, null>, idle: string, running: string) =>
    busy() === kind ? running : idle;

  return (
    <article
      class="panel rail flex min-w-0 flex-col"
      data-status={s().status}
      aria-busy={locked() ? "true" : undefined}
      aria-labelledby={`svc-${s().id}`}
    >
      <header class="flex items-start gap-3 px-4 pt-4 ps-5">
        <ServiceIcon icon={s().icon} name={s().name} />
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h2 id={`svc-${s().id}`} class="m-0 text-[0.9375rem] font-[650] tracking-[-0.01em]">
              {s().name}
            </h2>
            <StatusBadge status={s().status} />
          </div>
          <Show when={s().description}>
            <p class="m-0 mt-0.5 text-ink-2">{s().description}</p>
          </Show>
        </div>
        <Show when={s().url}>
          {(url) => (
            <a
              href={url()}
              target="_blank"
              rel="noopener noreferrer"
              class="btn -me-1.5 flex-none"
              data-variant="ghost"
              data-size="sm"
              aria-label={`Open ${s().name} in a new tab`}
            >
              Open
              <IconExternal />
            </a>
          )}
        </Show>
      </header>

      <div class="grid flex-1 content-start gap-3 px-4 pt-3 pb-4 ps-5">
        <Show when={!s().has_access}>
          <p class="callout m-0 flex gap-2" data-tone="warn">
            <IconInfo class="mt-0.5 size-4 flex-none text-warn-ink" />
            <span>
              You no longer have access to {s().name}.
              <Show when={s().status !== "unlinked"}> Your account there is kept for now.</Show>
            </span>
          </p>
        </Show>
        <Show when={s().status_message}>
          {(msg) => (
            <p
              class="callout m-0"
              data-tone={s().status === "error" ? "danger" : s().status === "active" ? undefined : "warn"}
            >
              {msg()}
            </p>
          )}
        </Show>

        <dl class="kv text-[0.8125rem]">
          <Show when={s().external_id}>
            {(id) => (
              <>
                <dt>Account</dt>
                <dd>
                  <Mono>{id()}</Mono>
                </dd>
              </>
            )}
          </Show>
          <For each={s().info} keyed={(item) => item.label}>
            {(item) => (
              <>
                <dt>{item().label}</dt>
                <dd>{item().value}</dd>
              </>
            )}
          </For>
          <dt>Last synced</dt>
          <dd>
            <RelTime iso={s().last_synced_at} />
          </dd>
        </dl>
      </div>

      <Show
        when={s().can.activate || s().can.sync || s().can.delete || s().actions.length > 0}
      >
        <footer class="flex flex-wrap items-center gap-2 border-t border-line px-4 py-3 ps-5">
          <Show when={s().can.activate}>
            <Button class="btn" data-variant="primary" disabled={locked()} onClick={activate}>
              <Show when={busy() === "activate"}>
                <span class="spinner" aria-hidden="true" />
              </Show>
              {label("activate", "Activate", "Activating…")}
            </Button>
          </Show>
          <Show when={s().can.sync}>
            <Button class="btn" disabled={locked()} onClick={sync}>
              <Show when={busy() === "sync"}>
                <span class="spinner" aria-hidden="true" />
              </Show>
              {label("sync", "Sync", "Syncing…")}
            </Button>
          </Show>
          <For each={s().actions} keyed={(x) => x.id}>
            {(act) => (
              <Show
                when={act().inputs.length > 0}
                fallback={
                  <Button
                    class="btn"
                    data-variant={act().dangerous ? "danger-outline" : undefined}
                    disabled={locked()}
                    title={act().description ?? undefined}
                    onClick={() => runSimpleAction(act())}
                  >
                    <Show when={busy() === `action:${act().id}`}>
                      <span class="spinner" aria-hidden="true" />
                    </Show>
                    {act().label}
                  </Button>
                }
              >
                <ActionForm
                  serviceName={s().name}
                  action={act()}
                  disabled={locked()}
                  triggerVariant={act().dangerous ? "danger-outline" : ""}
                  onRun={(input) => runAction(act(), input, true)}
                >
                  <Show when={busy() === `action:${act().id}`}>
                    <span class="spinner" aria-hidden="true" />
                  </Show>
                  {act().label}…
                </ActionForm>
              </Show>
            )}
          </For>
          <Show when={s().can.delete}>
            <Button
              class="btn ms-auto"
              data-variant="danger-quiet"
              disabled={locked()}
              onClick={del}
            >
              <Show when={busy() === "delete"}>
                <span class="spinner" aria-hidden="true" />
              </Show>
              {label("delete", "Delete Account", "Deleting…")}
            </Button>
          </Show>
        </footer>
      </Show>
    </article>
  );
}
