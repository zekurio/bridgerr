// Everything about one app: its state, what you can do there, and what happened.
import { Button } from "@ui-sdk/solid/button";
import { createEffect, For, Match, Show, Switch, untrack } from "solid-js";
import { api, ApiError, errorMessage } from "../api/client";
import type {
  ActionDef,
  ActionInputValue,
  HistoryBy,
  HistoryEntry,
  OperationResult,
  ServiceView,
} from "../api/types";
import { rescueFocus } from "../lib/focus";
import { eventText, failedEventText } from "../lib/format";
import { createQuery } from "../lib/query";
import { dueTime } from "../lib/time";
import { ActionForm } from "./ActionForm";
import { AuditRef } from "./AuditRef";
import { ask } from "./confirm";
import { IconExternal } from "./icons";
import { collectSecrets, revealSecrets } from "./secrets";
import { notify } from "./toasts";
import { ErrorState, Mono, RelTime, StatusBadge } from "./ui";

export type Work = "activate" | "sync" | "delete" | `action:${string}`;

/** Why the last thing somebody tried with an app didn't work. */
export interface Problem {
  title: string;
  message: string;
  auditId: number | undefined;
}

export interface AppPanelProps {
  service: ServiceView;
  idpName: string;
  /** What is running on this app. It outlives the panel, which closes and switches apps. */
  work: Work | undefined;
  /** Claims the app for one operation; false when another one is still running. */
  begin: (id: string, work: Work) => boolean;
  end: (id: string) => void;
  problem: Problem | undefined;
  onProblem: (id: string, problem: Problem) => void;
  onUpdate: (s: ServiceView) => void;
}

export function AppPanel(props: AppPanelProps) {
  const s = () => props.service;
  const locked = () => props.work !== undefined;
  const linked = () => s().status !== "unlinked";
  const failed = () => s().status === "error";
  // Adapters put the name people know themselves by first; the raw id is further down.
  const accountName = () => (linked() ? s().info[0]?.value : undefined);
  // There is something to open once there is an account that works.
  const url = () => (s().external_id !== null && s().status !== "suspended" ? s().url : null);

  /** One explanation at most: the server's says more than ours. */
  const note = () => {
    const due = s().delete_at;
    if (due) {
      const goes = `The account and what is in it will be deleted ${dueTime(due)}, unless you get access again.`;
      return [s().status_message, goes].filter(Boolean).join(" ");
    }
    if (s().status_message) return s().status_message;
    if (!s().available)
      return linked()
        ? "An administrator needs to fix this app's setup. Until then nothing about your account changes."
        : "An administrator needs to fix this app's setup before you can use it.";
    if (!s().has_access)
      return linked()
        ? `You no longer have access to ${s().name}. Your account there is kept for now.`
        : `You no longer have access to ${s().name}.`;
    return null;
  };

  /**
   * Run an operation; replaces the service from the response either way.
   * With `inForm`, errors are rethrown, so that the open form shows them and
   * keeps what the person typed.
   */
  async function perform(
    work: Work,
    run: () => Promise<OperationResult>,
    done: string,
    failure: string,
    inForm = false,
  ): Promise<void> {
    const id = s().id;
    const { begin, end, onUpdate, onProblem } = props;
    if (!begin(id, work)) return;
    try {
      const r = await run();
      onUpdate(r.service);
      if (r.secrets.length) {
        revealSecrets([{ id: r.secrets_id, serviceName: r.service.name, secrets: r.secrets }]);
      }
      notify.success(r.message ?? done);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.body?.service) onUpdate(err.body.service);
        if (err.status === 401 && !inForm) return;
      }
      const found = collectSecrets(); // the app may have changed all the same
      if (!(err instanceof ApiError && err.body)) {
        // Only the answer got lost. With a new password from it, the rest worked too.
        const inTime = new Promise<string[]>((done) => setTimeout(done, 5000, []));
        if ((await Promise.race([found, inTime])).includes(id)) {
          const list = await api.services().catch(() => null);
          const now = list?.services.find((x) => x.id === id);
          if (now) onUpdate(now);
          return;
        }
      }
      if (inForm) throw err;
      onProblem(id, {
        title: failure,
        message: errorMessage(err),
        auditId: err instanceof ApiError ? err.auditId : undefined,
      });
    } finally {
      end(id);
      rescueFocus(); // the button may be gone, like Delete account
    }
  }

  const activate = () => {
    const { id, name } = s();
    return perform(
      "activate",
      () => api.activate(id),
      `Your ${name} account is ready`,
      `Couldn't set up your ${name} account`,
    );
  };

  const sync = () => {
    const { id, name } = s();
    return perform(
      "sync",
      () => api.sync(id),
      `Your ${name} account is up to date`,
      `Couldn't check ${name}`,
    );
  };

  const del = async () => {
    const { id, name } = s();
    const ok = await ask({
      title: `Delete your ${name} account?`,
      description: `This deletes the account in ${name} and what you keep there. You can set up a new, empty account later.`,
      confirmLabel: "Delete account",
      danger: true,
    });
    if (!ok) return;
    await perform(
      "delete",
      () => api.deleteAccount(id),
      `Your ${name} account was deleted`,
      `Couldn't delete your ${name} account`,
    );
  };

  const runAction = (a: ActionDef, input: Record<string, ActionInputValue>, inForm = false) => {
    const { id } = s();
    return perform(
      `action:${a.id}`,
      () => api.runAction(id, a.id, input),
      `${a.label}: done`,
      `${a.label} didn't work`,
      inForm,
    );
  };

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

  const Label = (p: { action: ActionDef }) => (
    <>
      {p.action.label}
      <Show when={p.action.description}>
        <small>{p.action.description}</small>
      </Show>
    </>
  );

  const variantOf = (a: ActionDef) => (a.dangerous ? "danger-outline" : undefined);

  return (
    <>
      <p class="m-0 mt-2 text-ink-2">
        {s().description}
        <Show when={s().status === "active" && accountName()}>
          {(name) => (
            <>
              {s().description ? sentenceEnd(s().description ?? "") : ""}
              You are <strong class="text-ink wrap-anywhere">{name()}</strong> there.
            </>
          )}
        </Show>
      </p>

      <Show when={linked() && s().status !== "active"}>
        <p class="m-0 mt-3 flex flex-wrap items-center gap-x-1.5">
          <StatusBadge status={s().status} />
          <Show when={accountName()}>
            {(name) => (
              <span class="text-ink-2 wrap-anywhere">
                as <span class="text-ink">{name()}</span>
              </span>
            )}
          </Show>
        </p>
      </Show>
      <Show
        when={props.problem}
        fallback={
          <Show when={note()}>
            {(text) => (
              <p class="callout m-0 mt-3" data-tone={failed() ? "danger" : undefined}>
                {text()}
              </p>
            )}
          </Show>
        }
      >
        {(problem) => (
          <div class="callout mt-3" data-tone="danger" role="alert">
            <p class="m-0 font-semibold">{problem().title}</p>
            {/* When the account is in trouble now, its own explanation says what to do. */}
            <p class="m-0 wrap-anywhere">{(failed() && s().status_message) || problem().message}</p>
            <Show when={problem().auditId}>
              {(id) => (
                <p class="m-0 text-ink-2">
                  Reference: <AuditRef id={id()} />
                </p>
              )}
            </Show>
          </div>
        )}
      </Show>

      <div class="stack">
        <Show when={s().can.activate}>
          <Button
            class="btn"
            data-variant={s().needs_admin ? undefined : "primary"}
            disabled={locked()}
            focusableWhenDisabled
            onClick={activate}
          >
            <Working when={props.work === "activate"} label="Setting up your account">
              {failed() ? "Try again" : "Set up account"}
            </Working>
          </Button>
        </Show>
        <Show when={failed() && s().can.sync}>
          <Button
            class="btn"
            data-variant={s().needs_admin ? undefined : "primary"}
            disabled={locked()}
            focusableWhenDisabled
            onClick={sync}
          >
            <Working when={props.work === "sync"} label="Trying again">
              Try again
            </Working>
          </Button>
        </Show>
        <Show when={url()}>
          {(href) => (
            <a
              href={href()}
              target="_blank"
              rel="noopener noreferrer"
              class="btn"
              data-variant={s().status === "active" || s().status === "out_of_sync" ? "primary" : undefined}
            >
              Open {s().name}
              <span class="sr-only"> in a new tab</span>
              <IconExternal />
            </a>
          )}
        </Show>
        <For each={s().actions} keyed={(x) => x.id}>
          {(a) => (
            <Show
              when={a().inputs.length > 0}
              fallback={
                <Button
                  class="btn"
                  data-size="row"
                  data-variant={variantOf(a())}
                  disabled={locked()}
                  focusableWhenDisabled
                  onClick={() => runSimpleAction(a())}
                >
                  <Label action={a()} />
                </Button>
              }
            >
              <ActionForm
                serviceName={s().name}
                action={a()}
                disabled={locked()}
                triggerVariant={variantOf(a())}
                triggerSize="row"
                onRun={(input) => runAction(a(), input, true)}
              >
                <Label action={a()} />
              </ActionForm>
            </Show>
          )}
        </For>
      </div>

      <Show when={linked()}>
        <History service={s()} idpName={props.idpName} />
      </Show>
      <Show when={s().external_id !== null}>
        <section class="detail-part">
          <h3>Your account</h3>
          <dl class="kv">
            <For each={s().info} keyed={(item) => item.label}>
              {(item) => (
                <>
                  <dt>{item().label}</dt>
                  <dd>{item().value}</dd>
                </>
              )}
            </For>
            <Show when={s().external_id}>
              {(id) => (
                <>
                  <dt>Account ID</dt>
                  <dd>
                    <Mono>{id()}</Mono>
                  </dd>
                </>
              )}
            </Show>
            <dt>Last checked</dt>
            <dd>
              <RelTime iso={s().last_synced_at} />
            </dd>
          </dl>
          <div class="mt-4 flex flex-wrap gap-2">
            <Show when={s().can.sync && !failed()}>
              <Button class="btn" data-size="sm" disabled={locked()} focusableWhenDisabled onClick={sync}>
                <Working when={props.work === "sync"} label="Checking">
                  Check now
                </Working>
              </Button>
            </Show>
            <Show when={s().can.delete}>
              <Button
                class="btn"
                data-size="sm"
                data-variant="danger-quiet"
                disabled={locked()}
                focusableWhenDisabled
                onClick={del}
              >
                <Working when={props.work === "delete"} label="Deleting">
                  Delete account
                </Working>
              </Button>
            </Show>
          </div>
        </section>
      </Show>
    </>
  );
}

/** Descriptions come from the configuration, with or without a full stop. */
const sentenceEnd = (text: string) => (/[.!?]$/.test(text.trim()) ? " " : ". ");

function Working(props: { when: boolean; label: string; children: string }) {
  return (
    <Show when={props.when} fallback={props.children}>
      <span class="spinner" aria-hidden="true" />
      {props.label}
    </Show>
  );
}

/** The latest five lines. The same thing several times in a row, like an hourly retry, is one. */
function foldSame(entries: HistoryEntry[]): (HistoryEntry & { times: number })[] {
  const lines: (HistoryEntry & { times: number })[] = [];
  for (const e of entries) {
    const last = lines.at(-1);
    if (last && last.event === e.event && last.outcome === e.outcome && last.by === e.by)
      last.times++;
    else lines.push({ ...e, times: 1 });
  }
  return lines.slice(0, 5);
}

/** What happened to the account, in words that need no knowledge of hooks. */
function History(props: { service: ServiceView; idpName: string }) {
  // The panel is made anew for each app, so the id never changes under this.
  const id = untrack(() => props.service.id);
  const history = createQuery(() => api.history(id), { lazy: true });
  // Every operation hands the panel a new service, and leaves a line here.
  createEffect(
    () => props.service,
    () => void history.reload(),
  );
  const text = (event: string) => {
    const what = eventText(event, props.service.actions);
    return event.startsWith("action:") ? `"${what}" used` : what;
  };
  const times = (n: number) => (n > 1 ? `, ${n} times` : "");
  const failure = () => {
    const st = history.state();
    return st.status === "error" ? st.error : null;
  };
  const by = (who: HistoryBy) => {
    if (who === "identity") return `after a change in ${props.idpName}`;
    return {
      you: "by you",
      admin: "by an administrator",
      sign_in: "when you signed in",
      system: "automatically",
    }[who];
  };
  return (
    <section class="detail-part">
      <h3>Lately</h3>
      <Switch>
        <Match when={history.state().status === "loading"}>
          <div class="skeleton h-16" />
        </Match>
        <Match when={history.state().status === "error"}>
          <ErrorState error={failure()} title="Couldn't load the history" onRetry={history.reload} />
        </Match>
        <Match when={history.data()?.entries.length === 0}>
          <p class="m-0 text-ink-2">Nothing recorded yet.</p>
        </Match>
        <Match when={history.data()}>
          {(h) => (
            <ul class="events">
              <For each={foldSame(h().entries)}>
                {(e) => (
                  <li>
                    <Show
                      when={e.outcome === "error"}
                      fallback={
                        <span>
                          {text(e.event)} {by(e.by)}
                          {times(e.times)}
                        </span>
                      }
                    >
                      <span class="text-danger">
                        {failedEventText(e.event, props.service.actions)}
                        {times(e.times)}
                      </span>
                    </Show>
                    <RelTime iso={e.ts} />
                  </li>
                )}
              </For>
            </ul>
          )}
        </Match>
      </Switch>
    </section>
  );
}
