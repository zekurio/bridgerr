import { Button } from "@ui-sdk/solid/button";
import { createSignal, For, Match, Show, Switch } from "solid-js";
import { api, ApiError, errorMessage } from "../api/client";
import type { ConnectionCheck } from "../api/types";
import { IconAlert, IconCheck } from "../components/icons";
import { Empty, ErrorState, Loading, Mono, NotAuthorised, PageHeader } from "../components/ui";
import { createQuery } from "../lib/query";

type CheckState =
  | { status: "running" }
  | { status: "done"; result: ConnectionCheck; at: number }
  | { status: "failed"; message: string };

const TYPE_LABEL = { postgres: "PostgreSQL", sqlite: "SQLite", http: "HTTP" } as const;

export function AdminConnections() {
  const conns = createQuery(() => api.admin.connections());
  const [checks, setChecks] = createSignal<Record<string, CheckState>>({});
  const err = () => {
    const s = conns.state();
    return s.status === "error" ? s : null;
  };

  const running = new Set<string>(); // plain: signal reads lag writes until flush
  const check = async (name: string) => {
    if (running.has(name)) return;
    running.add(name);
    setChecks((c) => ({ ...c, [name]: { status: "running" } }));
    try {
      const result = await api.admin.checkConnection(name);
      setChecks((c) => ({ ...c, [name]: { status: "done", result, at: Date.now() } }));
    } catch (e) {
      setChecks((c) => ({ ...c, [name]: { status: "failed", message: errorMessage(e) } }));
    } finally {
      running.delete(name);
    }
  };

  const checkAll = async () => {
    const list = conns.data()?.connections ?? [];
    await Promise.all(list.map((c) => check(c.name)));
  };

  const anyRunning = () => Object.values(checks()).some((c) => c.status === "running");

  return (
    <Show
      when={!(err()?.error instanceof ApiError && (err()!.error as ApiError).status === 403)}
      fallback={<NotAuthorised />}
    >
      <PageHeader
        title="Connections"
        aside={
          <Button
            class="btn"
            data-variant="primary"
            disabled={!conns.data() || anyRunning()}
            onClick={checkAll}
          >
            <Show when={anyRunning()}>
              <span class="spinner" aria-hidden="true" />
            </Show>
            Check all
          </Button>
        }
      >
        Databases and APIs that service scripts reach. A check opens the connection and runs a
        trivial request.
      </PageHeader>
      <Switch>
        <Match when={conns.state().status === "loading"}>
          <Loading rows={3} />
        </Match>
        <Match when={err()}>
          {(s) => <ErrorState error={s().error} onRetry={() => conns.reload()} />}
        </Match>
        <Match when={conns.data()}>
          {(d) => (
            <Show
              when={d().connections.length > 0}
              fallback={<Empty title="No connections configured" />}
            >
              <div class="panel overflow-x-auto">
                <table class="w-full min-w-[44rem] border-collapse">
                  <thead>
                    <tr class="border-b border-line bg-surface-2 text-[0.8125rem] text-ink-2">
                      <th scope="col" class="px-4 py-2 text-start font-semibold">Name</th>
                      <th scope="col" class="px-4 py-2 text-start font-semibold">Target</th>
                      <th scope="col" class="px-4 py-2 text-start font-semibold">Used by</th>
                      <th scope="col" class="w-[30%] px-4 py-2 text-start font-semibold">Result</th>
                      <th scope="col" class="px-4 py-2"><span class="sr-only">Check</span></th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-line">
                    <For each={d().connections} keyed={(c) => c.name}>
                      {(c) => (
                        <tr class="align-top">
                          <th scope="row" class="px-4 py-3 text-start font-normal">
                            <Mono class="font-semibold">{c().name}</Mono>
                            <div class="text-[0.8125rem] text-ink-3">{TYPE_LABEL[c().type]}</div>
                          </th>
                          <td class="px-4 py-3">
                            <Mono class="text-ink-2">{c().target}</Mono>
                          </td>
                          <td class="px-4 py-3">
                            <For each={c().services} fallback={<span class="text-ink-3">Nothing</span>}>
                              {(s) => <span class="chip me-1">{s}</span>}
                            </For>
                          </td>
                          <td class="px-4 py-3 text-[0.8125rem]" aria-live="polite">
                            <CheckResult state={checks()[c().name]} />
                          </td>
                          <td class="px-4 py-3 text-end">
                            <Button
                              class="btn"
                              data-size="sm"
                              disabled={checks()[c().name]?.status === "running"}
                              onClick={() => check(c().name)}
                              aria-label={`Check ${c().name}`}
                            >
                              Check
                            </Button>
                          </td>
                        </tr>
                      )}
                    </For>
                  </tbody>
                </table>
              </div>
            </Show>
          )}
        </Match>
      </Switch>
    </Show>
  );
}

function CheckResult(props: { state: CheckState | undefined }) {
  return (
    <Switch fallback={<span class="text-ink-3">Not checked</span>}>
      <Match when={props.state?.status === "running"}>
        <span class="inline-flex items-center gap-2 text-ink-2">
          <span class="spinner" aria-hidden="true" /> Checking…
        </span>
      </Match>
      <Match when={props.state?.status === "failed" && props.state}>
        {(s) => (
          <span class="text-danger">
            Couldn't run the check: {(s() as { message: string }).message}
          </span>
        )}
      </Match>
      <Match when={props.state?.status === "done" && props.state}>
        {(s) => {
          const r = () => (s() as { result: ConnectionCheck }).result;
          return (
            <div class="grid gap-1">
              <span class="inline-flex flex-wrap items-center gap-2">
                <span class="status" data-status={r().ok ? "active" : "error"}>
                  {r().ok ? <IconCheck /> : <IconAlert />}
                  {r().ok ? "Reachable" : "Failed"}
                </span>
                <span class="tnum text-ink-3">{r().latency_ms} ms</span>
              </span>
              <Show when={r().error}>
                <Mono class="text-danger">{r().error}</Mono>
              </Show>
            </div>
          );
        }}
      </Match>
    </Switch>
  );
}
