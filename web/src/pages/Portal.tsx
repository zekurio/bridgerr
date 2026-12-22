import {
  Drawer,
  DrawerBackdrop,
  DrawerClose,
  DrawerContent,
  DrawerHandle,
  DrawerTitle,
} from "@ui-sdk/solid/drawer";
import { createMemo, createSignal, For, Match, onSettled, Show, Switch } from "solid-js";
import { api } from "../api/client";
import type { Me, ServiceView } from "../api/types";
import { AppPanel, type Problem, type Work } from "../components/AppPanel";
import { IconX } from "../components/icons";
import { collectSecrets } from "../components/secrets";
import { notify } from "../components/toasts";
import { ErrorState, ServiceTile } from "../components/ui";
import { STATUS_LABEL } from "../lib/format";
import { portalHeadline } from "../lib/headline";
import { createQuery } from "../lib/query";
import { location, navigate } from "../lib/router";
import { createTitle } from "../lib/title";

/** Below this width the chosen app opens in a drawer. The same number is in styles/portal.css. */
const NARROW = window.matchMedia("(max-width: 60rem)");

export function Portal(props: { me: Me }) {
  const services = createQuery(() => api.services(), { lazy: true });
  createTitle(() => "Your apps");

  const [narrow, setNarrow] = createSignal(NARROW.matches);
  onSettled(() => {
    const update = () => setNarrow(NARROW.matches);
    NARROW.addEventListener("change", update);
    return () => NARROW.removeEventListener("change", update);
  });

  onSettled(() => {
    void services.reload().then(collectSecrets);
    // An answer that got lost on the way may have had a password in it.
    window.addEventListener("online", collectSecrets);
    return () => window.removeEventListener("online", collectSecrets);
  });

  const replace = (next: ServiceView) =>
    services.set((list) => ({
      services: list.services.map((x) => (x.id === next.id ? next : x)),
    }));

  // The panel shows what went wrong. Somebody who has moved on to another app gets a toast.
  const [problems, setProblems] = createSignal<Record<string, Problem>>({});
  const onProblem = (id: string, problem: Problem) => {
    setProblems((p) => ({ ...p, [id]: problem }));
    if (chosen()?.id !== id) notify.error(new Error(problem.message), problem.title);
  };

  // What is running, per app. The set decides, because signal reads lag writes until flush.
  const [working, setWorking] = createSignal<Record<string, Work>>({});
  const claimed = new Set<string>();
  const begin = (id: string, work: Work) => {
    if (claimed.has(id)) return false;
    claimed.add(id);
    setProblems(({ [id]: _, ...rest }) => rest);
    setWorking((w) => ({ ...w, [id]: work }));
    return true;
  };
  const end = (id: string) => {
    claimed.delete(id);
    setWorking(({ [id]: _, ...rest }) => rest);
  };

  // The chosen app is in the address, so a link can lead to it and Back closes the drawer.
  const list = () => services.data()?.services ?? [];
  const asked = createMemo(() => {
    const id = new URLSearchParams(location().search).get("app");
    return list().find((s) => s.id === id);
  });
  // Beside the grid there is always room for one: what failed, or else what works.
  const chosen = createMemo(
    () =>
      asked() ??
      (narrow()
        ? undefined
        : (list().find((s) => s.status === "error") ??
          list().find((s) => s.status === "active") ??
          list()[0])),
  );

  let opened = false; // this page added the history entry that closing takes back
  let heading: HTMLHeadingElement | undefined;
  const choose = (id: string, byKeyboard: boolean) => {
    const to = `/?app=${encodeURIComponent(id)}`;
    if (narrow()) {
      opened = true;
      navigate(to, { keepScroll: true });
      return;
    }
    navigate(to, { replace: true });
    // The panel is far away in the tab order, so take the keyboard there.
    if (byKeyboard) requestAnimationFrame(() => heading?.focus());
  };
  const close = () => {
    if (opened) window.history.back();
    else navigate("/", { replace: true });
    opened = false;
  };

  // The drawer keeps showing the app it held while it slides out.
  const held = createMemo<ServiceView | undefined>((last) => asked() ?? last);

  const Panel = (p: { service: ServiceView }) => (
    <AppPanel
      service={p.service}
      idpName={props.me.idp_name}
      work={working()[p.service.id]}
      begin={begin}
      end={end}
      problem={problems()[p.service.id]}
      onProblem={onProblem}
      onUpdate={replace}
    />
  );

  return (
    <div class="portal" style={{ "--apps": String(list().length || 3) }}>
      <Switch>
        <Match when={services.state().status === "loading"}>
          <div class="wide" role="status">
            <span class="sr-only">Loading your apps</span>
            <div class="skeleton h-16 w-72" />
          </div>
        </Match>
        <Match when={(() => { const st = services.state(); return st.status === "error" ? st : null; })()}>
          {(st) => (
            <>
              <h1>Your apps</h1>
              <div class="wide">
                <ErrorState error={st().error} onRetry={() => services.reload()} />
              </div>
            </>
          )}
        </Match>
        <Match when={list().length === 0}>
          <h1>No apps yet</h1>
          <p class="wide m-0 max-w-[52ch] text-ink-2">
            Apps appear here once one of your groups in {props.me.idp_name} gets access. If you
            expected one, ask whoever runs this server.
          </p>
          <div class="apps" aria-hidden="true">
            <For each={[1, 2, 3]}>{() => <span class="tile" />}</For>
          </div>
        </Match>
        <Match when={services.data()}>
          <h1>{portalHeadline(props.me.user, list())}</h1>
          <ul class="apps">
            <For each={list()} keyed={(x) => x.id}>
              {(s) => (
                <li>
                  <App
                    service={s()}
                    work={working()[s().id]}
                    current={chosen()?.id === s().id}
                    popup={narrow()}
                    onChoose={(byKeyboard) => choose(s().id, byKeyboard)}
                  />
                </li>
              )}
            </For>
          </ul>
          <Show
            when={narrow()}
            fallback={
              <Show when={chosen()?.id} keyed>
                <section
                  class="sheet detail"
                  aria-labelledby="app-h"
                  onKeyDown={(e) => {
                    if (e.key !== "Escape" || e.defaultPrevented) return;
                    document.querySelector<HTMLElement>('.app[aria-current="true"]')?.focus();
                  }}
                >
                  <h2 id="app-h" data-landing tabindex={-1} ref={(el) => (heading = el)}>
                    {chosen()?.name}
                  </h2>
                  <Show when={chosen()}>{(s) => <Panel service={s()} />}</Show>
                </section>
              </Show>
            }
          >
            <Drawer
              open={asked() !== undefined}
              onOpenChange={(open) => {
                if (!open) close();
              }}
            >
              <DrawerBackdrop class="drawer-backdrop" />
              <DrawerContent class="drawer" initialFocus="[data-landing]">
                <DrawerHandle class="drawer-handle" aria-hidden="true" tabindex={-1} />
                <div class="detail">
                  <div class="detail-head">
                    <DrawerTitle data-landing tabindex={-1}>
                      {held()?.name}
                    </DrawerTitle>
                    <DrawerClose class="btn" data-variant="ghost" data-size="icon" aria-label="Close">
                      <IconX />
                    </DrawerClose>
                  </div>
                  <Show when={held()?.id} keyed>
                    <Show when={list().find((x) => x.id === held()?.id)}>
                      {(s) => <Panel service={s()} />}
                    </Show>
                  </Show>
                </div>
              </DrawerContent>
            </Drawer>
          </Show>
        </Match>
      </Switch>
    </div>
  );
}

function App(props: {
  service: ServiceView;
  work: Work | undefined;
  current: boolean;
  popup: boolean;
  onChoose: (byKeyboard: boolean) => void;
}) {
  const s = () => props.service;
  const state = () => {
    if (props.work === "activate") return "Setting up";
    if (props.work === "delete") return "Deleting";
    if (props.work === "sync") return "Checking";
    if (props.work) return "Working on it";
    if (s().status === "active") return s().info[0]?.value ?? STATUS_LABEL.active;
    if (s().status !== "unlinked") return STATUS_LABEL[s().status];
    if (!s().available) return "Unavailable";
    // Without an account, only a hold has something to explain.
    if (s().status_message) return "On hold";
    return s().can.activate ? "Set up" : STATUS_LABEL.unlinked;
  };
  return (
    <button
      type="button"
      class="app"
      data-status={s().status}
      data-available={s().available ? undefined : "false"}
      data-can={!props.work && s().can.activate && s().status === "unlinked" ? "activate" : undefined}
      aria-current={props.current ? "true" : undefined}
      aria-haspopup={props.popup ? "dialog" : undefined}
      aria-busy={props.work ? "true" : undefined}
      onClick={(e) => props.onChoose(e.detail === 0)}
    >
      <ServiceTile icon={s().icon} name={s().name} />
      <span class="app-name">{s().name}</span>
      <span class="app-state">
        <Show when={s().status === "active" && !props.work}>
          <span class="sr-only">Connected as </span>
        </Show>
        {state()}
      </span>
    </button>
  );
}
