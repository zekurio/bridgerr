import { For, Match, onSettled, Switch } from "solid-js";
import { api } from "../api/client";
import type { Me, ServiceView } from "../api/types";
import { revealSecrets } from "../components/secrets";
import { ServiceCard } from "../components/ServiceCard";
import { Empty, ErrorState, Loading, PageHeader } from "../components/ui";
import { createQuery } from "../lib/query";

export function Portal(props: { me: Me }) {
  const services = createQuery(() => api.services(), { lazy: true });

  onSettled(() => {
    // Load services first, then collect secrets nobody has seen yet (delivered once).
    void services.reload().then(() =>
      api.pendingSecrets().then(
        (p) =>
          revealSecrets(p.items.map((i) => ({ serviceName: i.service_name, secrets: i.secrets }))),
        () => {
          /* a failure here only means there is nothing to show now */
        },
      ),
    );
  });

  const replace = (next: ServiceView) =>
    services.set((list) => ({
      services: list.services.map((x) => (x.id === next.id ? next : x)),
    }));

  return (
    <>
      <PageHeader title="Your services">
        Accounts bridgerr keeps for you in apps that can't sign you in through{" "}
        {props.me.idp_name}.
      </PageHeader>
      <Switch>
        <Match when={services.state().status === "loading"}>
          <Loading label="Loading your services…" />
        </Match>
        <Match when={(() => { const st = services.state(); return st.status === "error" ? st : null; })()}>
          {(st) => <ErrorState error={st().error} onRetry={() => services.reload()} />}
        </Match>
        <Match when={services.data()}>
          {(data) => (
            <Switch>
              <Match when={data().services.length === 0}>
                <Empty title="No services for you yet">
                  When an administrator gives your groups access to an app, it shows up here
                  and you can activate your account.
                </Empty>
              </Match>
              <Match when={true}>
                <div class="grid gap-4 [grid-template-columns:repeat(auto-fill,minmax(min(100%,23rem),1fr))]">
                  <For each={data().services} keyed={(x) => x.id}>
                    {(svc) => <ServiceCard service={svc()} onUpdate={replace} />}
                  </For>
                </div>
              </Match>
            </Switch>
          )}
        </Match>
      </Switch>
    </>
  );
}
