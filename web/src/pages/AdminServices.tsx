import { For, Show } from "solid-js";
import { api } from "../api/client";
import type { AdminService } from "../api/types";
import { Loaded } from "../components/Loaded";
import { LoadFailure } from "../components/LoadFailure";
import { SentenceText } from "../components/SentenceText";
import { AccountTiles, HookHealth, lookAgain } from "../components/ServiceFacts";
import { Empty, PageHeader, ServiceIcon } from "../components/ui";
import { createQuery } from "../lib/query";
import { linkClick } from "../lib/router";
import { policySummary, whoMayUse } from "../lib/services";
import { createTitle } from "../lib/title";

export function AdminServices() {
  const services = createQuery(() => api.admin.services());
  createTitle(() => "Services");
  // A service nobody can use comes first; the others keep the order of the configuration.
  const broken = () => services.data()?.services.filter((s) => s.load_error) ?? [];
  const loaded = () => services.data()?.services.filter((s) => !s.load_error) ?? [];
  const title = () => {
    const [only, more] = broken();
    if (more) return `${broken().length} services don't load`;
    return only ? `${only.name} doesn't load` : "Services";
  };
  return (
    <>
      <PageHeader title={title()}>
        <Show
          when={broken().length > 0}
          fallback="Each service is one app with its script. You configure them in the YAML files."
        >
          {broken().length === 1
            ? "Its script has an error, so nobody can use it."
            : "Their scripts have errors, so nobody can use them."}
        </Show>
      </PageHeader>
      <Loaded query={services} label="Loading services" rows={5}>
        {(data) => (
          <Show
            when={data().services.length > 0}
            fallback={
              <Empty title="No services yet">
                Add one under <code>services</code> in the configuration, point it at a script and
                restart bridgerr.
              </Empty>
            }
          >
            <For each={broken()} keyed={(s) => s.id}>
              {(s) => (
                <section aria-labelledby={`service-${s().id}`}>
                  <LoadFailure
                    service={s()}
                    error={s().load_error ?? ""}
                    onCheck={() => lookAgain(services, s().id)}
                  >
                    <Identity service={s()} />
                  </LoadFailure>
                </section>
              )}
            </For>
            <Show when={loaded().length > 0}>
              <ul class="rows">
                <For each={loaded()} keyed={(s) => s.id}>
                  {(s) => (
                    <li class="service-row">
                      <Identity service={s()} />
                      <AccountTiles service={s()} />
                      <HookHealth service={s()} />
                    </li>
                  )}
                </For>
              </ul>
            </Show>
          </Show>
        )}
      </Loaded>
    </>
  );
}

function Identity(props: { service: AdminService }) {
  const s = () => props.service;
  return (
    <div class="service-identity flex min-w-0 gap-4" data-available={s().load_error ? "false" : undefined}>
      <ServiceIcon icon={s().icon} name={s().name} />
      <div class="min-w-0">
        <h2 id={`service-${s().id}`} class="wrap-anywhere">
          <a
            class="link-alone no-underline hover:underline"
            href={`/admin/services/${encodeURIComponent(s().id)}`}
            onClick={linkClick}
          >
            {s().name}
          </a>
        </h2>
        <p class="m-0 mt-1">
          <SentenceText of={whoMayUse(s())} />
        </p>
        <p class="m-0 text-ink-2">{policySummary(s())}</p>
      </div>
    </div>
  );
}
