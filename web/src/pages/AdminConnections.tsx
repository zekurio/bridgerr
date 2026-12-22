import { Button } from "@ui-sdk/solid/button";
import { createMemo, createSignal, For, Show } from "solid-js";
import { api } from "../api/client";
import type { AdminService, ConnectionView } from "../api/types";
import { ConnectionRow } from "../components/ConnectionRow";
import { Loaded } from "../components/Loaded";
import { Empty, Mono, PageHeader } from "../components/ui";
import { createChecks } from "../lib/checks";
import { plural } from "../lib/format";
import { createQuery } from "../lib/query";
import { linkClick } from "../lib/router";
import { aliasesOf } from "../lib/services";
import { createTitle } from "../lib/title";

export function AdminConnections() {
  const connections = createQuery(() => api.admin.connections());
  const services = createQuery(() => api.admin.services());
  const checks = createChecks(connections);
  const [said, setSaid] = createSignal("");
  createTitle(() => "Connections");

  const list = () => connections.data()?.connections ?? [];
  // What failed comes first. The order is that of the first look, so that a check moves nothing.
  const order = createMemo<string[]>((last) => {
    if (last?.length) return last;
    const failed = (c: ConnectionView) => (c.last_check?.ok === false ? 0 : 1);
    return [...list()].sort((a, b) => failed(a) - failed(b)).map((c) => c.name);
  });
  const ordered = () => [...list()].sort((a, b) => order().indexOf(a.name) - order().indexOf(b.name));
  const title = () => {
    const failed = list().filter((c) => c.last_check?.ok === false);
    if (failed.length > 1) return `${failed.length} connections failed their check`;
    return failed[0] ? `${failed[0].name} failed its check` : "Connections";
  };

  const checkAll = async () => {
    setSaid("");
    const results = await Promise.all(list().map((c) => checks.run(c.name)));
    const good = results.filter((r) => r?.ok).length;
    setSaid(
      good === results.length
        ? "All connections are reachable."
        : `${good} of ${plural(results.length, "connection")} are reachable.`,
    );
  };

  return (
    <>
      <PageHeader
        title={title()}
        aside={
          <Show when={list().length > 0}>
            <Button
              class="btn"
              data-variant="primary"
              pendingAnnouncement="Checking all connections"
              onClick={checkAll}
            >
              {(s) => (
                <>
                  <Show when={s.pending}>
                    <span class="spinner" aria-hidden="true" />
                  </Show>
                  Check all
                </>
              )}
            </Button>
          </Show>
        }
      >
        The databases and APIs your scripts use. A check connects once and changes nothing.
      </PageHeader>
      <p class="sr-only" role="status">
        {said()}
      </p>
      <Loaded query={connections} label="Loading connections" rows={4}>
        {(data) => (
          <Show
            when={data().connections.length > 0}
            fallback={
              <Empty title="No connections yet">
                Scripts reach databases and APIs only through <code>connections</code> in the
                configuration.
              </Empty>
            }
          >
            <h2 class="sr-only">All connections</h2>
            <ul class="rows">
              <For each={ordered()} keyed={(c) => c.name}>
                {(c) => (
                  <ConnectionRow connection={c()} checks={checks}>
                    <UsedBy connection={c()} services={services.data()?.services ?? []} />
                  </ConnectionRow>
                )}
              </For>
            </ul>
          </Show>
        )}
      </Loaded>
    </>
  );
}

function UsedBy(props: { connection: ConnectionView; services: AdminService[] }) {
  const service = (id: string) => props.services.find((s) => s.id === id);
  return (
    <Show when={props.connection.services.length > 0} fallback="No service uses it">
      Used by{" "}
      <For each={props.connection.services}>
        {(id, i) => (
          <>
            {i() > 0 ? ", " : ""}
            <a class="link" href={`/admin/services/${encodeURIComponent(id)}`} onClick={linkClick}>
              {service(id)?.name ?? id}
            </a>
            <For each={aliasesOf(service(id), props.connection.name)}>
              {(alias, n) => (
                <>
                  {n() > 0 ? " and " : " as "}
                  <Mono>{alias}</Mono>
                </>
              )}
            </For>
          </>
        )}
      </For>
    </Show>
  );
}
