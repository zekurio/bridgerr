import type { JSX } from "@solidjs/web";
import { Button } from "@ui-sdk/solid/button";
import { createSignal, Match, Show, Switch } from "solid-js";
import type { ConnectionView } from "../api/types";
import type { Checks } from "../lib/checks";
import { absoluteTime, duration, momentTime } from "../lib/time";
import { IconCheck } from "./icons";
import { StatusGlyph } from "./Mark";
import { Trace } from "./Trace";
import { Mono } from "./ui";

const TYPE_LABEL: Record<ConnectionView["type"], string> = {
  postgres: "PostgreSQL",
  sqlite: "SQLite",
  http: "HTTP",
};

/** One connection with its last check and a button to run the next. */
export function ConnectionRow(props: {
  connection: ConnectionView;
  checks: Checks;
  children?: JSX.Element;
}) {
  const c = () => props.connection;
  const running = () => props.checks.running(c().name);
  // Only a check somebody asked for is read out, not the results a page starts with.
  const [said, setSaid] = createSignal("");
  const check = async () => {
    const name = c().name;
    setSaid("");
    const result = await props.checks.run(name);
    if (result)
      setSaid(
        `${name} ${!result.ok ? "failed the check" : result.error ? "is reachable, with a warning" : "is reachable"}`,
      );
  };
  return (
    <li>
      <span class="sr-only" role="status">
        {said()}
      </span>
      <div class="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
        <div class="min-w-0 flex-1 basis-60">
          <h3 class="wrap-anywhere">{c().name}</h3>
          <p class="m-0 mt-0.5 text-ink-2">
            {TYPE_LABEL[c().type]} at <Mono>{c().target}</Mono>
          </p>
          <Show when={props.children}>
            <p class="m-0 mt-0.5 text-ink-2">{props.children}</p>
          </Show>
        </div>
        <div class="flex min-w-0 flex-wrap items-center justify-between gap-x-4 gap-y-2 max-sm:basis-full">
          <LastCheck of={c()} running={running()} />
          <Button
            class="btn"
            data-size="sm"
            aria-label={`Check ${c().name}`}
            pendingAnnouncement={`Checking ${c().name}`}
            onClick={check}
          >
            <Show when={running()}>
              <span class="spinner" aria-hidden="true" />
            </Show>
            Check
          </Button>
        </div>
      </div>
      <Show when={c().last_check?.error}>
        {(error) => (
          <div class="callout mt-3" data-tone={c().last_check?.ok ? "warn" : "danger"}>
            <Trace
              text={error()}
              label={`${c().last_check?.ok ? "Warning about" : "Error of"} ${c().name}`}
            />
          </div>
        )}
      </Show>
      <Show when={props.checks.notRun(c().name)}>
        {(reason) => (
          <p class="callout m-0 mt-3" data-tone="danger" role="alert">
            The check didn't run. {reason()}
          </p>
        )}
      </Show>
    </li>
  );
}

function LastCheck(props: { of: ConnectionView; running: boolean }) {
  return (
    <Switch fallback={<span class="text-ink-3">Not checked yet</span>}>
      <Match when={props.of.last_check}>
        {(last) => (
          <span class="flex items-center gap-x-3 max-sm:flex-col max-sm:items-start">
            <span class="status" data-status={last().ok ? "active" : "error"}>
              <Show when={last().ok} fallback={<StatusGlyph status="error" />}>
                <IconCheck class="glyph fill-none" />
              </Show>
              {!last().ok ? "Failed" : last().error ? "Reachable, but read this" : "Reachable"}
            </span>
            <span class="tnum text-ink-2">
              {duration(last().latency_ms)},{" "}
              <time datetime={last().checked_at} title={absoluteTime(last().checked_at)}>
                {momentTime(last().checked_at)}
              </time>
            </span>
          </span>
        )}
      </Match>
      <Match when={props.running}>
        <span class="text-ink-2">Checking</span>
      </Match>
    </Switch>
  );
}
