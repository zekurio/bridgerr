import type { JSX } from "@solidjs/web";
import { Button } from "@ui-sdk/solid/button";
import { createSignal, Match, Show, Switch } from "solid-js";
import { ApiError, errorMessage } from "../api/client";
import { linkClick } from "../lib/router";
import type { LinkStatus } from "../api/types";
import { initial, isEmoji, STATUS_LABEL } from "../lib/format";
import { absoluteTime, relativeTime } from "../lib/time";
import { IconAlert, IconCheck, IconPause, IconSyncOff, IconUnlinked } from "./icons";

export function StatusIcon(props: { status: LinkStatus }) {
  return (
    <Switch>
      <Match when={props.status === "active"}>
        <IconCheck />
      </Match>
      <Match when={props.status === "suspended"}>
        <IconPause />
      </Match>
      <Match when={props.status === "out_of_sync"}>
        <IconSyncOff />
      </Match>
      <Match when={props.status === "error"}>
        <IconAlert />
      </Match>
      <Match when={props.status === "unlinked"}>
        <IconUnlinked />
      </Match>
    </Switch>
  );
}

export function StatusBadge(props: { status: LinkStatus; held?: boolean }) {
  return (
    <span class="status" data-status={props.status}>
      <StatusIcon status={props.status} />
      {STATUS_LABEL[props.status]}
      <Show when={props.held}>
        <span class="font-normal opacity-80">(held)</span>
      </Show>
    </span>
  );
}

export function ServiceIcon(props: { icon: string | null; name: string; size?: "sm" | "md" }) {
  const [broken, setBroken] = createSignal(false);
  const box = () =>
    props.size === "sm" ? "size-7 text-base rounded-md" : "size-10 text-xl rounded-lg";
  return (
    <span
      class={[
        "grid flex-none place-items-center overflow-hidden border border-line bg-surface-2 font-semibold text-ink-2 select-none",
        box(),
      ]}
      aria-hidden="true"
    >
      <Switch fallback={<span class="text-[0.8em]">{initial(props.name)}</span>}>
        <Match when={props.icon && isEmoji(props.icon) && props.icon}>
          {(icon) => <span class="leading-none">{icon()}</span>}
        </Match>
        <Match when={props.icon && !broken() && props.icon}>
          {(src) => (
            <img
              src={src()}
              alt=""
              class="size-full object-contain p-1"
              onError={() => setBroken(true)}
            />
          )}
        </Match>
      </Switch>
    </span>
  );
}

export function RelTime(props: { iso: string | null; fallback?: string }) {
  return (
    <Show when={props.iso} fallback={<span class="text-ink-3">{props.fallback ?? "Never"}</span>}>
      {(iso) => (
        <time datetime={iso()} title={absoluteTime(iso())} class="tnum">
          {relativeTime(iso())}
        </time>
      )}
    </Show>
  );
}

export function Loading(props: { label?: string; rows?: number }) {
  return (
    <div role="status" aria-live="polite" class="flex flex-col gap-3 py-2">
      <span class="sr-only">{props.label ?? "Loading…"}</span>
      {Array.from({ length: props.rows ?? 3 }, () => (
        <div class="skeleton h-14" aria-hidden="true" />
      ))}
    </div>
  );
}

export function ErrorState(props: { error: unknown; onRetry?: () => unknown; title?: string }) {
  return (
    <div role="alert" class="callout flex flex-wrap items-start gap-3" data-tone="danger">
      <IconAlert class="mt-0.5 size-4 flex-none text-danger" />
      <div class="min-w-0 flex-1">
        <p class="m-0 font-semibold">{props.title ?? "Couldn't load this"}</p>
        <p class="m-0 text-ink-2">
          {errorMessage(props.error)}
          <Show when={props.error instanceof ApiError && props.error.auditId}>
            {(id) => <span class="text-ink-3"> (audit #{id()})</span>}
          </Show>
        </p>
      </div>
      <Show when={props.onRetry}>
        {(retry) => (
          <Button class="btn" data-size="sm" onClick={() => retry()()}>
            Try again
          </Button>
        )}
      </Show>
    </div>
  );
}

export function Empty(props: { title: string; children?: JSX.Element }) {
  return (
    <div class="panel border-dashed px-6 py-10 text-center">
      <p class="m-0 text-base font-semibold">{props.title}</p>
      <Show when={props.children}>
        <div class="mx-auto mt-1 max-w-prose text-ink-2">{props.children}</div>
      </Show>
    </div>
  );
}

export function PageHeader(props: { title: string; children?: JSX.Element; aside?: JSX.Element }) {
  return (
    <div class="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div class="min-w-0">
        <h1 class="m-0 text-[1.375rem] leading-tight font-[650] tracking-[-0.015em]">
          {props.title}
        </h1>
        <Show when={props.children}>
          <p class="m-0 mt-1 max-w-[70ch] text-ink-2">{props.children}</p>
        </Show>
      </div>
      <Show when={props.aside}>
        <div class="flex flex-wrap items-center gap-2">{props.aside}</div>
      </Show>
    </div>
  );
}

export function SectionTitle(props: { children: JSX.Element; aside?: JSX.Element; id?: string }) {
  return (
    <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
      <h2 id={props.id} class="m-0 text-[0.9375rem] font-[650] tracking-[-0.01em]">
        {props.children}
      </h2>
      <Show when={props.aside}>
        <div class="flex flex-wrap items-center gap-2">{props.aside}</div>
      </Show>
    </div>
  );
}

export function Mono(props: { children: JSX.Element; class?: string }) {
  return <code class={["mono break-all text-ink", props.class]}>{props.children}</code>;
}

export function NotAuthorised() {
  return (
    <div class="panel mx-auto mt-6 max-w-lg p-6">
      <h1 class="m-0 text-lg font-[650]">Administrators only</h1>
      <p class="m-0 mt-1.5 text-ink-2">
        This page is for members of bridgerr's admin groups. Your account isn't in one of them.
      </p>
      <a href="/" onClick={linkClick} class="btn mt-4">
        Go to my services
      </a>
    </div>
  );
}

