import type { JSX } from "@solidjs/web";
import { Button } from "@ui-sdk/solid/button";
import { createSignal, Match, Show, Switch } from "solid-js";
import { ApiError, errorMessage } from "../api/client";
import { linkClick } from "../lib/router";
import type { LinkStatus } from "../api/types";
import { initial, isEmoji, STATUS_LABEL } from "../lib/format";
import { absoluteTime, relativeTime } from "../lib/time";
import { AuditRef } from "./AuditRef";
import { IconAlert } from "./icons";
import { StatusGlyph } from "./Mark";

/** A link's state in words, with who caused it where that matters. */
export function stateLabel(status: LinkStatus, held = false): string {
  if (!held) return STATUS_LABEL[status];
  if (status === "unlinked") return "Blocked by an admin";
  return status === "suspended" ? "Suspended by an admin" : STATUS_LABEL[status];
}

/** A link's state: its drawing and its name. */
export function StatusBadge(props: { status: LinkStatus; held?: boolean }) {
  return (
    <span class="status" data-status={props.status}>
      <StatusGlyph status={props.status} />
      <span>{stateLabel(props.status, props.held)}</span>
    </span>
  );
}

function IconContent(props: { icon: string | null; name: string }) {
  const [broken, setBroken] = createSignal(false);
  return (
    <Switch fallback={<span>{initial(props.name)}</span>}>
      <Match when={props.icon && isEmoji(props.icon) && props.icon}>{(icon) => <span>{icon()}</span>}</Match>
      <Match when={props.icon && !broken() && props.icon}>
        {(src) => <img src={src()} alt="" onError={() => setBroken(true)} />}
      </Match>
    </Switch>
  );
}

/** The app on your home screen. styles/portal.css draws the state around it. */
export function ServiceTile(props: { icon: string | null; name: string }) {
  return (
    <span class="tile" aria-hidden="true">
      <IconContent icon={props.icon} name={props.name} />
    </span>
  );
}

/** A small app icon for lists and headings. */
export function ServiceIcon(props: { icon: string | null; name: string; size?: "sm" | "md" }) {
  return (
    <span class="app-icon" data-size={props.size} aria-hidden="true">
      <IconContent icon={props.icon} name={props.name} />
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
            {(id) => (
              <>
                {" "}
                (<AuditRef id={id()} />)
              </>
            )}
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
    <div>
      <p class="m-0 text-2xl font-bold tracking-[-0.03em]">{props.title}</p>
      <Show when={props.children}>
        <div class="mt-1 max-w-[60ch] text-ink-2">{props.children}</div>
      </Show>
    </div>
  );
}

export function PageHeader(props: { title: string; children?: JSX.Element; aside?: JSX.Element }) {
  return (
    <div class="page-head">
      <div class="min-w-0">
        <h1>{props.title}</h1>
        <Show when={props.children}>
          <p>{props.children}</p>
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
      <h2 id={props.id}>{props.children}</h2>
      <Show when={props.aside}>
        <div class="flex flex-wrap items-center gap-2">{props.aside}</div>
      </Show>
    </div>
  );
}

export function Mono(props: { children: JSX.Element; class?: string }) {
  return <code class={["mono break-all text-ink", props.class]}>{props.children}</code>;
}

/** A page with nothing on it but a sentence and the way back. */
export function DeadEnd(props: { title: string; children: JSX.Element }) {
  return (
    <div class="page-head">
      <div>
        <h1 class="max-w-[14ch]">{props.title}</h1>
        <p>{props.children}</p>
        <a href="/" onClick={linkClick} class="btn mt-6">
          Go to your apps
        </a>
      </div>
    </div>
  );
}

export function NotAuthorised() {
  return (
    <DeadEnd title="This page is for administrators">
      Your groups don't include one of bridgerr's admin groups. If they should, ask whoever runs it
      to add you.
    </DeadEnd>
  );
}
