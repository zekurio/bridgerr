// The bridgerr logo and the drawing for each account state.
import { Match, Switch } from "solid-js";
import type { LinkStatus } from "../api/types";

/** The bridgerr mark: the two r's of the name facing each other across a river. */
export function Mark(props: { class?: string; working?: boolean }) {
  return (
    <svg
      class={["mark", props.class]}
      data-working={props.working ? "" : undefined}
      viewBox="0 0 44 32"
      aria-hidden="true"
    >
      <path d="M0 2H8V32H0Z M44 2H36V32H44Z" />
      <path class="leaf yours" d="M0 2H21V8.5C12.6 9.4 8 14.4 8 23L0 16Z" />
      <path class="leaf theirs" d="M44 2H23V8.5C31.4 9.4 36 14.4 36 23L44 16Z" />
    </svg>
  );
}

/**
 * The state of an account at text size: an app tile that is there, missing, paused,
 * half there or broken. The shapes differ, so the state never depends on colour.
 */
export function StatusGlyph(props: { status: LinkStatus }) {
  return (
    <svg class="glyph" viewBox="0 0 18 18" aria-hidden="true">
      <Switch>
        <Match when={props.status === "active"}>
          <rect x="1" y="1" width="16" height="16" rx="5" />
        </Match>
        <Match when={props.status === "unlinked"}>
          <rect
            x="2"
            y="2"
            width="14"
            height="14"
            rx="4"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-dasharray="3.2 2.6"
          />
        </Match>
        <Match when={props.status === "suspended"}>
          <path
            fill-rule="evenodd"
            d="M6 1H12A5 5 0 0 1 17 6V12A5 5 0 0 1 12 17H6A5 5 0 0 1 1 12V6A5 5 0 0 1 6 1ZM5.5 5V13H8V5ZM10 5V13H12.500V5Z"
          />
        </Match>
        <Match when={props.status === "out_of_sync"}>
          <path d="M9 1V17H6A5 5 0 0 1 1 12V6A5 5 0 0 1 6 1Z" />
          <rect
            x="2"
            y="2"
            width="14"
            height="14"
            rx="4"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
          />
        </Match>
        <Match when={props.status === "error"}>
          <path
            fill-rule="evenodd"
            d="M6 1H12A5 5 0 0 1 17 6V12A5 5 0 0 1 12 17H6A5 5 0 0 1 1 12V6A5 5 0 0 1 6 1ZM7.800 4V10.200H10.200V4ZM7.800 11.800V14.200H10.200V11.800Z"
          />
        </Match>
      </Switch>
    </svg>
  );
}
