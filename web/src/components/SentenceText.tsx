import { For, Show } from "solid-js";
import type { Part, Sentence } from "../lib/sentence";

const nameIn = (part: Part) => (typeof part === "string" ? "" : part.name);

/** A sentence with its names set in bold. */
export function SentenceText(props: { of: Sentence }) {
  return (
    <For each={props.of} keyed={false}>
      {(part) => (
        <Show when={nameIn(part())} fallback={<>{part()}</>}>
          {(name) => <strong>{name()}</strong>}
        </Show>
      )}
    </For>
  );
}
