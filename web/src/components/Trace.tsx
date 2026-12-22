import { For, Show } from "solid-js";

type LineKind = "marked" | "internal" | "plain";

/** Which lines of a stack trace or code frame belong to the adapter's author. */
function kindOf(line: string): LineKind {
  if (/^\s*>/.test(line) || /^[\s|]*\^+/.test(line)) return "marked";
  if (/^\s*at /.test(line) && /\(native\)|bridgerr:|^\s*at <anonymous>\s*$/.test(line))
    return "internal";
  return "plain";
}

/**
 * An error as a script reports it: the message as text, then a stack trace or code
 * frame with its line breaks and columns intact.
 */
export function Trace(props: { text: string; label?: string }) {
  const lines = () => props.text.trimEnd().split("\n");
  return (
    <div class="min-w-0">
      <p class="m-0 font-semibold break-words">{lines()[0]}</p>
      <Show when={lines().length > 1}>
        <pre
          class="mono m-0 mt-2 overflow-x-auto"
          tabindex={0}
          role="region"
          aria-label={props.label ?? "Error details"}
        >
          <For each={lines().slice(1)}>
            {(line) => (
              <span
                class={[
                  "block",
                  {
                    "font-bold text-danger": kindOf(line) === "marked",
                    "text-ink-2": kindOf(line) === "internal",
                  },
                ]}
              >
                {line || " "}
              </span>
            )}
          </For>
        </pre>
      </Show>
    </div>
  );
}
