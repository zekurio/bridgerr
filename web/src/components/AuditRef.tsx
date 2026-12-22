import { Show } from "solid-js";
import { auditHref } from "../lib/audit";
import { linkClick } from "../lib/router";
import { viewerIsAdmin } from "../lib/viewer";

/** "audit #123": administrators go to the entry, everybody else has a number to pass on. */
export function AuditRef(props: { id: number }) {
  const text = () => `audit #${props.id}`;
  return (
    <Show when={viewerIsAdmin()} fallback={<span class="whitespace-nowrap">{text()}</span>}>
      <a class="link whitespace-nowrap" href={auditHref({ entry: props.id })} onClick={linkClick}>
        {text()}
      </a>
    </Show>
  );
}
