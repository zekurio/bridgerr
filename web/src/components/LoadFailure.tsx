import type { JSX } from "@solidjs/web";
import { Button } from "@ui-sdk/solid/button";
import type { AdminService } from "../api/types";
import { Trace } from "./Trace";
import { Mono } from "./ui";

/** Why a service's script doesn't load, in full, and how to get it back. */
export function LoadFailure(props: {
  service: AdminService;
  error: string;
  onCheck: () => Promise<unknown>;
  /** Which service it is, where the page doesn't say so. */
  children?: JSX.Element;
}) {
  return (
    <div class="load-failure" data-named={props.children ? "" : undefined}>
      {props.children}
      <div class="callout" data-tone="danger">
        <Trace text={props.error} label={`Load error of ${props.service.name}`} />
      </div>
      <div>
        <p class="m-0">
          Fix <Mono>{props.service.script}</Mono> and reload (SIGHUP or restart). Existing accounts
          are unaffected.
        </p>
        <Button
          class="btn mt-4"
          aria-label={`Recheck ${props.service.name}`}
          onClick={() => props.onCheck()}
        >
          Recheck
        </Button>
      </div>
    </div>
  );
}
