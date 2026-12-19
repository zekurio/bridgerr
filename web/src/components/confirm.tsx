// One shared confirmation dialog. `ask()` resolves true only on the confirm button.
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  createConfirm,
} from "@ui-sdk/solid/alert-dialog";
import type { JSX } from "@solidjs/web";
import { Show } from "solid-js";

export interface ConfirmRequest {
  title: string;
  description: string;
  /** Extra emphasised note, e.g. "This does not touch the app." */
  note?: string;
  confirmLabel: string;
  danger?: boolean;
}

const confirmer = createConfirm<ConfirmRequest>();

export function ask(req: ConfirmRequest): Promise<boolean> {
  return confirmer(req);
}

export function ConfirmHost(): JSX.Element {
  return (
    <AlertDialog controller={confirmer.controller}>
      <AlertDialogBackdrop class="dialog-backdrop" />
      <AlertDialogContent<ConfirmRequest> class="dialog" data-size="narrow">
        {(state) => (
          <>
            <AlertDialogTitle class="dialog-title">{state.payload?.title}</AlertDialogTitle>
            <AlertDialogDescription class="dialog-desc whitespace-pre-line">
              {state.payload?.description}
            </AlertDialogDescription>
            <Show when={state.payload?.note}>
              {(note) => (
                <p class="callout mt-3 mb-0" data-tone="warn">
                  {note()}
                </p>
              )}
            </Show>
            <div class="mt-5 flex flex-wrap justify-end gap-2">
              <AlertDialogClose class="btn">Cancel</AlertDialogClose>
              <AlertDialogClose
                class="btn"
                data-variant={state.payload?.danger ? "danger" : "primary"}
                value="confirm"
              >
                {state.payload?.confirmLabel ?? "Confirm"}
              </AlertDialogClose>
            </div>
          </>
        )}
      </AlertDialogContent>
    </AlertDialog>
  );
}
