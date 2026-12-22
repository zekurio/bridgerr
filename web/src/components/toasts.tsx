import {
  createToaster,
  Toast,
  ToastClose,
  ToastDescription,
  ToastRegion,
  ToastTitle,
} from "@ui-sdk/solid/toast";
import { createSignal, onSettled, Show } from "solid-js";
import { ApiError, errorMessage } from "../api/client";
import { AuditRef } from "./AuditRef";
import { IconAlert, IconCheck, IconInfo, IconX } from "./icons";

const toaster = createToaster();

export const notify = {
  success(title: string, description?: string) {
    toaster.success(title, { description, duration: 5000 });
  },
  info(title: string, description?: string) {
    toaster.info(title, { description, duration: 6000 });
  },
  error(err: unknown, title?: string) {
    toaster.error(title ?? errorMessage(err), {
      description: title ? errorMessage(err) : undefined,
      data: err instanceof ApiError ? err.auditId : undefined,
      duration: 10000,
    });
  },
};

/** Below this width the buttons of an app are at the bottom of the screen, so toasts are not. */
const PHONE = window.matchMedia("(max-width: 60rem)");

export function Toasts() {
  const [phone, setPhone] = createSignal(PHONE.matches);
  onSettled(() => {
    const update = () => setPhone(PHONE.matches);
    PHONE.addEventListener("change", update);
    return () => PHONE.removeEventListener("change", update);
  });
  return (
    <ToastRegion toaster={toaster} side={phone() ? "top" : "bottom"} align="end" maxVisible={4} class="toast-region">
      {(toast) => (
        <Toast class="toast">
          <div class="flex items-center gap-3 py-2 ps-5 pe-2">
            <span class="flex-none">
              <span data-show="success">
                <IconCheck class="size-4 text-accent" />
              </span>
              <span data-show="error">
                <IconAlert class="size-4 text-danger" />
              </span>
              <span data-show="info">
                <IconInfo class="size-4 text-accent" />
              </span>
            </span>
            <div class="min-w-0 flex-1">
              <ToastTitle class="m-0 py-1.5 font-semibold" />
              <ToastDescription class="m-0 -mt-1 pb-1.5 text-base text-ink-2 wrap-anywhere empty:hidden">
                {toast.description}
                <Show when={typeof toast.data === "number" && toast.data}>
                  {(id) => (
                    <>
                      {" "}
                      Reference: <AuditRef id={id()} />
                    </>
                  )}
                </Show>
              </ToastDescription>
            </div>
            <ToastClose class="btn" data-variant="ghost" data-size="icon" aria-label="Dismiss">
              <IconX />
            </ToastClose>
          </div>
        </Toast>
      )}
    </ToastRegion>
  );
}
