import {
  createToaster,
  Toast,
  ToastClose,
  ToastDescription,
  ToastRegion,
  ToastTitle,
} from "@ui-sdk/solid/toast";
import { ApiError, errorMessage } from "../api/client";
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
    const ref =
      err instanceof ApiError && err.auditId !== undefined
        ? `Reference: audit #${err.auditId}`
        : undefined;
    toaster.error(title ?? errorMessage(err), {
      description: title ? [errorMessage(err), ref].filter(Boolean).join(" ") : ref,
      duration: 10000,
    });
  },
};

export function Toasts() {
  return (
    <ToastRegion toaster={toaster} side="bottom" align="end" maxVisible={4} class="toast-region">
      {() => (
        <Toast class="toast">
          <div class="flex items-start gap-2.5 py-3 ps-3 pe-2">
            <span class="mt-0.5 flex-none">
              <span data-show="success">
                <IconCheck class="size-4 text-[var(--st-active)]" />
              </span>
              <span data-show="error">
                <IconAlert class="size-4 text-danger" />
              </span>
              <span data-show="info">
                <IconInfo class="size-4 text-accent" />
              </span>
            </span>
            <div class="min-w-0 flex-1">
              <ToastTitle class="m-0 font-semibold" />
              <ToastDescription class="m-0 text-[0.8125rem] text-ink-2 empty:hidden" />
            </div>
            <ToastClose class="btn -my-1" data-variant="ghost" data-size="icon" aria-label="Dismiss">
              <IconX />
            </ToastClose>
          </div>
        </Toast>
      )}
    </ToastRegion>
  );
}
