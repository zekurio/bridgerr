import { flush } from "solid-js";

/**
 * Finds a place for the keyboard when the element it was on is gone: the name of the
 * chosen app (`data-landing`), or else the page.
 */
export function rescueFocus(): void {
  flush();
  if (document.activeElement && document.activeElement !== document.body) return;
  const place =
    document.querySelector<HTMLElement>("[data-landing]") ?? document.getElementById("main");
  place?.focus({ preventScroll: true });
}
