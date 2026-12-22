import { createEffect } from "solid-js";

/** Name the browser tab after the page. */
export function createTitle(title: () => string): void {
  createEffect(title, (t) => {
    document.title = t ? `${t} | bridgerr` : "bridgerr";
  });
}
