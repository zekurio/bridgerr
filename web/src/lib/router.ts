// A small History-API router; bridgerr has a handful of flat routes.
import { createSignal } from "solid-js";

export interface Location {
  path: string;
  search: string;
}

function read(): Location {
  return { path: window.location.pathname || "/", search: window.location.search };
}

const [location, setLocation] = createSignal<Location>(read());

window.addEventListener("popstate", () => setLocation(read()));

export { location };

export function navigate(to: string, opts: { replace?: boolean; keepScroll?: boolean } = {}): void {
  const url = new URL(to, window.location.origin);
  if (url.origin !== window.location.origin) {
    window.location.assign(to);
    return;
  }
  const target = url.pathname + url.search + url.hash;
  if (opts.replace) window.history.replaceState(null, "", target);
  else window.history.pushState(null, "", target);
  setLocation(read());
  if (!opts.replace && !opts.keepScroll) window.scrollTo({ top: 0 });
}

/** Click handler for in-app links: lets modified clicks open new tabs as usual. */
export function linkClick(e: MouseEvent & { currentTarget: HTMLAnchorElement }): void {
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)
    return;
  const a = e.currentTarget;
  if (a.target && a.target !== "_self") return;
  e.preventDefault();
  navigate(a.getAttribute("href") || "/");
}

/** Match "/a/:b" against a path. Returns the decoded parameters, or null. */
export function matchPath(pattern: string, path: string): Record<string, string> | null {
  const want = pattern.split("/");
  const got = path.split("/");
  if (want.length !== got.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < want.length; i++) {
    const w = want[i] ?? "";
    const g = got[i] ?? "";
    if (w.startsWith(":")) {
      if (!g) return null;
      try {
        params[w.slice(1)] = decodeURIComponent(g);
      } catch {
        return null;
      }
    } else if (w !== g) return null;
  }
  return params;
}
