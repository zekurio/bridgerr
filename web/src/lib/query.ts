// Minimal request state for a view: loading / ok / error, with reload and local replace.
// Writes happen only in onSettled, event handlers and promise callbacks.
import { createSignal, onSettled } from "solid-js";

export type QueryState<T> =
  | { status: "loading" }
  | { status: "error"; error: unknown }
  | { status: "ok"; data: T; refreshing: boolean };

export interface Query<T> {
  state: () => QueryState<T>;
  data: () => T | undefined;
  /** Fetch again. Keeps current data on screen while it runs. */
  reload: () => Promise<void>;
  /** Replace the data locally (after an operation returned fresh state). */
  set: (update: (prev: T) => T) => void;
}

export function createQuery<T>(fetcher: () => Promise<T>, opts: { lazy?: boolean } = {}): Query<T> {
  const [state, setState] = createSignal<QueryState<T>>({ status: "loading" });
  let seq = 0;

  const reload = (): Promise<void> => {
    const id = ++seq;
    setState((s) => (s.status === "ok" ? { ...s, refreshing: true } : { status: "loading" }));
    return fetcher().then(
      (data) => {
        if (id === seq) setState({ status: "ok", data, refreshing: false });
      },
      (error: unknown) => {
        if (id === seq) setState({ status: "error", error });
      },
    );
  };

  if (!opts.lazy) onSettled(() => void reload());

  return {
    state,
    data: () => {
      const s = state();
      return s.status === "ok" ? s.data : undefined;
    },
    reload,
    set: (update) =>
      setState((s) => (s.status === "ok" ? { ...s, data: update(s.data) } : s)),
  };
}
