import type { JSX } from "@solidjs/web";
import { Match, Switch } from "solid-js";
import { ApiError } from "../api/client";
import type { Query } from "../lib/query";
import { ErrorState, Loading, NotAuthorised } from "./ui";

/** A query's data, or its loading, refused or failed state. */
export function Loaded<T>(props: {
  query: Query<T>;
  label: string;
  rows?: number;
  children: (data: () => T) => JSX.Element;
}) {
  const failure = () => {
    const s = props.query.state();
    return s.status === "error" ? s : null;
  };
  const refused = () => {
    const e = failure()?.error;
    return e instanceof ApiError && e.status === 403;
  };
  return (
    <Switch>
      <Match when={props.query.state().status === "loading"}>
        <Loading label={props.label} rows={props.rows} />
      </Match>
      <Match when={refused()}>
        <NotAuthorised />
      </Match>
      <Match when={failure()}>
        {(f) => <ErrorState error={f().error} onRetry={() => props.query.reload()} />}
      </Match>
      <Match when={props.query.data()}>
        {(data) => props.children(data as () => T)}
      </Match>
    </Switch>
  );
}
