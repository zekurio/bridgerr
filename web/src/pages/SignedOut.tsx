import { createSignal, onSettled, Show, untrack } from "solid-js";
import { api } from "../api/client";
import { IconAlert } from "../components/icons";
import { Mark } from "../components/Mark";
import { loginErrorText } from "../lib/login";
import { createQuery } from "../lib/query";
import { location } from "../lib/router";
import { createTitle } from "../lib/title";

export function SignedOut(props: {
  returnTo: string;
  /** The person was signed in a moment ago, so the keyboard was somewhere. */
  justNow: boolean;
}) {
  createTitle(() => "Sign in");
  let heading: HTMLHeadingElement | undefined;
  const moved = untrack(() => props.justNow);
  onSettled(() => {
    if (moved) heading?.focus();
  });
  const hello = createQuery(() => api.hello());
  const [leaving, setLeaving] = createSignal(false);
  const loginError = () => new URLSearchParams(location().search).get("login_error");
  const provider = () => hello.data()?.idp_name;

  return (
    <main class="gate">
      <Mark working={leaving()} />
      <h1 ref={(el) => (heading = el)} tabindex={-1} class="outline-none">
        Sign in to reach your apps
      </h1>
      <Show when={loginError()}>
        {(code) => (
          <div class="callout mt-7 flex max-w-xl gap-3" data-tone="danger" role="alert">
            <IconAlert class="mt-1 size-5 flex-none text-danger" />
            <div>
              <p class="m-0 font-semibold">Signing in didn't work</p>
              <p class="m-0 wrap-anywhere">{loginErrorText(code(), provider())}</p>
            </div>
          </div>
        )}
      </Show>
      <a
        href={`/auth/login?return_to=${encodeURIComponent(props.returnTo)}`}
        class="btn mt-9"
        data-variant="primary"
        data-size="lg"
        onClick={() => setLeaving(true)}
      >
        {provider() ? `Sign in with ${provider()}` : "Sign in"}
      </a>
      <p class="m-0 mt-5 max-w-[46ch] text-ink-2">
        This is bridgerr. It sets up and looks after your accounts in apps that can't sign you in
        themselves.
      </p>
    </main>
  );
}
