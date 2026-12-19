import type { JSX } from "@solidjs/web";
import { Button } from "@ui-sdk/solid/button";
import {
  Menu,
  MenuContent,
  MenuItemIndicator,
  MenuRadioGroup,
  MenuRadioItem,
  MenuTrigger,
} from "@ui-sdk/solid/menu";
import { createEffect, createMemo, createSignal, For, Match, onSettled, Show, Switch } from "solid-js";
import { api, ApiError, onUnauthenticated } from "./api/client";
import type { Me } from "./api/types";
import { ConfirmHost } from "./components/confirm";
import {
  IconAlert,
  IconCheck,
  IconMonitor,
  IconMoon,
  IconSun,
  Mark,
} from "./components/icons";
import { SecretsHost } from "./components/secrets";
import { notify, Toasts } from "./components/toasts";
import { ErrorState, NotAuthorised } from "./components/ui";
import { createQuery } from "./lib/query";
import { linkClick, location, navigate } from "./lib/router";
import { setTheme, theme, type ThemeChoice } from "./lib/theme";
import { AdminAudit } from "./pages/AdminAudit";
import { AdminConnections } from "./pages/AdminConnections";
import { AdminHome } from "./pages/AdminHome";
import { AdminServices } from "./pages/AdminServices";
import { Portal } from "./pages/Portal";

const ADMIN_ROUTES = [
  { path: "/admin", label: "Users & links" },
  { path: "/admin/services", label: "Services" },
  { path: "/admin/connections", label: "Connections" },
  { path: "/admin/audit", label: "Audit log" },
] as const;

function currentReturnTo(): string {
  const sp = new URLSearchParams(window.location.search);
  sp.delete("login_error");
  const q = sp.toString();
  return window.location.pathname + (q ? `?${q}` : "");
}

export function App(): JSX.Element {
  const [signedOut, setSignedOut] = createSignal(false);
  const me = createQuery(() => api.me());

  onSettled(() => onUnauthenticated(() => setSignedOut(true)));

  // A failed login lands on "/?login_error=…". If a session exists anyway, say so once
  // and drop the parameter; the signed-out screen shows it otherwise.
  const loginError = new URLSearchParams(window.location.search).get("login_error");
  let loginErrorShown = false;
  createEffect(
    () => !!me.data(),
    (signedIn) => {
      if (!signedIn || !loginError || loginErrorShown) return;
      loginErrorShown = true;
      notify.error(new Error(loginError), "A sign-in attempt failed");
      navigate(currentReturnTo(), { replace: true });
    },
  );

  const meError = () => {
    const st = me.state();
    return st.status === "error" ? st.error : null;
  };
  const isUnauth = () => {
    const e = meError();
    return signedOut() || (e instanceof ApiError && e.status === 401);
  };

  return (
    <>
      <Switch>
        <Match when={isUnauth()}>
          <SignedOut />
        </Match>
        <Match when={me.state().status === "loading"}>
          <Splash />
        </Match>
        <Match when={meError()}>
          {(e) => (
            <div class="mx-auto max-w-xl px-4 py-16">
              <ErrorState
                title="bridgerr isn't responding"
                error={e()}
                onRetry={() => me.reload()}
              />
            </div>
          )}
        </Match>
        <Match when={me.data()}>
          {(m) => <Shell me={m()} onSignedOut={() => setSignedOut(true)} />}
        </Match>
      </Switch>
      <SecretsHost />
      <ConfirmHost />
      <Toasts />
    </>
  );
}

function Splash() {
  return (
    <div class="grid min-h-dvh place-items-center" role="status" aria-live="polite">
      <div class="flex items-center gap-2 text-ink-3">
        <Mark class="size-6" />
        <span>Loading bridgerr…</span>
      </div>
    </div>
  );
}

function SignedOut() {
  const loginError = () => new URLSearchParams(location().search).get("login_error");
  const href = () => `/auth/login?return_to=${encodeURIComponent(currentReturnTo())}`;
  return (
    <main class="grid min-h-dvh place-items-center px-4 py-10">
      <div class="w-full max-w-sm">
        <div class="mb-6 flex items-center gap-2.5 text-ink">
          <Mark class="size-8 text-accent" />
          <span class="text-lg font-[680] tracking-[-0.02em]">bridgerr</span>
        </div>
        <div class="panel p-6">
          <h1 class="m-0 text-xl font-[650] tracking-[-0.015em]">You're signed out</h1>
          <p class="m-0 mt-1.5 text-ink-2">
            Sign in with your organisation account to manage your app accounts.
          </p>
          <Show when={loginError()}>
            {(msg) => (
              <div class="callout mt-4 flex gap-2" data-tone="danger" role="alert">
                <IconAlert class="mt-0.5 size-4 flex-none text-danger" />
                <div>
                  <p class="m-0 font-semibold">Sign-in didn't complete</p>
                  <p class="m-0 text-ink-2">{msg()}</p>
                </div>
              </div>
            )}
          </Show>
          <a href={href()} class="btn mt-5 w-full" data-variant="primary">
            Sign in
          </a>
        </div>
      </div>
    </main>
  );
}

function ThemeMenu() {
  const icon = () => (theme() === "dark" ? <IconMoon /> : theme() === "light" ? <IconSun /> : <IconMonitor />);
  const options: { value: ThemeChoice; label: string }[] = [
    { value: "system", label: "Match system" },
    { value: "light", label: "Light" },
    { value: "dark", label: "Dark" },
  ];
  return (
    <Menu>
      <MenuTrigger class="btn" data-variant="ghost" data-size="icon" aria-label="Theme">
        {icon()}
      </MenuTrigger>
      <MenuContent class="popup" side="bottom" align="end" sideOffset={6}>
        <MenuRadioGroup
          value={theme()}
          onValueChange={(v) => setTheme(v as ThemeChoice)}
          name="theme"
        >
          <For each={options}>
            {(o) => (
              <MenuRadioItem value={o.value} class="popup-item">
                <span class="flex-1">{o.label}</span>
                <MenuItemIndicator>
                  <IconCheck />
                </MenuItemIndicator>
              </MenuRadioItem>
            )}
          </For>
        </MenuRadioGroup>
      </MenuContent>
    </Menu>
  );
}

function NavLink(props: { href: string; children: JSX.Element }) {
  const active = () => location().path === props.href;
  return (
    <a
      href={props.href}
      onClick={linkClick}
      aria-current={active() ? "page" : undefined}
      class={[
        "relative flex h-full items-center px-2.5 whitespace-nowrap no-underline text-ink-2 hover:text-ink",
        "after:absolute after:inset-x-2 after:bottom-0 after:h-0.5 after:rounded-full",
        { "text-ink after:bg-accent font-semibold": active() },
      ]}
    >
      {props.children}
    </a>
  );
}

function Shell(props: { me: Me; onSignedOut: () => void }) {
  const isAdminRoute = createMemo(() => location().path.startsWith("/admin"));
  const knownAdmin = createMemo(() => ADMIN_ROUTES.some((r) => r.path === location().path));

  const signOut = async () => {
    try {
      await api.logout();
      props.onSignedOut();
      navigate("/", { replace: true });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      notify.error(err, "Couldn't sign out");
    }
  };

  return (
    <div class="flex min-h-dvh flex-col">
      <a
        href="#main"
        class="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      <header class="sticky top-0 z-10 border-b border-line bg-surface/95 backdrop-blur supports-[backdrop-filter]:bg-surface/85">
        <div class="mx-auto flex max-w-[78rem] flex-wrap items-center gap-x-4 px-4 sm:px-6">
          <a
            href="/"
            onClick={linkClick}
            class="flex h-14 items-center gap-2 text-ink no-underline"
            aria-label="bridgerr home"
          >
            <Mark class="size-6 text-accent" />
            <span class="text-[0.9375rem] font-[680] tracking-[-0.02em]">bridgerr</span>
          </a>
          <nav
            aria-label="Main"
            class="order-last -mx-4 flex h-11 w-[calc(100%+2rem)] items-stretch overflow-x-auto border-t border-line px-2 md:order-none md:mx-0 md:h-14 md:w-auto md:flex-1 md:border-0 md:px-0"
          >
            <NavLink href="/">My services</NavLink>
            <Show when={props.me.is_admin}>
              <span class="mx-1.5 my-auto h-4 w-px flex-none bg-line" aria-hidden="true" />
              <For each={ADMIN_ROUTES}>
                {(r) => <NavLink href={r.path}>{r.label}</NavLink>}
              </For>
            </Show>
          </nav>
          <div class="ms-auto flex h-14 items-center gap-1.5">
            <ThemeMenu />
            <div class="hidden min-w-0 flex-col items-end px-1.5 leading-tight sm:flex">
              <span class="max-w-[14rem] truncate font-semibold">
                {props.me.user.name || props.me.user.username}
              </span>
              <span class="max-w-[14rem] truncate text-[0.75rem] text-ink-3">
                {props.me.user.username}
              </span>
            </div>
            <Button class="btn" data-size="sm" onClick={signOut}>
              Sign out
            </Button>
          </div>
        </div>
      </header>

      <main id="main" class="mx-auto w-full max-w-[78rem] flex-1 px-4 py-6 sm:px-6 sm:py-8">
        <Switch fallback={<NotFound />}>
          <Match when={location().path === "/"}>
            <Portal me={props.me} />
          </Match>
          <Match when={isAdminRoute() && !props.me.is_admin}>
            <NotAuthorised />
          </Match>
          <Match when={isAdminRoute() && knownAdmin()}>
            <Switch>
              <Match when={location().path === "/admin"}>
                <AdminHome />
              </Match>
              <Match when={location().path === "/admin/services"}>
                <AdminServices />
              </Match>
              <Match when={location().path === "/admin/connections"}>
                <AdminConnections />
              </Match>
              <Match when={location().path === "/admin/audit"}>
                <AdminAudit />
              </Match>
            </Switch>
          </Match>
        </Switch>
      </main>

      <footer class="mx-auto w-full max-w-[78rem] px-4 pb-6 text-[0.75rem] text-ink-3 sm:px-6">
        bridgerr {props.me.version}. Signed in through {props.me.idp_name} as{" "}
        {props.me.user.username}.
      </footer>
    </div>
  );
}

function NotFound() {
  return (
    <div class="panel mx-auto mt-6 max-w-lg p-6">
      <h1 class="m-0 text-lg font-[650]">Page not found</h1>
      <p class="m-0 mt-1.5 text-ink-2">There's nothing at {location().path}.</p>
      <a href="/" onClick={linkClick} class="btn mt-4">
        Go to my services
      </a>
    </div>
  );
}
