import type { JSX } from "@solidjs/web";
import {
  Menu,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuItemIndicator,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSeparator,
  MenuTrigger,
} from "@ui-sdk/solid/menu";
import {
  createEffect,
  createSignal,
  Errored,
  For,
  lazy,
  Loading,
  Match,
  onSettled,
  Show,
  Switch,
} from "solid-js";
import { api, ApiError, onUnauthenticated } from "./api/client";
import type { Me } from "./api/types";
import { ConfirmHost } from "./components/confirm";
import {
  IconCheck,
  IconChevronDown,
  IconMonitor,
  IconMoon,
  IconSignOut,
  IconSun,
} from "./components/icons";
import { Mark } from "./components/Mark";
import { SecretsHost } from "./components/secrets";
import { notify, Toasts } from "./components/toasts";
import { DeadEnd, ErrorState, NotAuthorised } from "./components/ui";
import { loginErrorText } from "./lib/login";
import { createQuery } from "./lib/query";
import { linkClick, location, matchPath, navigate } from "./lib/router";
import { setTheme, theme, type ThemeChoice } from "./lib/theme";
import { setViewerIsAdmin } from "./lib/viewer";
import { Portal } from "./pages/Portal";
import { SignedOut } from "./pages/SignedOut";

// Most people never open the administration, so they don't download it either.
const AdminAudit = lazy(() => import("./pages/AdminAudit").then((m) => ({ default: m.AdminAudit })));
const AdminConnections = lazy(() =>
  import("./pages/AdminConnections").then((m) => ({ default: m.AdminConnections })),
);
const AdminPeople = lazy(() =>
  import("./pages/AdminPeople").then((m) => ({ default: m.AdminPeople })),
);
const AdminPerson = lazy(() =>
  import("./pages/AdminPerson").then((m) => ({ default: m.AdminPerson })),
);
const AdminService = lazy(() =>
  import("./pages/AdminService").then((m) => ({ default: m.AdminService })),
);
const AdminServices = lazy(() =>
  import("./pages/AdminServices").then((m) => ({ default: m.AdminServices })),
);

const ADMIN_NAV = [
  { path: "/admin", label: "People", section: "/admin/people/" },
  { path: "/admin/services", label: "Services", section: "/admin/services/" },
  { path: "/admin/connections", label: "Connections", section: null },
  { path: "/admin/audit", label: "Audit log", section: null },
] as const;

/** Where signing in should lead back to: the current page without a stale error. */
export function currentReturnTo(): string {
  const sp = new URLSearchParams(window.location.search);
  sp.delete("login_error");
  const q = sp.toString();
  return window.location.pathname + (q ? `?${q}` : "");
}

export function App(): JSX.Element {
  const [signedOut, setSignedOut] = createSignal(false);
  const me = createQuery(() => api.me());

  onSettled(() => onUnauthenticated(() => setSignedOut(true)));
  createEffect(
    () => me.data()?.is_admin ?? false,
    (admin) => void setViewerIsAdmin(admin),
  );

  // A failed login lands on "/?login_error=…". If a session exists anyway, say so once
  // and drop the parameter; the signed-out screen shows it otherwise.
  const loginError = new URLSearchParams(window.location.search).get("login_error");
  let loginErrorShown = false;
  createEffect(
    () => me.data()?.idp_name,
    (idpName) => {
      if (idpName === undefined || !loginError || loginErrorShown) return;
      loginErrorShown = true;
      notify.error(new Error(loginErrorText(loginError, idpName)), "A sign-in attempt failed");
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
          <SignedOut returnTo={currentReturnTo()} justNow={signedOut()} />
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
    <div class="grid min-h-dvh place-items-center" role="status">
      <Mark class="w-20" working />
      <span class="sr-only">Loading bridgerr</span>
    </div>
  );
}

const THEMES: { value: ThemeChoice; label: string; icon: typeof IconMonitor }[] = [
  { value: "system", label: "Match my device", icon: IconMonitor },
  { value: "light", label: "Light", icon: IconSun },
  { value: "dark", label: "Dark", icon: IconMoon },
];

/** Who is signed in, and what they can change about it. */
function PersonMenu(props: { me: Me; onSignOut: () => void }) {
  const name = () => props.me.user.name || props.me.user.username;
  return (
    <Menu>
      <MenuTrigger class="top-link top-person">
        <span class="truncate">{name()}</span>
        <IconChevronDown />
      </MenuTrigger>
      <MenuContent class="popup w-72" side="bottom" align="end" sideOffset={6}>
        <MenuGroup>
          <MenuGroupLabel class="block px-3.5 pt-2 pb-1 text-ink-2">
            <span class="block truncate text-ink" title={props.me.user.email}>
              {props.me.user.email || props.me.user.username}
            </span>
            Signed in through {props.me.idp_name}
          </MenuGroupLabel>
          <MenuItem class="popup-item" onClick={props.onSignOut}>
            <IconSignOut />
            Sign out
          </MenuItem>
        </MenuGroup>
        <MenuSeparator class="popup-sep" />
        <MenuRadioGroup
          value={theme()}
          onValueChange={(v) => setTheme(v as ThemeChoice)}
          name="theme"
          aria-label="Colours"
        >
          <For each={THEMES}>
            {(o) => (
              <MenuRadioItem value={o.value} class="popup-item">
                <o.icon />
                <span class="flex-1">{o.label}</span>
                <MenuItemIndicator>
                  <IconCheck />
                </MenuItemIndicator>
              </MenuRadioItem>
            )}
          </For>
        </MenuRadioGroup>
        <MenuSeparator class="popup-sep" />
        <p class="m-0 px-3.5 pb-1.5 text-base text-ink-3">bridgerr {props.me.version}</p>
      </MenuContent>
    </Menu>
  );
}

function NavLink(props: { href: string; section?: string | null; children: JSX.Element }) {
  const current = () =>
    location().path === props.href ||
    (!!props.section && location().path.startsWith(props.section));
  return (
    <a
      href={props.href}
      onClick={linkClick}
      aria-current={current() ? "page" : undefined}
      class="top-link"
    >
      {props.children}
    </a>
  );
}

function Shell(props: { me: Me; onSignedOut: () => void }) {
  const isAdminRoute = () => /^\/admin(\/|$)/.test(location().path);
  const person = () => matchPath("/admin/people/:sub", location().path);
  const service = () => matchPath("/admin/services/:id", location().path);

  // The header tells an admin how many accounts wait for them, on every page.
  const overview = createQuery(() => api.admin.overview(), { lazy: true });
  const attention = () => overview.data()?.attention ?? 0;

  let main: HTMLElement | undefined;
  let lastPath: string | null = null;
  createEffect(
    () => ({ path: location().path, admin: props.me.is_admin }),
    ({ path, admin }) => {
      if (admin) void overview.reload();
      // Move focus with the page, so a screen reader starts at the new content.
      if (lastPath !== null && lastPath !== path) main?.focus({ preventScroll: true });
      lastPath = path;
    },
  );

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
    <>
      <a
        href="#main"
        class="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-2xl focus:bg-ink focus:px-5 focus:py-3 focus:text-bg"
      >
        Skip to content
      </a>
      <header class="top">
        <a href="/" onClick={linkClick} class="brand">
          <Mark />
          bridgerr
        </a>
        {/* One page needs no navigation. */}
        <Show when={props.me.is_admin}>
          <nav aria-label="Main" class="top-nav">
            <NavLink href="/">Your apps</NavLink>
            <For each={ADMIN_NAV}>
              {(r) => (
                <NavLink href={r.path} section={r.section}>
                  {r.label}
                  <Show when={r.path === "/admin" && attention() > 0}>
                    <span class="count tnum">
                      {attention()}
                      <span class="sr-only"> need attention</span>
                    </span>
                  </Show>
                </NavLink>
              )}
            </For>
          </nav>
        </Show>
        <PersonMenu me={props.me} onSignOut={signOut} />
      </header>
      <main id="main" tabindex={-1} ref={(el) => (main = el)} class="outline-none">
        <Errored fallback={<Outdated />}>
          <Loading fallback={<div class="page" role="status"><span class="sr-only">Loading</span></div>}>
            <Switch fallback={<NotFound />}>
              <Match when={location().path === "/"}>
                <Portal me={props.me} />
              </Match>
              <Match when={isAdminRoute() && !props.me.is_admin}>
                <div class="page">
                  <NotAuthorised />
                </div>
              </Match>
              <Match when={location().path === "/admin"}>
                <div class="page">
                  <AdminPeople onChange={() => void overview.reload()} />
                </div>
              </Match>
              <Match when={person()}>
                {(p) => (
                  <div class="page">
                    <AdminPerson sub={p().sub ?? ""} onChange={() => void overview.reload()} />
                  </div>
                )}
              </Match>
              <Match when={location().path === "/admin/services"}>
                <div class="page">
                  <AdminServices />
                </div>
              </Match>
              <Match when={service()}>
                {(p) => (
                  <div class="page">
                    <AdminService id={p().id ?? ""} />
                  </div>
                )}
              </Match>
              <Match when={location().path === "/admin/connections"}>
                <div class="page">
                  <AdminConnections />
                </div>
              </Match>
              <Match when={location().path === "/admin/audit"}>
                <div class="page">
                  <AdminAudit />
                </div>
              </Match>
            </Switch>
          </Loading>
        </Errored>
      </main>
    </>
  );
}

/** The page's code didn't come: the server is gone, or was updated while this tab was open. */
function Outdated() {
  const server = createQuery(() => api.hello());
  const gone = () => server.state().status === "error";
  const again = () =>
    api.hello().then(
      () => window.location.reload(),
      () => server.reload(),
    );
  return (
    <div class="page">
      <div class="page-head">
        <div role="alert">
          <Show
            when={gone()}
            fallback={
              <>
                <h1 class="max-w-[14ch]">This page didn't load</h1>
                <p>bridgerr was probably updated while you had it open. Reload to get the new version.</p>
              </>
            }
          >
            <h1 class="max-w-[14ch]">Can't reach bridgerr</h1>
            <p>Check your connection. If that works, bridgerr itself is down.</p>
          </Show>
          <button type="button" class="btn mt-6" onClick={again}>
            {gone() ? "Try again" : "Reload"}
          </button>
        </div>
      </div>
    </div>
  );
}

function NotFound() {
  return (
    <div class="page">
      <DeadEnd title="This page doesn't exist">
        There is nothing at <code class="wrap-anywhere">{location().path}</code>.
      </DeadEnd>
    </div>
  );
}
