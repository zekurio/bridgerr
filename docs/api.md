# bridgerr HTTP API (v1)

This is the contract between the Go backend and the embedded web UI. Everything
under `/api/v1` is JSON, same-origin, and authenticated by the session cookie
set during OIDC login.

## Conventions

- **Auth.** `bridgerr_session` cookie (HttpOnly, SameSite=Lax). No bearer tokens.
- **CSRF.** Every non-`GET` request to `/api/v1/*` must send the header
  `X-Requested-With: bridgerr`. Requests without it are rejected with `403`.
- **Bodies.** Requests with a body send `Content-Type: application/json`.
  Endpoints documented without a body accept an empty body.
- **Caching.** Every API response carries `Cache-Control: no-store`.
- **Field names** are `snake_case`. Timestamps are RFC 3339 strings in UTC.
  Optional values are `null` (never omitted) unless marked `?`.
- **Errors.** Any non-2xx response has this body:

  ```ts
  interface ErrorBody {
    error: {
      code: string;      // machine readable, see below
      message: string;   // safe to show to the current user
      audit_id?: number; // audit log entry with details (admins can look it up)
    };
    // Present on 422 and 409 from portal operations: the service as it is now.
    service?: ServiceView;
    // Present on 422 and 409 from admin link operations: the link as it is now.
    link?: AdminLink | null;
  }
  ```

  | status | code | meaning |
  | --- | --- | --- |
  | 400 | `bad_request` | malformed JSON, unknown field value |
  | 400 | `invalid_input` | action input failed validation; `message` names the field |
  | 401 | `unauthenticated` | no/expired session → send the user to `/auth/login` |
  | 403 | `forbidden` | not an admin, no access to the service, or missing CSRF header |
  | 404 | `not_found` | unknown service, action, user or link |
  | 409 | `conflict` | operation not valid in the link's current status, or another one is still running on the account |
  | 422 | `hook_failed` | the adapter script threw, timed out or returned garbage |
  | 500 | `internal` | bug or storage failure |

## Authentication routes (not JSON)

| route | behaviour |
| --- | --- |
| `GET /auth/login?return_to=/some/path` | Starts OIDC Authorization Code + PKCE. `return_to` must be a same-origin path; default `/`. |
| `GET /auth/callback` | IdP redirect target. Creates the session, reconciles the user, redirects to `return_to`. On failure redirects to `/?login_error=<code>`, see below. |
| `POST /auth/logout` | Needs the CSRF header, and refuses a foreign `Origin`. Clears the session. `204`. |
| `GET /healthz` | `200 ok`, unauthenticated. |

`login_error` is one of these codes. Anybody can write a link with that
parameter, so show your own words for a code you know, one general sentence for
any other value, and never the value itself. The reason is in the log. For
`deactivated`, `username_taken` and `username_invalid` it is in the audit log
too, as a failed `login`.

| code | meaning |
| --- | --- |
| `provider_unavailable` | The identity provider cannot be reached or answers with an error, now or while bridgerr asks it about the person. Trying again later can help. |
| `not_completed` | The identity provider ended a sign-in that this browser had started, for example because the person cancelled it or may not use bridgerr. |
| `expired` | bridgerr does not know this sign-in. It took more than 10 minutes, began in another browser, was one of more than three at once, or bridgerr restarted in between. Starting again helps. |
| `not_verified` | The identity provider refused the code, or its answer did not pass the checks. Starting again may help. If it does not, the OIDC settings are wrong. |
| `deactivated` | SCIM deactivated the person, or deleted them after this sign-in began. |
| `username_taken` | The username belongs to somebody else here, see [Usernames](reconciliation.md#usernames). |
| `username_invalid` | The username has control characters or nothing visible in it. |
| `internal` | bridgerr could not store the sign-in. |

`bridgerr dev` signs you in with one request, see [With curl](testing.md#with-curl).

## Shared types

```ts
type LinkStatus = "unlinked" | "active" | "suspended" | "out_of_sync" | "error";

interface InfoItem { label: string; value: string }

interface Secret {
  label: string;
  value: string;
  description: string | null;
}

interface InputField {
  name: string;
  label: string;
  type: "text" | "password" | "email" | "number" | "textarea" | "select" | "checkbox";
  description: string | null;
  placeholder: string | null;
  required: boolean;
  default: string | number | boolean | null;
  options: { value: string; label: string }[] | null; // for "select"
  min_length: number | null;
  max_length: number | null;
  pattern: string | null;
  min: number | null;
  max: number | null;
}

interface ActionDef {
  id: string;
  label: string;
  description: string | null;
  confirm: string | null;   // non-null → ask for confirmation with this text
  dangerous: boolean;
  inputs: InputField[];     // empty → no form
}
```

## Before sign-in

### `GET /api/v1/hello`

The only `/api/v1` route that needs no session. Anyone who can reach bridgerr
can read it, so it returns the name for the sign-in button and nothing else.

```ts
interface Hello {
  idp_name: string;      // as in Me
}
```

## Portal (any signed-in user)

### `GET /api/v1/me`

```ts
interface Me {
  user: {
    sub: string;
    username: string;
    email: string;
    name: string;
    groups: string[];
  };
  is_admin: boolean;
  version: string;       // bridgerr version
  idp_name: string;      // display name of the identity provider, e.g. "Pocket ID"
}
```

### `GET /api/v1/services`

Services the user may use, plus services they still hold an account on after
losing access (`has_access: false`).

```ts
interface ServiceList { services: ServiceView[] }

interface ServiceView {
  id: string;
  name: string;
  description: string | null;
  icon: string | null;          // absolute/relative image URL or a single emoji
  url: string | null;           // link to the app
  provision: "manual" | "auto";
  status: LinkStatus;
  available: boolean;           // false when the adapter did not load; every `can` is false then
  has_access: boolean;
  external_id: string | null;   // the app-side account identifier, when linked
  info: InfoItem[];             // in the order the adapter returned
  last_synced_at: string | null;
  // User-safe explanation for status "error"/"out_of_sync"/"suspended", and for
  // "unlinked" when an admin's hold is in place. Otherwise null.
  status_message: string | null;
  // When the account will be deleted because access ended. null when it won't be.
  // In the past until the next check has run.
  delete_at: string | null;
  // Something is wrong, and trying again is not expected to help. See below.
  needs_admin: boolean;
  // What the current user may do right now.
  can: {
    activate: boolean;  // status unlinked (or failed registration, but not an unfinished one), has_access, and no admin's hold
    sync: boolean;      // linked
    delete: boolean;    // linked, not held by an admin, and the adapter implements delete
  };
  actions: ActionDef[]; // custom actions runnable right now (empty unless active)
}
```

`status_message` is written for the account's owner. When the last step failed
with a `UserError`, it is the text of that error, until another attempt works or
fails for another reason. After lost access, a sentence saying so comes first.
The text of any other error stays in the admin panel, because it may quote SQL
or internal host names.

Without a `UserError`, the message can name two buttons of the web UI, **Try
again** (status `error`) and **Check now** (status `suspended`). Both call
`sync`, or `activate` after a failed registration.

`needs_admin` is `true` when one of these is the case:

- An administrator holds the account, or put a hold in place of one.
- The last step failed with a `UserError`: the same input gets the same answer.
- Nobody knows whether the app has an account (`error_kind` `unfinished`).
- The account is gone from the app (`error_kind` `missing`), or could not be
  closed after access ended (`revoke`).
- The status is `out_of_sync`.
- The status is `error` or `suspended`, and a retry has nothing to run: the
  adapter did not load, it has no `resume`, or the user has no access any more.

`can` does not depend on it, so the user may still try, except after an
unfinished setup. With `needs_admin`, bridgerr's own words never suggest that. It is `false` for an account that is
suspended because access ended, since nothing is wrong there, and for a service
with `available: false` as long as the account itself has no problem.

### `GET /api/v1/services/{id}/history?limit=20`

What happened to the signed-in user's own account on that service, newest
first. `limit` defaults to 20 (max 100).

```ts
interface History {
  entries: {
    ts: string;
    event: string;               // register, update, suspend, resume, delete, status,
                                 // adopt, resolve, unlink, action:<id>
    outcome: "ok" | "error";
    by: "you" | "admin" | "identity" | "sign_in" | "system";
  }[];
}
```

`by` is the cause, which is not always who gave the occasion:

| `by` | Meaning |
| --- | --- |
| `you` | The user pressed a button. |
| `admin` | An administrator did it. Also when bridgerr suspends an account again because of an administrator's hold. |
| `identity` | A SCIM push from the identity provider. |
| `sign_in` | bridgerr checked the account because the user signed in: it set one up (`provision: auto`), applied a changed profile, or acted on access that was lost or came back. |
| `system` | bridgerr by itself: the hourly sweep, or a suspension or deletion because access ended that came to light when somebody pressed a button. |

The audit log of the admin panel names the person who pressed the button in
these cases (`actor_type`, `actor`). Entries from before `sign_in` existed say
`you` for a sign-in.

The audit message, script logs, durations and administrators' names stay in the
admin panel. So do events that are not about the account itself, such as an
administrator looking for one (`find`), and entries with outcome `skipped`.

`404` for a service that is not in the user's `GET /api/v1/services`, whether it
exists or not.

### Operations

All four return `OperationResult` on success. On adapter failure they return
`422`, and `409` when the operation does not fit the link's state. Both carry
`ErrorBody.service`, the refreshed `ServiceView`. A `UserError` thrown by the
adapter arrives as the `422` message; the UI keeps an open action form on
screen and shows it there.

A request does not wait for another one on the same account. While a hook runs
there, whoever started it, the answer is `409`. After an unfinished setup,
`activate`, `sync` and `delete` answer `409` until an administrator has looked
at the account.

```ts
interface OperationResult {
  service: ServiceView;      // refreshed
  message: string | null;    // short confirmation from the adapter, if any
  secrets: Secret[];         // may be empty
  secrets_id: string | null; // for pending-secrets/confirm, null without secrets
}
```

The same secrets also wait in `pending-secrets`, in case this answer gets lost.
Confirm `secrets_id` when the user says that they have them.

| route | body | behaviour |
| --- | --- | --- |
| `POST /api/v1/services/{id}/activate` | none | Runs `register`. `409` unless `can.activate`. |
| `POST /api/v1/services/{id}/sync` | none | Re-evaluates access and options, retries a failed update, runs the adapter's live `status` check. |
| `POST /api/v1/services/{id}/actions/{action}` | `{ "input": { [name]: string \| number \| boolean \| null } }` | Runs a custom action. `400 invalid_input` when validation fails. |
| `POST /api/v1/services/{id}/delete` | none | Runs `delete` and forgets the link. `service.status` becomes `unlinked`. `409` while an admin holds the account. |

### `POST /api/v1/pending-secrets`

The one-time secrets that the user has not confirmed yet, oldest first: from an
account set up at sign-in, from an operation an admin ran, and from an answer
that got lost. A SCIM push and a sweep discard theirs. It takes no body and
needs the CSRF header. Calling it again gives the same answer, until one of these happens:

- The user confirms the item.
- An hour has passed since it was last handed out, here or in an
  `OperationResult`. An item that was never handed out waits for 7 days.
- A newer secret with the same label on the same service replaces it, such as
  the password of a second reset. Two runs of one action with different input
  keep both, so two devices keep a token each.
- The account is deleted or unlinked.
- bridgerr restarts. It never writes secrets to disk.
- There are more than 50 items. The oldest ones go first.

```ts
interface PendingSecrets {
  items: {
    secrets_id: string;
    service_id: string;
    service_name: string;
    secrets: Secret[];
  }[];
}
```

### `POST /api/v1/pending-secrets/confirm`

Body: `{ "ids": string[] }`, the `secrets_id` of each item the user has saved.
bridgerr forgets them and answers `204`. It ignores ids it does not know, so
sending them again does no harm. Only the user's own secrets can be confirmed.

## Admin (members of `admin_groups`; everyone else gets `403`)

### `GET /api/v1/admin/overview`

```ts
interface AdminOverview {
  users: { total: number; active: number };
  links: Record<LinkStatus, number>;   // "unlinked" is always 0
  attention: number;                   // links in out_of_sync or error
  services: number;
  scim_enabled: boolean;
  groups_at_sign_in: boolean;          // groups come from the OIDC claim, so changes show at the next sign-in
  last_scim_push_at: string | null;
  last_sweep_at: string | null;        // last sweep that got through every user
  next_sweep_at: string | null;        // null while a sweep is running
}
```

### `GET /api/v1/admin/users?q=&filter=`

- `q`: case-insensitive substring over username, email, name, sub.
- `filter`: `attention` keeps only users with a link in `out_of_sync` or `error`;
  `inactive` keeps deactivated users. Omit for all.

```ts
interface AdminUserList { users: AdminUser[] }

interface AdminUser {
  sub: string;
  username: string;
  email: string;
  email_verified: boolean;    // the identity provider vouches for the address
  name: string;
  groups: string[];
  active: boolean;
  deleted: boolean;           // removed at the IdP but still holding links
  source: "oidc" | "scim";    // where the record last came from
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
  links: AdminLink[];         // only existing links
  eligible_services: string[]; // ids of services the user has access to right now
}
```

### `GET /api/v1/admin/users/{sub}` → `AdminUser`

### `POST /api/v1/admin/users/{sub}/reconcile` → `AdminUser`

Runs the reconciliation engine for every service of that user. One-time secrets
wait for the user, see `pending-secrets`.

It does not run an unfinished setup again, because that could create a second
account. The `message` of such a link says that it was left alone and why. Only
`retry` on that one link sets it up again.

### `GET /api/v1/admin/links?status=&service=&q=`

- `status`: comma-separated `LinkStatus` values, e.g. `out_of_sync,error`.
- `service`: service id.
- `q`: substring over username, email, external id.

```ts
interface AdminLinkList { links: AdminLink[] }

interface AdminLink {
  user_sub: string;
  username: string;
  email: string;
  user_active: boolean;
  service_id: string;
  service_name: string;
  status: LinkStatus;
  // An admin's hold. With status "unlinked" there is no account, and the hold
  // keeps the user from setting one up. Only `resume` lifts it.
  held: boolean;
  has_access: boolean;
  external_id: string;
  info: InfoItem[];
  state: Record<string, unknown>;                // adapter_state (non-secret)
  last_options: Record<string, unknown> | null;    // last applied successfully
  desired_options: Record<string, unknown> | null; // what the IdP wants now
  // Top-level keys that differ between last_options and desired_options.
  options_diff: { key: string; old: unknown; new: unknown }[];
  last_synced_at: string | null;
  last_error: string;            // "" when none
  // Which step failed, null when none did. Set for "error" and "out_of_sync",
  // and for "suspended" when a resume failed or is running, or a delete is running.
  error_kind: "register" | "unfinished" | "update" | "revoke" | "delete" | "resume" | "missing" | null;
  // As in ServiceView. In the past also when `delete` failed.
  delete_at: string | null;
  // What `reconcile` has to say about this link. null in every other answer.
  message: string | null;
  created_at: string;
  updated_at: string;
}
```

| `error_kind` | meaning |
| --- | --- |
| `register` | `register` threw. No account is linked. |
| `unfinished` | `register` was cut off, got no answer from the app, or returned something unusable, so the app may have an account that bridgerr does not know. Only `retry` runs it again: adopt the account if there is one, retry if there is none. |
| `update` | `options` or `update` failed, or the adapter has no `update` (`out_of_sync`). |
| `revoke` | Access ended or an admin holds the account, but `suspend` failed or could not run. The account may be usable. Retried on every trigger. |
| `delete` | Access ended, but `delete` failed or could not run. The account may be usable, suspended or gone. Retried on every trigger. `last_error` is empty while the hook runs and after it was cut off. |
| `resume` | Access is back, but `resume` failed. The status stays `suspended`. `last_error` is empty while the hook runs and after it was cut off. |
| `missing` | `status` says the account no longer exists in the app. |

### Link operations

`{sub}` and `{service}` are URL-encoded path segments. All return
`AdminLinkResult`; adapter failures (`422`) and conflicts (`409`) carry
`ErrorBody.link`.

```ts
interface AdminLinkResult {
  link: AdminLink | null;   // null when the link no longer exists
  message: string | null;   // plain text to show to the admin
}
```

One-time secrets are never part of the answer. When `retry` or `resume`
produced some, they wait for the owner (see `pending-secrets`) and `message`
says so: "The owner will see the new one-time secret at their next visit. It
waits for 7 days, or until bridgerr restarts."

| route | body | behaviour |
| --- | --- | --- |
| `POST /api/v1/admin/links/{sub}/{service}/retry` | none | Force reconciliation: re-run the failed `register`, `update`, `suspend` or `resume`, then the `status` check. A failed `register` runs again with `provision: manual` too. |
| `POST /api/v1/admin/links/{sub}/{service}/resolve` | none | Mark as up to date: accept `desired_options` as applied without running a hook (the admin fixed the app by hand). |
| `POST /api/v1/admin/links/{sub}/{service}/suspend` | none | Set `held`, then run `suspend`. When the hook fails, the answer is `422`, `held` stays, and bridgerr runs `suspend` again on every trigger. |
| `POST /api/v1/admin/links/{sub}/{service}/resume` | none | Clear `held`, run `resume` if the user still has access. When the hook fails, `held` stays and `suspend` runs again. On a hold without an account it removes the link (`link: null`). |
| `POST /api/v1/admin/links/{sub}/{service}/delete` | none | Run `delete`, remove the link. A held link stays, with status `unlinked` and `held: true`. `409` when only the hold is left. |
| `POST /api/v1/admin/links/{sub}/{service}/unlink` | none | Forget the link **without** touching the app. A hold stays as with `delete`. Works for a service that is no longer configured too, and so does `resume` when only the hold is left. |
| `POST /api/v1/admin/links/{sub}/{service}/adopt` | `{ "external_id": string, "state"?: object }` | Manual adopt: link a pre-existing app account. Never runs `register`. `409` if a link already exists or the user is on hold. Runs the adapter's `status` check when available and fails with `422` if the account does not exist. |

### `GET /api/v1/admin/links/{sub}/{service}/candidate`

Runs the adapter's `find(ctx)` hook to look for an account the user already has
in the app, so that the adopt form can be filled in. It changes nothing: adopt
checks the account again. Every run is in the audit log as `find`.

```ts
interface AdoptCandidate {
  supported: boolean;            // false when the adapter has no find hook
  candidate: {                   // null when nothing matched
    external_id: string;
    state: Record<string, unknown> | null;  // pass on to adopt
    info: InfoItem[];
  } | null;
  // The user the account is already linked to. Adopt would answer 409.
  taken_by: { sub: string; username: string } | null;
}
```

`409` when the user already has a linked account on the service, is on hold there
or was deleted at the identity provider. `422` when the hook throws or returns something
unusable. Both carry `ErrorBody.link`.

### `GET /api/v1/admin/services`

```ts
interface AdminServiceList { services: AdminService[] }

interface AdminService {
  id: string;
  name: string;
  description: string | null;
  icon: string | null;
  url: string | null;
  script: string;              // resolved path
  provision: "manual" | "auto";
  on_revoke: "suspend" | "delete" | "ignore";
  // With "delete": how long an account is only suspended before that, 0 for
  // at once. null for the other two.
  delete_after_ms: number | null;
  access_groups: string[];     // empty → every active user
  // What the script calls a connection, and which one it is. In config order.
  connections: { alias: string; connection: string }[];
  hooks: string[];             // exported hooks, e.g. ["options","register","update"]
  actions: ActionDef[];
  load_error: string | null;   // script failed to load
  has_find: boolean;           // the adapter can look for existing accounts
  // From the audit log, last 7 days. p50_ms is the median, null without runs.
  hook_stats: { runs: number; errors: number; p50_ms: number | null };
  counts: Record<LinkStatus, number>;   // "unlinked" is always 0
}
```

### Connections

`GET /api/v1/admin/connections`

```ts
interface ConnectionList { connections: ConnectionView[] }

interface ConnectionView {
  name: string;
  type: "postgres" | "sqlite" | "http";
  target: string;        // non-secret description: host/database, file path or base URL
  services: string[];    // service ids bound to it
  last_check: {          // null when it was never checked
    ok: boolean;
    latency_ms: number;
    error: string | null; // with ok: true, a warning such as "it answered 401"
    checked_at: string;
  } | null;
}
```

`last_check` is the result of the last `check` request below. bridgerr keeps it
in its own database, so it survives a restart and does not depend on the audit
log. Nothing checks connections in the background.

`POST /api/v1/admin/connections/{name}/check`

```ts
interface ConnectionCheck {
  name: string;
  ok: boolean;
  latency_ms: number;
  error: string | null;
}
```

### `GET /api/v1/admin/audit?limit=&before=&service=&user=&event=&outcome=&actor_type=`

Newest first. `limit` defaults to 50 (max 200). `before` is the `id` cursor from
`next_before`. `user` matches the user's `sub` exactly, and `event` the whole
event name. A `*` at the end of `event` matches every event that starts with
what comes before it: `event=action:*` returns all custom actions,
`event=scim.*` everything the identity provider pushed. A push that bridgerr
refused has the outcome `error`.

```ts
interface AuditPage {
  entries: AuditEntry[];
  next_before: number | null;   // pass as ?before= for the next page
}

interface AuditEntry {
  id: number;
  ts: string;
  actor_type: "user" | "scim" | "admin" | "system";
  actor: string;                // username / sub of the actor, "scim", "system"
  user_sub: string;             // subject of the event, "" when none
  username: string;             // resolved for display, "" when unknown
  service_id: string;           // "" when none
  event: string;                // register, update, suspend, resume, delete, status,
                                // action:<id>, find, adopt, resolve, unlink, login,
                                // adapter.reload, scim.user.create, user.forget, …
  outcome: "ok" | "error" | "skipped";
  duration_ms: number;          // 0 when no hook ran
  message: string;
  logs: { level: "info" | "warn"; msg: string }[];
}
```
