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
  | 409 | `conflict` | operation not valid in the link's current status |
  | 422 | `hook_failed` | the adapter script threw, timed out or returned garbage |
  | 500 | `internal` | bug or storage failure |

## Authentication routes (not JSON)

| route | behaviour |
| --- | --- |
| `GET /auth/login?return_to=/some/path` | Starts OIDC Authorization Code + PKCE. `return_to` must be a same-origin path; default `/`. |
| `GET /auth/callback` | IdP redirect target. Creates the session, reconciles the user, redirects to `return_to`. On failure redirects to `/?login_error=<message>`. |
| `POST /auth/logout` | Needs the CSRF header. Clears the session. `204`. |
| `GET /healthz` | `200 ok`, unauthenticated. |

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
  has_access: boolean;
  external_id: string | null;   // the app-side account identifier, when linked
  info: InfoItem[];
  last_synced_at: string | null;
  // User-safe explanation for status "error"/"out_of_sync"/"suspended", else null.
  status_message: string | null;
  // What the current user may do right now.
  can: {
    activate: boolean;  // status unlinked (or failed registration) and has_access
    sync: boolean;      // linked
    delete: boolean;    // linked and the adapter implements delete
  };
  actions: ActionDef[]; // custom actions runnable right now (empty unless active)
}
```

### Operations

All four return `OperationResult` on success. On adapter failure they return
`422`, and `409` when the operation does not fit the link's state. Both carry
`ErrorBody.service`, the refreshed `ServiceView`. A `UserError` thrown by the
adapter arrives as the `422` message; the UI keeps an open action form on
screen and shows it there.

```ts
interface OperationResult {
  service: ServiceView;      // refreshed
  message: string | null;    // short confirmation from the adapter, if any
  secrets: Secret[];         // show once, then discard; may be empty
}
```

| route | body | behaviour |
| --- | --- | --- |
| `POST /api/v1/services/{id}/activate` | none | Runs `register`. `409` unless `can.activate`. |
| `POST /api/v1/services/{id}/sync` | none | Re-evaluates access and options, retries a failed update, runs the adapter's live `status` check. |
| `POST /api/v1/services/{id}/actions/{action}` | `{ "input": { [name]: string \| number \| boolean \| null } }` | Runs a custom action. `400 invalid_input` when validation fails. |
| `POST /api/v1/services/{id}/delete` | none | Runs `delete` and forgets the link. `service.status` becomes `unlinked`. |

### `GET /api/v1/pending-secrets`

Secrets produced while nobody was looking at a result dialog (e.g. an account
auto-provisioned during login). Delivered **once**: the call empties the queue.

```ts
interface PendingSecrets {
  items: { service_id: string; service_name: string; secrets: Secret[] }[];
}
```

## Admin (members of `admin_groups`; everyone else gets `403`)

### `GET /api/v1/admin/overview`

```ts
interface AdminOverview {
  users: { total: number; active: number };
  links: Record<LinkStatus, number>;   // "unlinked" is always 0
  attention: number;                   // links in out_of_sync or error
  services: number;
  scim_enabled: boolean;
  last_scim_push_at: string | null;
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

Runs the reconciliation engine for every service of that user.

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
  held: boolean;                 // suspended by an admin; not auto-resumed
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
  created_at: string;
  updated_at: string;
}
```

### Link operations

`{sub}` and `{service}` are URL-encoded path segments. All return
`AdminLinkResult`; adapter failures (`422`) and conflicts (`409`) carry
`ErrorBody.link`.

```ts
interface AdminLinkResult {
  link: AdminLink | null;   // null when the link no longer exists
  message: string | null;
}
```

| route | body | behaviour |
| --- | --- | --- |
| `POST /api/v1/admin/links/{sub}/{service}/retry` | none | Force reconciliation: re-run the failed `update`, `register`, or `suspend`. |
| `POST /api/v1/admin/links/{sub}/{service}/resolve` | none | Mark resolved: accept `desired_options` as applied without running a hook (the admin fixed the app by hand). |
| `POST /api/v1/admin/links/{sub}/{service}/suspend` | none | Run `suspend`, set `held`. |
| `POST /api/v1/admin/links/{sub}/{service}/resume` | none | Clear `held`, run `resume` if the user still has access. |
| `POST /api/v1/admin/links/{sub}/{service}/delete` | none | Run `delete`, remove the link. |
| `POST /api/v1/admin/links/{sub}/{service}/unlink` | none | Forget the link **without** touching the app. |
| `POST /api/v1/admin/links/{sub}/{service}/adopt` | `{ "external_id": string, "state"?: object }` | Manual adopt: link a pre-existing app account. Never runs `register`. `409` if a link already exists. Runs the adapter's `status` check when available and fails with `422` if the account does not exist. |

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
  access_groups: string[];     // empty → every active user
  connections: string[];       // names as seen by the script
  hooks: string[];             // exported hooks, e.g. ["options","register","update"]
  actions: ActionDef[];
  load_error: string | null;   // script failed to load
  counts: Record<LinkStatus, number>;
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
}
```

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
`next_before`. `user` matches the user's `sub` exactly.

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
                                // action:<id>, adopt, resolve, unlink, login, scim.user.create, …
  outcome: "ok" | "error" | "skipped";
  duration_ms: number;
  message: string;
  logs: { level: "info" | "warn"; msg: string }[];
}
```
