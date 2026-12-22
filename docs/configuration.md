# Configuration

bridgerr keeps deployment policy, connections, and secret references in YAML. App logic lives separately in JavaScript adapter files.

```text
/etc/bridgerr/
├── config.yaml        # server, database, OIDC, SCIM, connections, services
├── services.d/        # optional drop-in *.yaml files (one per service)
└── scripts/
    └── invidious.js   # adapter ES modules
```

Unknown YAML keys cause `Load` and `bridgerr validate` to fail immediately.

## Full reference

```yaml
server:
  listen: 127.0.0.1:8080
  base_url: https://accounts.example.com
  session_ttl: 12h

database:
  path: /var/lib/bridgerr/bridgerr.db
  audit_retention: 180d

oidc:
  name: Pocket ID
  issuer: https://id.example.com
  client_id: bridgerr
  client_secret: { credential: oidc-client-secret }
  scopes: [openid, profile, email, groups]
  groups_claim: groups
  username_claim: preferred_username

scim:
  enabled: true
  token: { file: /run/secrets/scim-token }

admin_groups: [admins]
groups_source: auto
scripts_dir: scripts
services_dir: services.d

runtime:
  timeout: 10s
  memory_limit: 32MiB

connections:
  invidious_db:
    type: postgres
    dsn: { credential: invidious-dsn }
    max_conns: 4
    timeout: 10s

  notes_db:
    type: sqlite
    path: /var/lib/notes/notes.db
    read_only: false
    busy_timeout: 5s
    timeout: 10s

  wiki_api:
    type: http
    base_url: https://wiki.internal/api/
    bearer_token: { file: /run/secrets/wiki-token }
    headers:
      X-Api-Key: { env: WIKI_KEY }
    check: /users/me
    max_response_size: 4MiB
    timeout: 10s

services:
  invidious:
    name: Invidious
    description: Ad-free YouTube front-end
    icon: https://invidious.example.com/favicon.ico
    url: https://invidious.example.com
    script: invidious.js
    connections: { db: invidious_db }
    access:
      groups: [media]
    provision: manual
    on_revoke: suspend
    timeout: 20s
    settings:
      api_token: session
    keys:
      hmac: { credential: invidious-hmac-key }
```

## Units and paths

Durations accept Go `time.ParseDuration` strings (`100ms`, `10s`, `12h`) plus whole days with a `d` suffix (`180d`).

Byte sizes accept plain integers or `KiB`, `MiB`, `GiB` (binary) and `KB`, `MB`, `GB` (decimal).

Every relative path in `config.yaml` resolves relative to the directory containing `config.yaml`, not the process working directory. That applies to `database.path`, SQLite `connections.<name>.path`, `{ file: ... }` secrets, `scripts_dir`, and `services_dir`.

## Secrets

Secret fields accept a mapping naming an external source:

| Syntax | Source | Notes |
| --- | --- | --- |
| `{ credential: name }` | `$CREDENTIALS_DIRECTORY/<name>` | Recommended under systemd (`LoadCredential=`). Trailing newlines are stripped. |
| `{ file: /path/to/secret }` | File read by bridgerr | Relative paths resolve from `config.yaml`. Trailing newlines are stripped. |
| `{ env: VAR_NAME }` | Environment variable | Read verbatim. Fails validation if unset or empty. |

A plain string or `{ value: "..." }` also parses, and `bridgerr validate` emits a warning for it. Avoid inline secrets on shared or Nix-managed systems.

bridgerr reads secrets once, when it starts. After you replace a secret file, restart it. A reload does not read the file again.

## Top-level sections

### `server`

| Key | Default | Rules |
| --- | --- | --- |
| `listen` | `127.0.0.1:8080` | `host:port` passed to `net.Listen`. |
| `base_url` | required | External `http://` or `https://` origin with no path. Trailing slashes are trimmed. Non-loopback `http://` triggers a warning because session cookies lose the `Secure` attribute. |
| `session_ttl` | `12h` | Minimum `1m`. |

### `database`

| Key | Default | Rules |
| --- | --- | --- |
| `path` | `bridgerr.db` | Path to bridgerr's own SQLite file, or `:memory:` for tests. Opened in WAL mode. |
| `audit_retention` | `180d` | Minimum `1d`. Older audit entries are pruned during hourly sweeps. |

### `oidc`

| Key | Default | Rules |
| --- | --- | --- |
| `name` | `Single sign-on` | Display name shown in the UI footer and sign-in context. |
| `issuer` | required | OIDC issuer URL. Discovery runs lazily on the first login so bridgerr can start even while the IdP is unreachable. |
| `client_id` | required | OIDC client identifier. |
| `client_secret` | unset | Secret reference. Omit for public PKCE clients. |
| `scopes` | `[openid, profile, email, groups]` | Must include `openid`. |
| `groups_claim` | `groups` | Claim name read from the ID token or userinfo response. A sign-in without this claim means that the person is in no group. If the userinfo request fails, so does the sign-in. |
| `username_claim` | `preferred_username` | First claim checked for the user's username, falling back to `preferred_username`, `nickname`, `email`, and `sub`. An email address only counts when the provider sends `email_verified: true`, also with `username_claim: email`. |

### `scim`

| Key | Default | Rules |
| --- | --- | --- |
| `enabled` | `false` | Enables `/scim/v2`. When false, `/scim/*` responds with SCIM `404`. |
| `token` | unset | Required when `enabled: true`. Secret reference. Tokens shorter than 24 characters produce a warning. |

### `admin_groups` and `groups_source`

- `admin_groups` lists group names allowed into `/admin` and `/api/v1/admin/*`. Leaving it empty triggers a warning.
- `groups_source` selects whether access checks use OIDC claims or SCIM groups: `auto` (default), `oidc`, or `scim`. Setting `scim` while `scim.enabled` is false fails validation. See [docs/scim-and-groups.md](scim-and-groups.md) for details.

### `runtime`

Bounds every adapter hook execution across all services:

| Key | Default | Range |
| --- | --- | --- |
| `timeout` | `10s` | `100ms` to `10m`. Can be overridden per service. |
| `memory_limit` | `32MiB` | `4MiB` to `1GiB`. Covers the QuickJS WASM instance. |

## Connections

Connection names must match `[A-Za-z_][A-Za-z0-9_]{0,62}` so scripts can access them on `ctx.conn.<name>`. An unused connection emits a warning during validation.

Every connection accepts `timeout` (default `10s`, range `100ms` to `10m`), which bounds a single SQL statement or HTTP request.

### `type: postgres`

| Key | Default | Rules |
| --- | --- | --- |
| `dsn` | required | Secret reference containing a PostgreSQL connection string (`pgxpool`). |
| `max_conns` | `4` | Integer from `1` to `64`. |

### `type: sqlite`

| Key | Default | Rules |
| --- | --- | --- |
| `path` | required | Path to the app's SQLite database. Missing files emit a warning at validation time. |
| `read_only` | `false` | Opens the SQLite file read-only when true. |
| `busy_timeout` | `5s` | SQLite lock wait timeout. |

These connections enforce foreign keys, which SQLite itself leaves off and many apps never turn on. A `DELETE` or `INSERT` that works in the `sqlite3` shell can therefore fail here with `SQLITE_CONSTRAINT_FOREIGNKEY`. Delete the rows that point to the account first.

### `type: http`

| Key | Default | Rules |
| --- | --- | --- |
| `base_url` | required | Absolute `http://` or `https://` URL with no query string, fragment, or embedded credentials. |
| `bearer_token` | unset | Secret reference, sent as `Authorization: Bearer <token>`. |
| `basic_auth` | unset | `{ username, password }` where `password` is a secret reference. |
| `login` | unset | For an app that hands out a token or a session at a login route. See [below](#apps-with-a-login-route). Set only one of `bearer_token`, `basic_auth` and `login`. |
| `headers` | `{}` | Map of header name to value or secret reference, sent with every request. A plain value gets a warning if the name says it is a credential: `Authorization`, `Cookie`, or a name with `key`, `token`, `secret` or `pass` in it. |
| `check` | unset | A path for `bridgerr validate --connections` and the **Check** button. See [below](#checking-an-http-connection). |
| `tls_skip_verify` | `false` | Disables TLS certificate verification and emits a validation warning. |
| `max_response_size` | `4MiB` | Responses larger than this fail the script call. |

#### Apps with a login route

Some apps have no API keys. You post a username and a password, and get a token that expires, or a session cookie. Describe that request under `login`, and bridgerr makes it. This is Navidrome:

```yaml
connections:
  navidrome_api:
    type: http
    base_url: http://127.0.0.1:4533
    login:
      path: /auth/login
      json: { username: admin, password: { credential: navidrome-admin } }
      token: token
      header: X-ND-Authorization
    check: /api/user
```

| Key | Default | Rules |
| --- | --- | --- |
| `path` | required | Where to `POST`, relative to `base_url`. |
| `json`, `form` | one is required | The fields to send. Any value can be a [secret](#secrets). |
| `token` | unset | Where the JSON answer has the token. Dots go deeper: `data.access_token`. |
| `header` | `Authorization` | The header that carries the token. |
| `prefix` | `"Bearer "` | What stands before the token. Set `""` for the bare token. |
| `cookies` | `false` | `true` sends the cookies the login sets, for apps with sessions. Use it instead of `token`, `header` and `prefix`. |

bridgerr logs in before the first request and keeps the result in memory. When the app answers 401, it logs in once more and repeats the request. With `cookies: true` it does the same for 403. Hooks that run at the same time share one login.

Scripts see none of this. They call `ctx.conn.<name>` as usual and never get the password, the token or the cookies. A login that fails ends the hook with an error such as `could not log in: POST /auth/login answered 401`.

After a login the app has turned down or not answered, bridgerr waits a minute before the next one, so that a wrong password does not lock the account. Until then every hook that needs the connection fails with the same error and the time of the next try. When the app refuses even a fresh token, bridgerr does not log in again for a minute either, and scripts get the 401 or 403. A connection check, in the admin panel or with `bridgerr validate --connections`, always tries, so use it after you put the password right.

An app that answers an expired session with a redirect to its login page, instead of 401 or 403, does not work with `login`.

#### Checking an HTTP connection

`bridgerr validate --connections` and the **Check** button under **Connections** send a request to every app. Set `check` to a path that only answers with the right credentials, such as `/api/user`. Then anything but a 2xx answer counts as a failure, and a wrong token shows up before a user runs into it.

Without `check`, bridgerr asks for `base_url` itself. An app that answers 401, 403 or 404 there is reported as reachable, with a warning. The credentials may still be wrong.

## Services

Service IDs must match `[a-z0-9][a-z0-9_-]{0,62}`.

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | service ID | Display name on the portal card. |
| `description` | empty | Short text shown under the service name. |
| `icon` | empty | Single emoji or an `http(s)`/relative image URL. |
| `url` | empty | Direct link to open the app (`http://` or `https://`). |
| `script` | `<id>.js` | Absolute path (such as a Nix store path), or a relative path looked up in `scripts_dir` first, then next to `config.yaml`. |
| `connections` | empty | List of connection names (`[app_db]`) or alias map (`{ db: app_db }`) exposed as `ctx.conn.<alias>`. |
| `access.groups` | `[]` | Group names allowed to use the service. Empty means every active user. |
| `provision` | `manual` | `manual` lets users press Activate in the portal. `auto` runs `register` automatically when a user becomes eligible. |
| `on_revoke` | `suspend` | `suspend`, `delete`, or `ignore`. `suspend` requires both `suspend` and `resume` exports in the script. `delete` requires a `delete` export, and `suspend` and `resume` too unless `delete_after` is `0`. **`delete` also hits everybody whose group is renamed, and can hit everybody when the first SCIM group arrives**, see [Losing a whole group](reconciliation.md#losing-a-whole-group). |
| `delete_after` | `7d` | With `on_revoke: delete`, how long an account is only suspended before bridgerr deletes it. `0` deletes at once. Takes durations such as `36h` or `30d`. bridgerr looks once an hour. Without `on_revoke: delete` it has no effect, and you get a warning. See [Deleting later](reconciliation.md#deleting-later). |
| `timeout` | `runtime.timeout` | Per-service hook timeout (`100ms` to `10m`). |
| `settings` | `{}` | Non-secret values the script reads as `ctx.settings`. The adapter declares the ones it knows in [`requires`](adapters.md#requires). Keys whose names look like secrets (`secret`, `password`, `hmac`, `api_key`, `*_key`) trigger a validation warning. |
| `keys` | `{}` | Map of key alias to secret reference, exposed to the script as opaque handles on `ctx.keys.<alias>`. |

### Drop-in files (`services.d`)

By default, bridgerr loads every `*.yaml` and `*.yml` file from `services.d/` next to `config.yaml` (override with `services_dir`). Each file defines one service using the same fields as under `services.<id>`. If the file omits `id`, the filename without its extension becomes the service ID. Duplicate service IDs across `config.yaml` and drop-in files are errors.
