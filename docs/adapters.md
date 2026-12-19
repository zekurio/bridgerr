# Writing adapters

An adapter is a single-file ES module executed by QuickJS-NG inside a WebAssembly sandbox. Scripts cannot import other files, read environment variables, touch the filesystem, or open sockets.

Print the exact TypeScript declarations for your installed binary at any time:

```sh
bridgerr sdk > adapter.d.ts
```

Reference `adapter.d.ts` from a JS file to get editor completion:

```js
/// <reference path="./adapter.d.ts" />

/** @type {import("./adapter").Adapter["register"]} */
export function register(ctx) {
  // ...
}
```

## Module exports

Exports can be named (`export function register(ctx) {}`), placed on a default object (`export default { register(ctx) {} }`), or mixed. Only `register` is required.

| Export | When bridgerr calls it | Expected return |
| --- | --- | --- |
| `options(user)` | Before every reconciliation | Plain JSON object representing desired account attributes. Default is `{ username, email, name }`. |
| `register(ctx)` | User presses Activate, or automatically when `provision: auto` | `{ externalId, state?, info?, secrets? }` (`externalId` required) |
| `update(ctx)` | Linked account whose `options(user)` hash changed | `{ externalId?, state?, info? }` or `void` |
| `suspend(ctx)` | Access lost with `on_revoke: suspend`, or admin Suspend | `{ externalId?, state?, info? }` or `void` |
| `resume(ctx)` | Access restored on a suspended link, or admin Resume | `{ message?, externalId?, state?, info?, secrets? }` or `void` |
| `delete(ctx)` | User deletes account, admin Delete, or `on_revoke: delete` | `void` |
| `status(ctx)` | User Sync, or admin Manual Adopt | `{ exists, info? }` (`exists` boolean required) |
| `actions` | Map of custom portal buttons | See "Custom actions" below |

Because `delete` is a JavaScript reserved word, declare it under another name and re-export it:

```js
function remove(ctx) {
  ctx.conn.db.exec("DELETE FROM users WHERE id = $1", [ctx.link.externalId]);
}
export { remove as delete };
```

Hooks can be synchronous or `async` functions. Every host function on `ctx` is synchronous, so you never need `await` for SQL, HTTP, or crypto calls.

## Hook rules worth knowing early

1. `options(user)` runs without connections, keys, or link state. Keep it deterministic and derived only from `user`.
2. `register(ctx)` must refuse to claim an existing account. Check for collisions and throw `UserError` so an admin can link pre-existing accounts with Manual Adopt instead of letting someone take them over.
3. Nothing survives between hook runs except `state` and `info`.
4. `register` replaces `state`. `update`, `suspend`, `resume`, and `actions` merge returned `state` keys into existing state. Returning `info` replaces stored `info`.
5. Never put passwords or tokens in `state`, `info`, or `externalId`. bridgerr strips `state` or `info` if it contains any value returned in `secrets`, and rejects the hook result if `externalId` contains one.

## The `ctx` object

Every hook except `options(user)` receives `ctx`:

- `ctx.user` has `sub`, `username`, `email`, `name`, `groups`, `active`, and `claims`. Use `sub` when an app stores an external identity key, because usernames and emails change.
- `ctx.options` holds the canonical JSON returned by `options(user)`.
- `ctx.prevOptions` holds the last applied options object during `update(ctx)`, and `null` in other hooks.
- `ctx.input` holds validated action form values during `actions.<id>.run(ctx)`.
- `ctx.link` has `externalId`, `state`, and `status`. Before registration, `externalId` is `""` and `status` is `"unlinked"`.
- `ctx.service` has `id`, `name`, `url`, and `settings`.
- `ctx.event` names the hook or action being run (`"register"`, `"action:reset_password"`, etc.).
- `ctx.conn` maps each connection alias configured under `services.<id>.connections` to a SQL or HTTP connector.
- `ctx.keys` maps each key configured under `services.<id>.keys` to an opaque signing handle.
- `ctx.crypto` exposes host-side cryptographic helpers.
- `ctx.log` exposes `info(...)` and `warn(...)` captured into the audit log. `console.log`, `console.info`, and `console.debug` map to `ctx.log.info`; `console.warn` and `console.error` map to `ctx.log.warn`.

## SQL connections (`postgres` and `sqlite`)

Each SQL connection provides:

- `query(sql, params?)` returning an array of row objects
- `queryOne(sql, params?)` returning the first row object or `null`
- `exec(sql, params?)` returning `{ rowsAffected, lastInsertId? }` (`lastInsertId` on SQLite only)
- `tx(fn)` running `fn(tx)` in a transaction, committing on return and rolling back on throw (nested transactions up to 4 open transactions per hook run)

Always bind values with placeholders (`$1, $2` for PostgreSQL, `?` for SQLite):

```js
ctx.conn.db.tx((tx) => {
  tx.exec("UPDATE users SET name = $2 WHERE name = $1", [
    ctx.link.externalId,
    ctx.options.username,
  ]);
  tx.exec("UPDATE sessions SET user_name = $2 WHERE user_name = $1", [
    ctx.link.externalId,
    ctx.options.username,
  ]);
});
```

Parameter conversion rules:

- `null`, `boolean`, `number`, `string`, and `Date` bind as expected.
- `Uint8Array` binds as raw bytes (`bytea` / `BLOB`).
- Plain objects serialize to JSON text.
- JavaScript arrays bind as PostgreSQL arrays; SQLite rejects array parameters.

When reading rows back, timestamps arrive as ISO-8601 strings and binary columns arrive as `Uint8Array`.

SQL failures throw an Error carrying `err.code` (PostgreSQL SQLSTATE such as `"23505"`) and `err.constraint` when the driver reports them.

## HTTP connections (`http`)

Each HTTP connection provides `get`, `post`, `put`, `patch`, `delete`, and `request(method, path, opts?)`.

```js
const res = ctx.conn.api.post("/users", {
  json: {
    username: ctx.options.username,
    email: ctx.options.email,
  },
  throwOnError: false,
});
if (res.status === 409) {
  throw new UserError("An account with that username already exists.");
}
if (!res.ok) {
  throw new Error(`API returned ${res.status}: ${res.body}`);
}
```

Request options:

- `query`: object of query parameters (values may be scalars or arrays)
- `headers`: extra headers (cannot override connection-injected auth headers or hop-by-hop headers like `Host`)
- `json`, `form`, or `body`: request body (pick one)
- `throwOnError`: throw when status is not 2xx (default `false`)

Response fields: `status`, `ok`, `headers` (lowercased keys), `body` (string), and `json` (parsed JSON or `undefined`).

Paths are joined onto `base_url` and cannot escape it. Redirects are returned directly to the script instead of being followed, preventing injected credentials from leaking to another host. Responses larger than `max_response_size` throw.

## Cryptography and signing keys

All `ctx.crypto` functions execute in Go (`crypto/rand`, `golang.org/x/crypto`):

- `randomPassword(opts?)` with `{ length: 24, lower: true, upper: true, digits: true, symbols: false, symbolSet, charset }`
- `randomHex(n)` returning `2 * n` hex characters
- `randomBase64Url(n)` returning unpadded base64url
- `randomBytes(n)` returning a `Uint8Array`
- `randomUUID()` returning a v4 UUID
- `bcryptHash(password, cost?)` (default cost 10; rejects passwords over 72 bytes) and `bcryptVerify(password, hash)`
- `argon2idHash(password, opts?)` (PHC string; defaults 64 MiB memory, 3 iterations, 2 threads, 32-byte key, 16-byte salt) and `argon2idVerify(password, hash)`
- `sha256(data)` returning lowercase hex
- `hmacSha256(key, data)` accepting a string, `Uint8Array`, or an opaque `ctx.keys.<name>` handle

When a script must sign payloads with a shared secret (such as an app's HMAC key), put the secret under `services.<id>.keys` in YAML rather than `settings`. Passing `ctx.keys.<name>` to `ctx.crypto.hmacSha256` computes the signature in the host without ever exposing the key bytes to JavaScript.

## Custom actions

Define custom portal buttons on the `actions` export. Keys are action IDs matching `[a-z0-9_-]+`.

```js
export const actions = {
  reset_password: {
    label: "Reset password",
    description: "Generate a new password or set one manually.",
    confirm: "Your current password stops working immediately. Continue?",
    dangerous: false,
    inputs: [
      {
        name: "password",
        label: "New password (optional)",
        type: "password",
        minLength: 8,
        maxLength: 55,
      },
      {
        name: "sign_out",
        label: "Sign out existing browser sessions",
        type: "checkbox",
        default: true,
      },
    ],
    run(ctx) {
      const pw = ctx.input.password || ctx.crypto.randomPassword({ length: 24 });
      ctx.conn.db.exec("UPDATE users SET password = $2 WHERE name = $1", [
        ctx.link.externalId,
        ctx.crypto.bcryptHash(pw, 10),
      ]);
      return {
        message: "Password updated.",
        secrets: ctx.input.password ? [] : [{ label: "Password", value: pw }],
      };
    },
  },
};
```

Supported input types: `text` (default), `password`, `email`, `number`, `textarea`, `select`, and `checkbox`.

Input validation fields enforced by the Go backend before `run(ctx)` executes: `required`, `default`, `options` (for `select`), `minLength`, `maxLength`, `pattern` (regular expression), `min`, and `max`.

Actions are only enabled in the portal while the link status is `active`.

## Errors: `UserError` vs internal failures

Throw `new UserError("...")` when the message is safe and useful for the end user to read (for example, a taken username or a password policy rejection). When an action form is open and `run(ctx)` throws `UserError`, the portal keeps the form open and displays the message inline.

Any other thrown error, timeout, or out-of-memory trap is recorded in full in the audit log and shown to the user as a generic failure.

## One-time secrets

Items returned in `secrets: [{ label, value, description? }]` are shown once in a copyable dialog over a `Cache-Control: no-store` response. bridgerr never stores them in SQLite or the audit log, and scrubs both returned secrets and values generated by `ctx.crypto` from captured logs and error strings.

Delivery depends on what triggered the hook:

| Trigger | What happens to returned secrets |
| --- | --- |
| User clicks Activate, Sync, or an action | Returned directly in that HTTP response |
| User signs in through OIDC (`provision: auto` or auto-resume) | Held in memory for 10 minutes and delivered once on the next portal load (`/api/v1/pending-secrets`) |
| SCIM push, admin operation, or hourly sweep | Discarded, with a count recorded in the audit log |

If you configure `provision: auto` on a service whose `register` returns a password, include a `reset_password` action so users provisioned in the background can obtain credentials when they first visit the portal.
