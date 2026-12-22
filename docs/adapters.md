# Writing adapters

An adapter tells bridgerr how to create, change, block and delete an account in one app. It is a single JavaScript file. bridgerr runs it in a sandbox and gives it the database or HTTP connections you name for that service, nothing else.

[Writing and testing an adapter](testing.md) takes you through the work step by step, starting with `bridgerr new`. This page starts with a complete adapter and then explains every part.

## A complete adapter

This one manages accounts in a PostgreSQL table `users (id, name, email, password, disabled)`.

<!-- test: complete -->
```js
import { AccountMissingError, defineAdapter, UserError } from "bridgerr";

/**
 * An UPDATE that hits no row means that somebody deleted the account in the app.
 * @param {{ rowsAffected: number }} result
 */
function mustHit(result) {
  if (result.rowsAffected === 0) throw new AccountMissingError();
}

export default defineAdapter({
  // What the service's YAML has to provide.
  requires: {
    connections: { db: "postgres" },
    settings: { email_domain: { type: "string", optional: true, description: "Only accept addresses of this domain" } },
  },

  // What the app should know about the person. A change here runs update().
  options(user) {
    return { username: user.username.toLowerCase(), email: user.email };
  },

  // The account the person already has, for an administrator to connect.
  find(ctx) {
    const row = ctx.conn.db.queryOne`SELECT id, name FROM users WHERE name = ${ctx.options.username}`;
    return row && { externalId: row.id, info: { Username: row.name } };
  },

  register(ctx) {
    const { db } = ctx.conn;
    const { username, email } = ctx.options;
    const domain = ctx.settings.email_domain;
    if (domain && !(ctx.user.emailVerified && email.endsWith("@" + domain))) {
      throw new UserError(`You need a verified address at ${domain}.`);
    }
    if (db.queryOne`SELECT 1 FROM users WHERE name = ${username} OR email = ${email}`) {
      throw new UserError("That username or email is taken. Ask an administrator to connect the account to you.");
    }

    const password = ctx.crypto.randomPassword();
    const row = db.queryOne`
      INSERT INTO users (name, email, password)
      VALUES (${username}, ${email}, ${ctx.crypto.bcryptHash(password)})
      RETURNING id`;
    if (!row) throw new Error("the INSERT returned no id");
    return {
      externalId: row.id,
      info: { Username: username, Email: email },
      secrets: [{ label: "Password", value: password }], // shown once, never stored
    };
  },

  update(ctx) {
    const { username, email } = ctx.options;
    mustHit(ctx.conn.db.exec`UPDATE users SET name = ${username}, email = ${email} WHERE id = ${ctx.link.externalId}`);
    return { info: { Username: username, Email: email } };
  },

  suspend(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE users SET disabled = true WHERE id = ${ctx.link.externalId}`);
  },

  resume(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE users SET disabled = false WHERE id = ${ctx.link.externalId}`);
  },

  delete(ctx) {
    ctx.conn.db.exec`DELETE FROM users WHERE id = ${ctx.link.externalId}`;
  },

  status(ctx) {
    const row = ctx.conn.db.queryOne`SELECT name, email FROM users WHERE id = ${ctx.link.externalId}`;
    return row ? { exists: true, info: { Username: row.name, Email: row.email } } : { exists: false };
  },

  actions: {
    reset_password: {
      label: "Reset password",
      confirm: "Your current password stops working. Continue?",
      run(ctx) {
        const password = ctx.crypto.randomPassword();
        mustHit(ctx.conn.db.exec`UPDATE users SET password = ${ctx.crypto.bcryptHash(password)} WHERE id = ${ctx.link.externalId}`);
        return { message: "Your password was changed.", secrets: [{ label: "Password", value: password }] };
      },
    },
  },
});
```

The service that uses it:

```yaml
services:
  notes:
    name: Notes
    script: notes.js
    connections: { db: notes_db } # ctx.conn.db is the connection notes_db
    settings: { email_domain: example.com }
    on_revoke: suspend
```

## Set up your editor

`bridgerr sdk > bridgerr.d.ts` prints the types that match your binary. Keep the file next to your scripts, with this `jsconfig.json`:

```json
{
  "compilerOptions": {
    "checkJs": true,
    "strict": true,
    "target": "es2023",
    "lib": ["es2023"],
    "module": "es2022",
    "moduleResolution": "bundler",
    "types": [],
    "noEmit": true
  },
  "include": ["*.js", "bridgerr.d.ts"]
}
```

`bridgerr new` writes both. The editor then knows `ctx.settings.email_domain`, `ctx.options.username` and each action's `ctx.input`, and underlines a misspelled one. TypeScript reads the object from top to bottom, so write `requires` and `options` before the hooks. `defineAdapter` returns its argument unchanged. It exists for these types.

A function outside of it needs a comment to be checked, like `mustHit` above. For one that takes the whole `ctx`, from hooks and actions alike, that is:

<!-- test: helper -->
```js
/** @param {import("bridgerr").Context} ctx */
function signOut(ctx) {
  ctx.conn.db.exec`DELETE FROM sessions WHERE user_id = ${ctx.link.externalId}`;
}
```

## Hooks

Only `register` is required.

| Hook | When bridgerr calls it | What it returns |
| --- | --- | --- |
| `options(user, { settings })` | Before it compares a user with their account | The account the app should have, as an object of JSON values |
| `find(ctx)` | An administrator connects an existing account | `{ externalId, state?, info? }`, or `null` when there is none |
| `register(ctx)` | The user sets up their account, or gains access with `provision: auto` | `{ externalId, state?, info?, secrets? }` |
| `update(ctx)` | `options(user)` returns something else than the last time | `{ externalId?, state?, info? }` or nothing |
| `suspend(ctx)` | The user loses access with `on_revoke: suspend`, or with `on_revoke: delete` before the account is deleted, or an administrator suspends the account | Same as `update` |
| `resume(ctx)` | Access comes back, or an administrator resumes the account | `{ message?, externalId?, state?, info?, secrets? }` or nothing |
| `delete(ctx)` | The user or an administrator deletes the account, or `delete_after` has passed since access was lost with `on_revoke: delete` | Nothing |
| `status(ctx)` | The user presses **Check now**, or an administrator connects an account | `{ exists, info? }` |
| `actions.<id>.run(ctx)` | The user presses the button | Same as `resume` |

`on_revoke: suspend` needs both `suspend` and `resume`. `on_revoke: delete` needs `delete`, and the other two as well unless the service sets `delete_after: 0`. bridgerr refuses to load the adapter without them. Without `update`, a changed account becomes "out of sync" and waits for an administrator. [Reconciliation](reconciliation.md) describes the order of events.

A hook can be `async`, but nothing requires it: SQL, HTTP and crypto calls return their result directly.

You can also export hooks by name (`export function register(ctx) {}`) and mix both styles. `delete` is a reserved word, so a named export needs `export { remove as delete }`. An unknown property is an error in the default object, in an action and in its inputs.

### What hooks return

- **`externalId`** identifies the account in the app. Prefer an id that survives a rename. A number becomes text. You can still compare it with an integer column. At most 512 bytes.
- **`state`** is data for later hooks, available as `ctx.link.state`. `register` sets it. Every other hook merges its keys into it. At most 64 KiB.
- **`info`** is what the user sees about the account, as `{ Label: value }`. A new `info` replaces the old one. At most 24 entries with values of up to 512 bytes.
- **`secrets`** are shown to the user once. See [One-time secrets](#one-time-secrets).
- **`message`** is one sentence for the user, up to 500 bytes.

Any other key is an error, so a misspelled `secret:` does not go unnoticed. The table above says which keys each hook can return. If only a detail of what `register` returned is wrong, bridgerr keeps the account and names the detail in the audit log. `bridgerr test` fails in that case too.

Put the name the person knows themselves by in that app **first in `info`**. The portal shows the value of the first entry next to the status, as in "Connected as ada". Entries keep the order you write them in, with one exception that comes from JavaScript: a label that is a whole number, such as `"2024"`, moves to the front. Return a list, `[{ label, value }, …]`, if you need such a label.

### Rules

1. **Never take over an account.** `register` has to refuse a name that is taken, with a `UserError`. The existing account may belong to somebody else. An administrator can connect it with `find`.
2. **Create the account last, or in a transaction.** When `register` throws an error, bridgerr assumes that no account exists, and may run it again. If a later step fails, undo the first ones before you throw. bridgerr itself takes care of [lost answers](#when-an-answer-gets-lost) and of bugs.
3. **`find` only looks.** `exec` throws there, also inside `tx`. This catches mistakes. It is not a permission: a query with `INSERT … RETURNING` or an HTTP `POST` still goes out.
4. **Keep nothing in variables.** Every hook starts in a fresh sandbox. Only `state` and `info` survive.
5. **Make `suspend`, `resume` and `delete` repeatable.** bridgerr runs them again after a timeout, when the first try may have worked.
6. **Trust an address only if it is verified.** Do not find, adopt or admit anybody by their email address unless `ctx.user.emailVerified` is true. Otherwise somebody can enter another person's address at the identity provider and get that person's account.
7. **Check that your `UPDATE` hit a row.** A statement that finds no row succeeds, so without the check bridgerr would report a password that was never set. Throw an `AccountMissingError` when `rowsAffected` is 0 or the API answers 404. An `UPDATE` counts the rows it finds, also when it does not change them.

### `options(user, { settings })`

`options` sees the user and the service's settings, and nothing else. Use a setting for the name of a group, so that the script works for somebody else's groups too:

<!-- test: options -->
```js
requires: { settings: { admin_group: { type: "string", default: "admins" } } },

options(user, { settings }) {
  return { username: user.username, admin: user.groups.includes(settings.admin_group) };
},
```

It has to return the same for the same user and settings. bridgerr remembers the results, and compares them with the options it applied last. So a random value or the date of today has no place in there. If you change a setting that `options` uses, the next check runs `update` for everybody whose options are different now.

Do not put secrets in it. bridgerr stores the result and shows it to administrators. Without `options`, the result is `{ username, email, name }`.

Throw a `UserError` if the user cannot have an account, for example because the app does not allow their username.

## `requires`

`requires` lists what the YAML has to provide. bridgerr checks it when it loads the adapter, and `bridgerr validate` checks it before that. A missing entry is reported with the key to add:

```text
services.notes.connections.db is missing: the adapter needs a connection of type postgres under that name
```

```js
requires: {
  connections: { db: ["postgres", "sqlite"], api: "http" },
  settings: {
    table: { type: "string", default: "users" },
    quota: { type: "number", optional: true, description: "MiB per user" },
  },
  keys: ["signing"],
},
```

- **`connections`** maps the name you use, `ctx.conn.<name>`, to `"postgres"`, `"sqlite"` or `"http"`, or to a list of types you support. `ctx.conn.db.type` tells you which one it is.
- **`settings`** describes `ctx.settings`. The types are `"string"`, `"number"`, `"boolean"`, `"string[]"` and `"object"`. A setting without `default` and without `optional: true` has to be in the YAML. An optional one that is missing is `undefined`. `bridgerr validate` prints the description when a setting is missing, and warns about settings the adapter does not declare.
- **`keys`** lists the signing keys the adapter cannot work without. Leave out a key that only some configurations need, and check `ctx.keys.<name>` yourself.

Settings are not for secrets. The script can read them and copy them into a log. Put passwords and tokens for the app into the connection, and signing secrets into `keys`.

## `ctx`

| Property | Contents |
| --- | --- |
| `ctx.user` | `sub`, `username`, `email`, `emailVerified`, `name`, `groups`, `active`, `claims`. `sub` never changes. Usernames and emails do. `emailVerified` is true when the identity provider says so in the claim `email_verified`. An address that arrived over SCIM counts as verified unless the claim says otherwise. |
| `ctx.options` | What `options(user)` returned. |
| `ctx.prevOptions` | In `update`: the options applied last. Otherwise `null`. After an update that failed they can equal `ctx.options`, so write every field, not only the ones that differ. |
| `ctx.link` | `externalId`, `state` and `status`. Before `register`, `externalId` is `""`. |
| `ctx.input` | In an action: the submitted form. Otherwise `null`. |
| `ctx.settings` | The service's `settings:`, with the defaults from `requires`. |
| `ctx.service` | `id`, `name` and `url` of the service. |
| `ctx.event` | The name of the hook, or `action:<id>`. |
| `ctx.conn` | The connections, by the names in the service's `connections:`. |
| `ctx.keys` | Handles for the service's `keys:`. |
| `ctx.crypto` | Random values, password hashes, digests and encodings. |
| `ctx.log` | `info(…)` and `warn(…)` write to the audit log entry of this run. `console` does the same. |

The data in `ctx` is frozen. Copy it if you want to change it.

## SQL

A database connection has four methods:

- `query` returns an array of rows.
- `queryOne` returns the first row, or `null`.
- `exec` returns `{ rowsAffected }`, and on SQLite `lastInsertId`.
- `tx(fn)` runs `fn(tx)` in a transaction.

Write statements as tagged templates. Each `${value}` becomes a bound parameter, `$1` on PostgreSQL and `?` on SQLite, so a value can never change the statement:

```js
const row = db.queryOne`SELECT id FROM users WHERE name = ${name}`;
```

This has some consequences:

- Do not put quotes around `${…}`. Text in quotes is text, so bridgerr throws. For a pattern, put the wildcard into the value: `` LIKE ${`%${text}%`} ``.
- Parameters are values, never names of tables or columns.
- Do not write your own `$1` or `?` in a template.
- PostgreSQL cannot always infer the type of a parameter. Add a cast then: `${value}::text IS NULL`, `ANY(${list}::text[])`.
- Backslashes reach the database as you typed them, so `LIKE '\_%'` works.
- A template can continue over several lines and contain SQL comments.

Every method also takes a string with placeholders and an array. Use this form for a table name from the settings. Check the name first, because nothing else does:

<!-- test: table -->
```js
const table = ctx.settings.table;
if (!/^[a-z_]+$/.test(table)) throw new Error(`"${table}" is not a table name`);
const rows = ctx.conn.db.query(`SELECT id FROM ${table} WHERE name = $1`, [ctx.options.username]);
```

### Values

| JavaScript | What the database gets |
| --- | --- |
| `null`, boolean, number, string, `bigint` | The same value. PostgreSQL refuses a number or boolean for a `text` column, so write `String(id)`. It also refuses 5.5 for an integer column. Fixtures in a test do not notice either. |
| `Date` | Its ISO 8601 text |
| `Uint8Array`, `ArrayBuffer` | Bytes, for `bytea` and `BLOB` |
| Array | A PostgreSQL array. SQLite has none, so pass `JSON.stringify(list)` and use `json_each(?)`. |
| Other objects | JSON text |
| `undefined`, `NaN`, a promise, a key | An error. `undefined` is nearly always a typing mistake. Write `null` for SQL `NULL`. |

In rows, PostgreSQL timestamps are ISO 8601 strings, and SQLite dates are what the app stored. Binary columns are `Uint8Array`. Integers beyond 2^53 are strings, also inside JSON columns, and so is a `numeric` with more digits than a JavaScript number holds.

### Transactions

```js
ctx.conn.db.tx((tx) => {
  tx.exec`UPDATE users SET name = ${to} WHERE name = ${from}`;
  tx.exec`UPDATE sessions SET user_name = ${to} WHERE user_name = ${from}`;
});
```

`tx` commits when the function returns, and rolls back when it throws. It returns what the function returns. The function cannot be `async`. Use its argument for every statement inside: `ctx.conn.db` throws while a transaction on it is open, because it would wait for the transaction's own locks. A hook can have 4 transactions open at once, on different connections.

Only `tx` starts and ends a transaction: `BEGIN`, `COMMIT` and `ROLLBACK` are refused. Each statement outside `tx` starts in a clean session, so `SET` and temporary tables work only inside. On SQLite, `ATTACH`, `VACUUM` and pragmas that change something are always refused. On PostgreSQL, a call takes one statement.

## HTTP

An HTTP connection has `get`, `post`, `put`, `patch`, `delete` and `request(method, path, options)`. The YAML holds the address and the credentials. bridgerr adds them to each request. It also [logs in](configuration.md#apps-with-a-login-route) if the app hands out a token or a session that way, so a script never deals with a password or token of the app.

```js
import { path, UserError } from "bridgerr";

const res = ctx.conn.api.post("/users", { json: { username, email }, expect: [201, 409] });
if (res.status === 409) throw new UserError("That username is taken.");

ctx.conn.api.delete(path`/users/${ctx.link.externalId}`, { expect: [204, 404] });
```

**`expect`** lists the status codes you can handle. Any other throws an `HttpError` that names the request, the status and the start of the body. Without `expect` no status throws, and you check `res.ok` or `res.status` yourself.

**`path`** encodes each value, so an id with a `?`, `#` or `;` in it stays one segment. Two values throw:

- An empty one. A missing id would turn `DELETE /users/7` into `DELETE /users/`.
- One with a `/` or `\`, when you send the request. Many servers and proxies decode `%2F`, so `admin/keys` could reach another resource. Refuse such a username in `options` with a `UserError`, or use the app's numeric id.

| Option | Meaning |
| --- | --- |
| `query` | Query parameters as an object. A list repeats the name. `null` and `undefined` are left out. |
| `headers` | More headers. They cannot replace the connection's own. |
| `json`, `form`, `body` | The request body, one of them. `body` is a string. |
| `expect` | A status code, or a list of them. |

A response has `status`, `ok`, `headers` (names in lower case), `body` (text) and `json` (the parsed body, or `undefined` unless the content type is JSON).

Paths are relative to the connection's `base_url` and cannot leave it. bridgerr does not follow redirects. It returns them to you. A response larger than the connection's `max_response_size` throws.

## Actions

An action is a button in the portal. Its id, the key in `actions`, consists of lower-case letters, digits, `_` and `-`.

```js
actions: {
  reset_password: {
    label: "Reset password",
    description: "Choose a password, or leave the field empty to get one.",
    confirm: "Your current password stops working. Continue?",
    inputs: [
      { name: "password", label: "New password", type: "password", minLength: 8 },
      { name: "sign_out", label: "Sign out everywhere", type: "checkbox", default: true },
    ],
    run(ctx) {
      const password = ctx.input.password ?? ctx.crypto.randomPassword();
      // …
      return {
        message: "Your password was changed.",
        secrets: ctx.input.password ? [] : [{ label: "Password", value: password }],
      };
    },
  },
},
```

`dangerous: true` marks an action that destroys something. The input types are `text` (the default), `password`, `email`, `number`, `textarea`, `select` with `options`, and `checkbox`. bridgerr checks `required`, `minLength`, `maxLength`, `pattern`, `min`, `max` and the choices of a `select` before `run` starts. An empty field arrives as `null`, and a checkbox always as `true` or `false`.

Users can only run actions while their account is active.

## Errors

**`UserError`** is for the user. They read its message as you wrote it. After a failed `register`, `update`, `suspend`, `resume` or `delete`, it stays next to the account until a later attempt ends differently. bridgerr does not expect a retry to help, so say what the user can do or whom to ask. Use it for a taken username or a password the app would refuse. When the user has filled in a form, it stays open.

**`AccountMissingError`** says that the app no longer has the account. bridgerr marks the account as missing, which is also what it does when `status` returns `{ exists: false }`, and the user reads "The account could not be found in the app." In `delete` it means that there is nothing left to do. In `options`, `find` and `register` there is no account yet, so there it is an error like any other.

Of every other error, the user reads only "That did not work. Try again, and ask an administrator if it keeps failing." The audit log gets the message, the line of the script and the causes:

```text
SqlError: relation "user_accounts" does not exist [42P01]
at notes.js:17:29
   17 |     const row = ctx.conn.db.queryOne`SELECT id FROM user_accounts WHERE name = ${name}`;
      |                             ^
```

For errors of the engine itself, such as reading a property of `undefined`, the marked spot is approximate.

| Class | Thrown by | Properties |
| --- | --- | --- |
| `UserError` | You | |
| `AccountMissingError` | You. The message is optional and goes to the audit log. | |
| `SqlError` | A statement the database refused | `code` (`"23505"`, `"SQLITE_CONSTRAINT_UNIQUE"`), `constraint` (PostgreSQL) |
| `HttpError` | A status that `expect` does not list | `status`, `response` |

Checking for a taken name before the `INSERT` leaves a gap in which somebody else can take it. Let the database decide, and keep the reason with `cause`:

<!-- test: conflict -->
```js
try {
  ctx.conn.db.exec`INSERT INTO users (name) VALUES (${ctx.options.username})`;
} catch (e) {
  if (e instanceof SqlError && e.code === "23505") {
    throw new UserError("That username is taken.", { cause: e });
  }
  throw e;
}
```

### When an answer gets lost

A request can time out although the app has done what it asked for. Nobody knows then whether there is an account, and another `register` could create a second one. bridgerr keeps track of these calls, whatever the script does with the error:

- a request other than `GET`, `HEAD` and `OPTIONS` that timed out, broke off, or got a 502, 503 or 504 or a body over `max_response_size`
- a statement outside `tx`, or the end of a `tx`, whose answer did not arrive. A `SELECT` counts only if it calls a function other than the usual ones, because the app may have a function that creates accounts.

If `register` returns an `externalId` after that, all is well. If it throws, the setup is [unfinished](reconciliation.md#unfinished-registrations) and waits for an administrator, who reads which call it was. That includes a `UserError`, and a script that looked for the account and did not find it: the app may still be working on the request. The user reads the `UserError` all the same.

Send something harmless first, such as the request that checks whether the name is free. While the app is down, `register` then fails before it could create anything, and the user can simply try again.

To spare the administrator more work, look for the account after a lost answer and return it if it is there. Do that only if you made sure before the request that the name was free. Otherwise the account can be somebody else's.

A `register` that breaks after it changed something is unfinished too: at its time or memory limit, or with an error you did not throw, such as the `TypeError` for `res.json.id` when the answer was not JSON.

## One-time secrets

The user sees `secrets: [{ label, value, description? }]` in a dialog, until they say that they have saved them. bridgerr keeps them in memory and never writes them to disk. A hook can return up to 10.

| What started the hook | When the user sees the secrets |
| --- | --- |
| The user, in the portal | At once. If the answer gets lost, the portal shows them the next time it loads, for up to an hour. |
| A sign-in or an administrator | When the user next opens the portal, for up to 7 days. Nobody else sees them. |
| A SCIM push or the hourly check | Never. bridgerr throws them away, and the audit log says so. |

A newer secret with the same `label` replaces the older one on that service. Two runs of one action with different input keep both. So use the same label for the same thing in `register`, `resume` and your actions.

A restart of bridgerr loses secrets that are still waiting. So with `provision: auto`, nobody may see the first password. Add an action that sets a new one.

### Apps that can't disable an account

Some apps have no switch to block an account. Replace the password with a random one in `suspend`, and set a new one in `resume`:

<!-- test: suspend -->
```js
suspend(ctx) {
  const id = ctx.link.externalId;
  const nobodyKnows = ctx.crypto.bcryptHash(ctx.crypto.randomPassword());
  ctx.conn.db.tx((tx) => {
    mustHit(tx.exec`UPDATE users SET password = ${nobodyKnows} WHERE id = ${id}`);
    tx.exec`DELETE FROM sessions WHERE user_id = ${id}`;
  });
},

resume(ctx) {
  const password = ctx.crypto.randomPassword();
  mustHit(ctx.conn.db.exec`UPDATE users SET password = ${ctx.crypto.bcryptHash(password)} WHERE id = ${ctx.link.externalId}`);
  return { message: "Your account is back, with a new password.", secrets: [{ label: "Password", value: password }] };
},
```

- **A password only guards the sign-in.** Look for everything else that lets the person in: sessions, API tokens, app passwords, a "remember me" cookie. Delete those too, then try it with a browser that is still signed in.
- **Somebody has to see the new password.** The table above says who does. When access comes back through a SCIM push or the hourly check, nobody does. So add an action that sets a new password.
- **The app may send a password by email.** If it has a "forgot password" page, a suspended user can use it to get back in. Change the email address as well in that case, and set it again in `resume`.

Never put a secret into `state`, `info` or `externalId`. If one of them contains a value from `secrets`, bridgerr drops the `state` or `info`, or rejects the `externalId`. From logs and error messages it also removes returned secrets, what `ctx.crypto` generated or derived, the credentials of your connections, and what somebody typed into a `password` field. [Security model](security.md#secret-handling-and-audit-redaction) has the exceptions.

## Crypto

`ctx.crypto` runs in bridgerr, not in the sandbox.

| Function | Result |
| --- | --- |
| `randomPassword(options?)` | 24 letters and digits, at least one of each kind. Options: `length` (4 to 256), `lower`, `upper`, `digits`, `symbols`, `symbolSet`, or `charset` for an alphabet of your own. |
| `randomHex(n)`, `randomBase64Url(n)`, `randomBytes(n)` | `n` random bytes (up to 1024) as hex, as unpadded base64url or as a `Uint8Array` |
| `randomUUID()` | A version 4 UUID |
| `bcryptHash(password, cost?)`, `bcryptVerify(password, hash)` | `$2a$…` with cost 10. Passwords over 72 bytes throw. |
| `argon2idHash(password, options?)`, `argon2idVerify(password, hash)` | `$argon2id$…` with `memory` 65536 KiB, `time` 3 and `threads` 2 |
| `pbkdf2(password, salt, { iterations, hash?, keyLength?, encoding? })` | 32 bytes with SHA-256 |
| `scrypt(password, salt, { N?, r?, p?, keyLength?, encoding? })` | 32 bytes with `N` 32768, `r` 8 and `p` 1 |
| `sha256(data, encoding?)`, `sha512`, `sha1`, `md5` | A digest |
| `hmac(hash, key, data, encoding?)` | A signature. `hmacSha256(key, data, encoding?)` is short for `hmac("sha256", …)`. |
| `timingSafeEqual(a, b)` | Compares without telling through its duration where the difference is |
| `hex`, `base64`, `base64url` | Each has `encode(data)` and `decode(text)` |

`data` is text, which counts as UTF-8, or bytes. `encoding` is `"hex"` (the default), `"base64"`, `"base64url"` or `"bytes"`. `sha1` and `md5` are broken. They are there for apps that still store them, not for anything new.

### Signing keys

Put a secret the app shares with you, such as an HMAC key, under the service's `keys:`. `ctx.keys.<name>` is a handle that `hmac` accepts as the key. The script cannot read the key itself, and using the handle for anything else throws. A password or token that the app wants to see belongs in the connection.

```js
const signature = ctx.crypto.hmac("sha256", ctx.keys.signing, payload, "base64url");
```

### Limits

A cost that is too high would block a CPU or fill the memory, so there are limits. They apply to verifying too, where the cost comes from the app's database.

| Function | Limit |
| --- | --- |
| bcrypt | cost 15 |
| argon2id | `memory` 262144 KiB, `time` 16, `threads` 16 |
| scrypt | 128 MiB (`128 * N * r`), and `N * r * p` up to 4194304 |
| pbkdf2 | 10 million iterations |
| pbkdf2 and scrypt | `keyLength` 512 |

If a hash would take longer than the hook has left, the call throws and says so.

### Password formats of common frameworks

Copy the function you need. Each one makes a hash the framework accepts at sign-in.

**Django**, `pbkdf2_sha256$…`:

<!-- test: django -->
```js
/**
 * @param {import("bridgerr").Context} ctx
 * @param {string} password
 */
function djangoHash(ctx, password, salt = ctx.crypto.randomPassword({ length: 22 })) {
  const iterations = 1_000_000;
  const hash = ctx.crypto.pbkdf2(password, salt, { iterations, encoding: "base64" });
  return `pbkdf2_sha256$${iterations}$${salt}$${hash}`;
}
```

**Werkzeug** (Flask), `scrypt:32768:8:1$…`:

<!-- test: werkzeug -->
```js
/**
 * @param {import("bridgerr").Context} ctx
 * @param {string} password
 */
function werkzeugHash(ctx, password, salt = ctx.crypto.randomPassword({ length: 16 })) {
  const hash = ctx.crypto.scrypt(password, salt, { N: 32768, r: 8, p: 1, keyLength: 64 });
  return `scrypt:32768:8:1$${salt}$${hash}`;
}
```

**ASP.NET Core Identity**, version 3:

<!-- test: aspnet -->
```js
/**
 * @param {import("bridgerr").Context} ctx
 * @param {string} password
 */
function aspnetHash(ctx, password, salt = ctx.crypto.randomBytes(16)) {
  const iterations = 100_000;
  const key = ctx.crypto.pbkdf2(password, salt, { hash: "sha512", iterations, encoding: "bytes" });
  const out = new Uint8Array(13 + salt.length + key.length);
  const header = new DataView(out.buffer);
  header.setUint8(0, 1); // the format
  header.setUint32(1, 2); // HMAC-SHA512
  header.setUint32(5, iterations);
  header.setUint32(9, salt.length);
  out.set(salt, 13);
  out.set(key, 13 + salt.length);
  return ctx.crypto.base64.encode(out);
}
```

Some apps expect bcrypt hashes to start with `$2b$` or `$2y$`. The rest is the same, so `hash.replace("$2a$", "$2y$")` is enough.

## What the sandbox has

The language is modern JavaScript (ES2023). Of the web APIs there are `TextEncoder`, `TextDecoder` (UTF-8), `atob`, `btoa`, `URLSearchParams`, `structuredClone`, `performance.now()` and `console`. `UserError` is also a global.

`import` works for `"bridgerr"` only. There are no files, no environment variables, no `fetch` and no `process`.

`setTimeout` and `setInterval` throw. A hook runs from start to end, and nothing could wake it up later. To wait for the app, return and let **Check now** look again.

## Limits of a run

| What | Limit |
| --- | --- |
| Time | The service's `timeout`, 10 seconds by default. It starts when the hook starts. |
| Memory | `runtime.memory_limit`, 32 MiB by default |
| Hooks at the same time | 8, and 4 of the same service. A hook waits up to 30 seconds for its turn. |
| One call to a connection or to `ctx.crypto` | 8 MiB and 200,000 values |
| A value or row inside a SQLite statement | 32 MiB |
| What a hook returns | 1 MiB |
| Log | 200 lines of 2000 bytes |

[Security model](security.md) explains what these protect.
