# Security model

bridgerr runs small JavaScript adapters with access to other applications' databases and APIs. The architecture isolates each script from host secrets, from other services' connections, and from the underlying machine.

## The sandbox

Every hook starts in a fresh QuickJS-NG instance, compiled to WebAssembly and run by wazero inside the bridgerr process. Nothing in memory survives from one hook to the next. bridgerr remembers one thing between runs, the result of `options`, by script, user and settings.

- **No files, environment or network.** The sandbox has no sockets and no environment variables. Its file system root is a path that cannot exist, so a script that tries to open a file or import another module ends with an error. The only module it can import is `bridgerr`, which is built in. QuickJS also has modules of its own for files, processes and raw bytecode. bridgerr removes their names from the engine before a script starts, so `import()` does not find them, however the script spells the name.
- **One way out.** A script reaches Go through a single function that takes the name of an operation and JSON. The helpers around it (`ctx.conn`, `path`, tagged SQL) are JavaScript in the same sandbox. They are there for convenience. Go checks every limit and permission again, so a script that replaces `JSON.parse` or `Array.prototype.push` only harms itself.
- **Time.** A hook ends at its deadline (`timeout`, 10 seconds by default), even in an endless loop. No host call starts or continues after it. Scripts cannot sleep.
- **Memory.** Each instance gets at most `runtime.memory_limit` (32 MiB by default).
- **Slots.** Up to 8 hooks run at once, and up to 4 of the same service, so that an app that hangs does not keep bridgerr from closing accounts in another. Others wait up to 30 seconds. Their own time starts when they get a slot.
- **Size.** One host call may carry 8 MiB and 200,000 values, a hook may return 1 MiB, and a log keeps 200 lines of 2000 bytes.
- **Password hashes.** bcrypt, argon2id, scrypt and PBKDF2 run in Go, where the memory limit of the sandbox does not apply. Their costs have [upper limits](adapters.md#limits), also for verifying a hash from the app's database. One memory-hard hash runs at a time, and a hash that would not finish before the deadline does not start.

`find(ctx)` is meant to look and not to change anything. bridgerr refuses `exec` in it. A script can get around that with `INSERT … RETURNING` in a query or a `POST` request, so treat it as protection against mistakes.

## Connections and least privilege

A script can only reach the connections listed under its own `services.<id>.connections` block. `requires` in the adapter says which ones it expects. It grants nothing: bridgerr compares it with the YAML and refuses to load an adapter whose connections, settings or keys are missing or of the wrong type. DSNs, tokens, passwords, session cookies and the headers from the YAML stay inside the Go process.

- **HTTP connections** lock requests to `base_url`.
  - A path that climbs out of it is refused, also in its encoded forms (`%2e%2e`) and in the form Java servers understand (`..;`). A path with an encoded slash or backslash is refused too, because many servers and proxies decode it and would answer with another resource.
  - Scripts cannot set `Host`, `Transfer-Encoding`, `Proxy-Authorization` and similar headers, and cannot replace the headers from the YAML.
  - bridgerr does not follow redirects, so credentials never go to another host.
  - An answer larger than `max_response_size` fails the call. So does `101 Switching Protocols`, which would keep the connection open.
  - The `login` request and `check` follow the same rules.
- **Logging in.** With [`login`](configuration.md#apps-with-a-login-route), bridgerr holds the password, and the token or cookies it got for it. It removes `Set-Cookie` and the header that carries the token from every answer before the script sees it. If an app returns new credentials in the body of an answer, the script can read those.
- **SQL connections** send values as bound parameters. In a tagged template (`` db.query`… ${value}` ``) every value is one, and a value inside quotes or a comment is an error. A script can still build a statement from strings, so look for that when you review one. Within a database, the script holds whatever privileges the database role has. Create a dedicated least-privilege database role per app, like `examples/invidious/grants.sql`. A PostgreSQL superuser can also read files and run programs on the database server.
  - **One file.** A SQLite connection reaches its own database file and no other, so a script cannot open bridgerr's own. SQLite asks bridgerr before it runs a statement, also one in a trigger or a view. bridgerr refuses `ATTACH`, `DETACH`, `VACUUM`, `load_extension()`, unknown kinds of virtual tables, and every pragma that changes something. The in-memory database of a [test](testing.md) follows the same rules.
  - **No leftovers.** Each statement outside `db.tx(fn)`, and each transaction, starts in a clean session. SQLite gets a new connection. PostgreSQL gets `DISCARD ALL` before a connection is used again, and bridgerr closes the connection if that fails. Settings from the DSN stay. `DISCARD ALL` does not reset `setseed()` or the connections `dblink` keeps open, so bridgerr closes the connection after a statement that names one of them. Other extensions can keep state of their own in a session. If an app's database has one, look up what `DISCARD ALL` does to it, or give each service its own connection in the YAML.
  - **Transactions.** Only `db.tx(fn)` starts and ends one. bridgerr refuses `BEGIN`, `COMMIT` and the like, and accepts one statement per call on PostgreSQL. If the database ends a transaction by itself, for example after a timeout, the rest of it fails and nothing of it stays.
  - **Size.** A result holds up to 10,000 rows and 8 MiB. bridgerr checks a PostgreSQL row before it loads it. In SQLite, a single value or row inside a statement can have 32 MiB.
  - **Time.** A statement ends at the `timeout` of its connection or at the end of the hook, whichever comes first. SQLite cannot stop in the middle of one function call, such as `instr()` on a large text. The hook goes on without it then, but the call uses a CPU and one of the two connections until it is done. If the statement writes or is part of a `tx`, it also keeps the write lock for that long, and the app cannot write to its own database.
  - **Errors.** PostgreSQL adds the whole row to some errors, password hash included, for example when a `NOT NULL` column is missing. bridgerr leaves that out and keeps the names of the table, column and constraint.

## Opaque signing keys

Service `settings` are plain JSON passed directly into JavaScript and printed during `bridgerr test`. Do not put secrets there. `bridgerr validate` warns if a setting name looks like a secret (`secret`, `password`, `hmac`, `api_key`, etc.).

When an adapter needs to compute an HMAC signature with an app's shared secret, declare that secret under `services.<id>.keys`. JavaScript receives an opaque handle (`ctx.keys.<name>`). Passing that handle to `ctx.crypto.hmac` computes the signature inside Go without the key bytes ever entering WebAssembly memory. The handle holds only the name of the key. Using it anywhere else, such as in a request, a statement or a string, throws.

## Authentication, sessions, and CSRF

- **OIDC login** uses Authorization Code flow with PKCE (`S256`), a random `state`, and a `nonce` verified on the ID token. What bridgerr has to remember until the browser comes back is in an encrypted `HttpOnly` cookie that lasts 10 minutes, so visitors who start sign-ins do not take up memory. The key is new with every start of bridgerr. Each sign-in has a cookie of its own, so two tabs do not disturb each other, and a browser keeps the last three. A callback with a `state` that no cookie knows changes nothing. `return_to` rejects external or protocol-relative URLs, and anything longer than 2 KiB.
- **Browser sessions** use 32-byte random tokens stored in SQLite as SHA-256 hashes. Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` whenever `server.base_url` uses `https://`. Over HTTPS their names start with `__Host-`, so another host under the same domain cannot plant one.
- **CSRF protection** requires `X-Requested-With: bridgerr` on every state-changing request (`/api/v1/*` non-GET and `/auth/logout`), and verifies `Origin` when present.
- **Session revocation** happens automatically when SCIM deactivates or deletes a user, even when bridgerr refuses the rest of that push. A sign-in that was under way at that moment ends without a session. Without SCIM, a session keeps the groups of the last sign-in until it ends or the user signs in again.
- **One person per username.** A sign-in or SCIM push that would give somebody another person's username is refused, see [Usernames](reconciliation.md#usernames). bridgerr never merges two `sub` values. Capitals, accents typed in different ways and invisible characters do not make a name different. Letters from other alphabets do: `еve` with a Cyrillic `е` is another person than `eve`, and looks the same. bridgerr allows such names, because it cannot tell a trick from somebody's real name. Let your identity provider decide who may choose which username, and compare the `sub` when it matters.
- **Unverified email addresses** are never used as a username. Adapters see `ctx.user.emailVerified` and should not find or admit anybody by an address without it. It is true when the identity provider sends `email_verified: true`, or pushes the address over SCIM. SCIM cannot say that an address is unverified, so check that your identity provider pushes only verified ones. If the last sign-in had `email_verified: false` for the same address, that counts.
- **Web UI headers** set a strict Content Security Policy (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: same-origin`.
- **SCIM authentication** checks the bearer token in constant time (`crypto/subtle`).

## Secret handling and audit redaction

These values get extra protection: what a hook returns in `secrets`, what `ctx.crypto` generates, the credentials of the service's connections, and what somebody types into a `password` field of an action.

- API responses always carry `Cache-Control: no-store`.
- One-time secrets are never written to SQLite or the audit log. They wait in RAM until the owner confirms that they have them, because an answer can get lost: for at most 7 days before the first time bridgerr hands them out, and for an hour after the last time. During that hour, anybody with the owner's session can read them again. Deleting the account and restarting bridgerr clear them too.
- When a hook returns an account that belongs to somebody else, bridgerr shows its secrets to nobody. The audit log says how many there were.
- bridgerr removes them from log lines, error messages, causes and the source line shown with an error before it stores any of these. Of `ctx.crypto` this covers random values, password hashes, PBKDF2 and scrypt keys, signatures made with `ctx.keys`, and digests and encodings of any of these.
- It also finds them inside JSON, a URL or HTML, where some characters are written differently (`\/`, `\u00fc`, `%2f`, `&quot;`), and inside JSON that is a string in other JSON. Deeper nesting and other encodings that an app applies to a password, such as Base64, stay readable.
- Three things stay readable: UUIDs, values shorter than 4 characters, and a secret the script changed in JavaScript, for example by reversing it, or that the app cut short. Removing very short values would leave holes in ordinary words, and those would give the value away.
- bridgerr remembers up to 1000 such values and 1 MiB of them per run. A hook that generates more fails.
- A hook can return 10 secrets. If it returns more, it fails, and bridgerr leaves its log out.
- If a script accidentally echoes a returned secret into `state` or `info`, bridgerr drops that field and records a warning. If a secret appears in `externalId`, bridgerr rejects the hook result.

## Trust boundary

Sandboxing stops a script from stealing host credentials or reaching unrelated apps, not from misusing the connection you granted it. Read any adapter recipe before deploying it against a real database.
