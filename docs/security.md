# Security model

bridgerr runs small JavaScript adapters with access to other applications' databases and APIs. The architecture isolates each script from host secrets, from other services' connections, and from the underlying machine.

## QuickJS WebAssembly sandbox

Every hook invocation starts a fresh QuickJS-NG WebAssembly instance inside wazero. Nothing persists in memory from one invocation to the next.

- **No filesystem, environment, or network.** The WASI root is mounted at `/dev/null/bridgerr-sandbox`, where no file can exist, so any filesystem or module import attempt traps immediately. `std` and `os` globals are not available, and the sandbox has no sockets.
- **Wall-clock timeout.** Each instance runs with `CloseOnContextDone` enabled against the hook deadline (default `10s`). Even an infinite loop stops when the deadline expires.
- **Hard memory cap.** Linear WASM memory is capped per invocation (default `32MiB`). Exceeding it terminates the run with an out-of-memory error.
- **Single host boundary.** Scripts communicate with Go through one JSON dispatcher that exposes only `ctx.conn`, `ctx.keys`, `ctx.crypto`, and `ctx.log`.

## Connections and least privilege

A script can only reach the connections listed under its own `services.<id>.connections` block. Raw DSNs, bearer tokens, basic auth passwords, and custom auth headers stay inside the Go process.

- **HTTP connections** lock requests to `base_url` and reject path traversal, embedded credentials, or hop-by-hop headers (`Host`, `Transfer-Encoding`, `Proxy-Authorization`, etc.). Redirects are never followed automatically so injected credentials cannot leak to another host. Host-injected headers cannot be read or overwritten by scripts, and responses larger than `max_response_size` fail the call.
- **SQL connections** always use parameterized queries (`$1` on Postgres, `?` on SQLite). Within a database, however, the script holds whatever privileges the database role has. Create a dedicated least-privilege database role per app, like `examples/invidious/grants.sql`.

## Opaque signing keys

Service `settings` are plain JSON passed directly into JavaScript and printed during `bridgerr test`. Do not put secrets there. `bridgerr validate` warns if a setting name looks like a secret (`secret`, `password`, `hmac`, `api_key`, etc.).

When an adapter needs to compute an HMAC signature with an app's shared secret, declare that secret under `services.<id>.keys`. JavaScript receives an opaque handle (`ctx.keys.<name>`) whose string representation is `[key <name>]`. Passing that handle to `ctx.crypto.hmacSha256` computes the signature inside Go without the key bytes ever entering WebAssembly memory.

## Authentication, sessions, and CSRF

- **OIDC login** uses Authorization Code flow with PKCE (`S256`), a random `state` bound to a short-lived `HttpOnly` cookie, and a `nonce` verified on the ID token. `return_to` rejects external or protocol-relative URLs.
- **Browser sessions** use 32-byte random tokens stored in SQLite as SHA-256 hashes. Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` whenever `server.base_url` uses `https://`.
- **CSRF protection** requires `X-Requested-With: bridgerr` on every state-changing request (`/api/v1/*` non-GET and `/auth/logout`), and verifies `Origin` when present.
- **Session revocation** happens automatically when SCIM deactivates or deletes a user.
- **Web UI headers** set a strict Content Security Policy (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: same-origin`.
- **SCIM authentication** checks the bearer token in constant time (`crypto/subtle`).

## Secret handling and audit redaction

Values returned in `secrets` and credentials generated through `ctx.crypto` receive extra protection:

- API responses always carry `Cache-Control: no-store`.
- One-time secrets are never written to SQLite or the audit log. Pending secrets generated during OIDC login stay in RAM for at most 10 minutes and are cleared on first read.
- Captured script log lines (capped at 200 lines of 2000 bytes each) and error messages are scrubbed of both generated `ctx.crypto` outputs and returned `secrets` before storage.
- If a script accidentally echoes a returned secret into `state` or `info`, bridgerr drops that field and records a warning. If a secret appears in `externalId`, bridgerr rejects the hook result.

## Trust boundary

Sandboxing stops a script from stealing host credentials or reaching unrelated apps, not from misusing the connection you granted it. Read any adapter recipe before deploying it against a real database.
