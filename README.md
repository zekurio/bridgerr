# bridgerr

bridgerr is a self-hosted OIDC account portal and SCIM 2.0 provisioning bridge for apps that support neither. Users sign in to a small portal through your identity provider and create, sync, or delete their own accounts in those apps. When the identity provider pushes user or group changes over SCIM, bridgerr keeps the app accounts in line with them.

App behavior lives in one JavaScript file per app. Each hook runs in a fresh QuickJS WebAssembly sandbox and can only call the database or HTTP connections bound to that service in YAML. The script never sees a DSN, API token, or signing key.

Everything ships as one static Go binary with the Solid web UI embedded and one SQLite database file.

## What v1 leaves out

- No maintained adapter catalog. `examples/` holds reference recipes that nobody maintains, starting with [Invidious](examples/invidious/README.md).
- No reverse-proxy SSO cookie minting. bridgerr sits on its own hostname and hands out app credentials; users still sign in to the app itself.
- No browser editor for configs or scripts. Configuration and adapters are declarative files, and the admin panel shows state and runs operations.

## Quick start

### Build

With Nix:

```sh
nix build .#bridgerr          # writes ./result/bin/bridgerr with the UI embedded
nix develop                   # Go, Node.js, sqlite3, psql, jq, yq
```

Without Nix:

```sh
cd web && npm ci && npm run build && cd ..   # builds into internal/webui/dist
CGO_ENABLED=0 go build ./cmd/bridgerr
```

A binary compiled without the web step still starts and serves `/api/v1`, `/auth`, and `/scim/v2`. Visiting the portal shows a short notice that the UI was not built.

### Run

```sh
bridgerr validate --config config.yaml
bridgerr serve    --config config.yaml
```

`--config` defaults to `$BRIDGERR_CONFIG`, then `/etc/bridgerr/config.yaml`. Put bridgerr behind a TLS reverse proxy on its own hostname (`server.base_url` cannot include a path).

In your identity provider:

1. Create an OIDC client (Authorization Code with PKCE) with redirect URI `<base_url>/auth/callback`.
2. Point SCIM 2.0 provisioning at `<base_url>/scim/v2` with the bearer token from `scim.token`.

For NixOS deployments, use the flake module documented in [docs/nixos.md](docs/nixos.md).

### Binary cache

CI publishes signed Nix builds for `x86_64-linux` and `aarch64-linux`. Add this to your Nix configuration to pull prebuilt binaries:

```nix
nix.settings = {
  extra-substituters = [ "https://cache.zekurio.me/zekurio" ];
  extra-trusted-public-keys = [ "zekurio:G+JTWo2guoIkJkulhc/yIuW5iP2HSihgqxYWofoTISg=" ];
};
```

Keep this flake's own `nixpkgs` pin for cache hits.

## How YAML and JS split the work

YAML owns deployment policy, access groups, and secret references. JavaScript owns how the app creates, updates, suspends, and deletes accounts, plus any custom buttons shown in the portal.

`config.yaml`:

```yaml
server:
  listen: 127.0.0.1:8080
  base_url: https://accounts.example.com

oidc:
  name: Pocket ID
  issuer: https://id.example.com
  client_id: bridgerr
  client_secret: { credential: oidc-client-secret }

scim:
  enabled: true
  token: { credential: scim-token }

admin_groups: [admins]

connections:
  app_db:
    type: postgres
    dsn: { credential: app-db-dsn }

services:
  myapp:
    name: My App
    url: https://app.example.com
    script: myapp.js
    connections: { db: app_db }
    access: { groups: [app-users] }
    provision: manual
    on_revoke: suspend
```

`scripts/myapp.js`:

```js
export function options(user) {
  return { username: user.username.toLowerCase(), email: user.email };
}

export function register(ctx) {
  const password = ctx.crypto.randomPassword({ length: 24 });
  const existing = ctx.conn.db.queryOne(
    "SELECT 1 FROM users WHERE name = $1",
    [ctx.options.username],
  );
  if (existing) {
    throw new UserError("That username already exists. Ask an admin to adopt it.");
  }
  ctx.conn.db.exec(
    "INSERT INTO users (name, email, password) VALUES ($1, $2, $3)",
    [ctx.options.username, ctx.options.email, ctx.crypto.bcryptHash(password, 10)],
  );
  return {
    externalId: ctx.options.username,
    info: { Username: ctx.options.username },
    secrets: [{ label: "Password", value: password }],
  };
}
```

Run `bridgerr sdk > adapter.d.ts` to print the TypeScript definitions matching your binary.

## CLI

| Command | Purpose |
| --- | --- |
| `bridgerr serve` | Start the portal, JSON API, OIDC routes, SCIM receiver, and background sweeps |
| `bridgerr validate` | Check YAML, secret sources, connection bindings, and adapter exports (`--connections`, `--skip-secrets`, `--json`) |
| `bridgerr test` | Run one hook in the QuickJS sandbox against mock fixtures or live dev connections |
| `bridgerr sdk` | Print `adapter.d.ts` for this binary version |
| `bridgerr version` | Print the binary version |

## Documentation

- [Configuration](docs/configuration.md), covering `config.yaml`, `services.d` drop-ins, secrets, connections, and service policy
- [Writing adapters](docs/adapters.md), covering `ctx`, lifecycle hooks, custom actions, signing keys, and one-time secrets
- [Reconciliation and operations](docs/reconciliation.md), covering link states, retry backoff, manual adopt, and the portal/admin UI
- [SCIM 2.0 and groups](docs/scim-and-groups.md), covering the `/scim/v2` receiver, push debouncing, `groups_source`, and Pocket ID sync behavior
- [Validating and testing](docs/testing.md), covering `bridgerr validate`, `bridgerr test`, and mock fixtures
- [Security model](docs/security.md), covering the QuickJS WASM sandbox, connection scoping, opaque keys, sessions, and audit redaction
- [Nix and NixOS](docs/nixos.md), covering flake outputs, `services.bridgerr`, systemd credentials, and unit hardening
- [HTTP API](docs/api.md), covering the JSON contract between the Go server and the web UI
- [Invidious example](examples/invidious/README.md), a full PostgreSQL adapter with least-privilege SQL grants and Pocket ID setup notes

## Known limits

- Single identity provider per instance.
- Sessions and pending one-time secrets live on one node. Run a single instance.
- `ctx.crypto` provides bcrypt, argon2id, SHA-256, and HMAC-SHA-256. Apps requiring another password hash need an HTTP API or a shared hash format.
- Login was tested against a stand-in OIDC provider, and SCIM was verified by replaying Pocket ID's sync client from its source code. It has not yet run behind a live Pocket ID deployment.
