# bridgerr

bridgerr gives the people on your server one place to get and manage their accounts in apps that support neither OIDC nor SCIM. They sign in through your identity provider, see their apps, and set up, update or delete their account in each one. When the identity provider pushes a change over SCIM, or somebody leaves a group, bridgerr updates or suspends the accounts by itself.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/portal-dark.png">
  <img src="docs/images/portal.png" alt="The portal: eight apps as tiles, and beside them the chosen app with a button to open it, change the password or edit the profile">
</picture>

You write one small JavaScript file per app that says how its accounts work. The rest is one static binary with the web UI inside and one SQLite file.

## Try it

```sh
nix run github:zekurio/bridgerr -- dev
```

or, from a checkout with Go and Node.js, `cd web && npm ci && npm run build && cd .. && go run ./cmd/bridgerr dev`.

This starts a made-up household on <http://127.0.0.1:8787>, with apps, people and accounts in every state. Sign in as anybody. It needs no identity provider and leaves nothing behind.

## Connect an app

```sh
bridgerr new notes --connection sqlite      # or postgres, or http
bridgerr test scripts/notes.test.yaml       # runs every hook against a stand-in for the app
bridgerr dev --config config.yaml --mock    # click through it in the portal
bridgerr validate --config config.yaml      # says what bridgerr serve still needs
```

`bridgerr new` writes an adapter that already works for an app with a plain `users` table, a test, and types for your editor, and a `config.yaml` if there is none. You change the adapter until it fits the app. It looks like this:

<!-- test: readme -->
```js
import { AccountMissingError, defineAdapter, UserError } from "bridgerr";

/** @param {{ rowsAffected: number }} result  0 means that somebody deleted the account in the app. */
const mustHit = (result) => {
  if (result.rowsAffected === 0) throw new AccountMissingError();
};

export default defineAdapter({
  requires: { connections: { db: "postgres" } },

  // What the app should know about a person. A change here runs update().
  options(user) {
    return { username: user.username.toLowerCase(), email: user.email };
  },

  register(ctx) {
    const { db } = ctx.conn;
    const { username, email } = ctx.options;
    if (db.queryOne`SELECT 1 FROM users WHERE name = ${username}`) {
      throw new UserError("That username is taken. Ask an administrator to connect the account to you.");
    }
    const password = ctx.crypto.randomPassword();
    const [account] = db.query`
      INSERT INTO users (name, email, password)
      VALUES (${username}, ${email}, ${ctx.crypto.bcryptHash(password)})
      RETURNING id`;
    return {
      externalId: account.id,
      info: { Username: username },
      secrets: [{ label: "Password", value: password }], // shown once, never stored
    };
  },

  update(ctx) {
    const { username, email } = ctx.options;
    mustHit(ctx.conn.db.exec`UPDATE users SET name = ${username}, email = ${email} WHERE id = ${ctx.link.externalId}`);
    return { info: { Username: username } };
  },

  suspend(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE users SET disabled = true WHERE id = ${ctx.link.externalId}`);
  },

  resume(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE users SET disabled = false WHERE id = ${ctx.link.externalId}`);
  },
});
```

Values in the SQL templates become bound parameters. Every hook runs in a fresh QuickJS sandbox, compiled to WebAssembly, and reaches only the connections you name for that service. A script never sees the credentials of a connection. For apps without API keys, bridgerr can [log in](docs/configuration.md#apps-with-a-login-route) and keep the session itself.

Who may use the app, and what happens when they no longer may, is configuration:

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
  notes_db:
    type: postgres
    dsn: { credential: notes-db-dsn }

services:
  notes:
    name: Notes
    url: https://notes.example.com
    script: notes.js
    connections: { db: notes_db }
    access: { groups: [family] }
    provision: manual     # people set up their own account; auto does it for them
    on_revoke: suspend    # or delete (after delete_after: 7d), or ignore
```

## Run it

```sh
bridgerr serve --config config.yaml
```

`--config` defaults to `$BRIDGERR_CONFIG`, then `/etc/bridgerr/config.yaml`. Put bridgerr behind a TLS reverse proxy on a hostname of its own. `server.base_url` cannot have a path.

In your identity provider:

1. Create an OIDC client (authorization code with PKCE) with the redirect URI `<base_url>/auth/callback`.
2. Point SCIM 2.0 provisioning at `<base_url>/scim/v2`, with the token from `scim.token`. Without SCIM, changes arrive when people sign in.

On NixOS, use the module from this flake: [docs/nixos.md](docs/nixos.md).

### Build

```sh
nix build .#bridgerr          # ./result/bin/bridgerr, with the web UI
nix develop                   # Go, Node.js, sqlite3, psql, jq, yq
```

Without Nix, build the web UI first, because Go embeds it:

```sh
cd web && npm ci && npm run build && cd ..
CGO_ENABLED=0 go build ./cmd/bridgerr
```

CI publishes signed builds for `x86_64-linux` and `aarch64-linux`. Keep this flake's own `nixpkgs` pin to get them from the cache:

```nix
nix.settings = {
  extra-substituters = [ "https://cache.zekurio.me/zekurio" ];
  extra-trusted-public-keys = [ "zekurio:G+JTWo2guoIkJkulhc/yIuW5iP2HSihgqxYWofoTISg=" ];
};
```

## Documentation

For adapter authors:

- [Writing and testing an adapter](docs/testing.md): from `bridgerr new` to a tested adapter
- [Adapter reference](docs/adapters.md): every hook, everything `ctx` can do, custom buttons, one-time secrets
- Three adapters to copy: [Navidrome](examples/navidrome/README.md) over HTTP, [Calibre-Web](examples/calibre-web/README.md) on SQLite and [Invidious](examples/invidious/README.md) on PostgreSQL

For whoever runs it:

- [Configuration](docs/configuration.md)
- [NixOS](docs/nixos.md)
- [SCIM and groups](docs/scim-and-groups.md)
- [How accounts are kept in line](docs/reconciliation.md): states, retries, suspending, connecting accounts that already exist
- [Security model](docs/security.md)

For work on bridgerr itself: [HTTP API](docs/api.md) and [how the web UI looks and talks](web/DESIGN.md).

## What it doesn't do

- **No catalogue of adapters.** `examples/` has recipes to copy, not maintained integrations.
- **No single sign-on into the apps.** bridgerr hands out accounts. People still sign in to the app itself.
- **No editing in the browser.** Configuration and scripts are files. The administration shows state and runs operations.
- **One identity provider and one instance.** Sessions and waiting one-time secrets live on one node.
- **Not yet proven in production.** Sign-in was tested against a stand-in provider, and SCIM by replaying Pocket ID's sync client from its source code. Neither has run against a live Pocket ID.
