# Invidious adapter (example)

> **Unmaintained reference recipe.** This directory shows how a complete
> bridgerr adapter can look. It is not a supported catalog entry and will not
> follow Invidious releases. Read the script, test it against a copy of your
> database, then adapt it and maintain it yourself.

It manages accounts on an [Invidious](https://github.com/iv-org/invidious)
instance by writing to Invidious's PostgreSQL database. It does not use
Invidious's HTTP interface.

Researched against **Invidious v2.20261114.0** (commit
`4e9d20ddae3c23e4764df056d2e820aee04feef7`). It was tested with that exact
release (the nixpkgs `invidious` package) on PostgreSQL 18. The schema
references below point to that tree.

| File | Purpose |
| --- | --- |
| `invidious.js` | The adapter (ES module). Comments explain each Invidious detail it relies on. |
| `config.yaml` | Sample bridgerr config for Pocket ID and Invidious. |
| `grants.sql` | The least-privilege PostgreSQL role. |
| `user.json` | Sample user for `bridgerr test`. |
| `fixtures.json` | Mock answers so every hook and action runs without a database. |
| `fixtures-taken.json` | Mock answers for the refusal paths (name already taken, account gone). |

## What the adapter does

Invidious identifies an account by a single string, the column
`users.email`. Despite the name, it holds whatever the user typed as "User
ID", and the login form lowercases it. The adapter maps the IdP user to
**`username` = the IdP username, trimmed and lowercased** (`options()`). It
does not use the IdP email address. The link's external id is that account
name.

| Hook | Effect on the Invidious database |
| --- | --- |
| `register` | Refuses (with a `UserError`) if `users` already has that name, compared case-insensitively. It also refuses if playlists of an earlier, deleted account with that name still exist, because Invidious's own account deletion leaves playlists behind. It deletes stale `session_ids` rows for the name, because a leftover session would sign its holder into the new account. Then it inserts the `users` row the way `Invidious::User::Users.create_user` does: bcrypt cost 10, a fresh private-RSS `token`, `preferences` = `{}` (instance defaults) and `feed_needs_update = true`. Finally it issues an API credential (see below). The password and the API credential are returned as one-time secrets. |
| `update` | The only option is the name, so an update is a rename. In one transaction it updates `users.email`, `session_ids.email` and `playlists.author` and sets `feed_needs_update`. Sessions, API tokens, playlists, subscriptions, history and the RSS token keep working. It refuses (and the link shows the error) if the new name is taken or has orphaned playlists, or if `settings.allow_rename` is false. |
| `suspend` | Replaces the password with the bcrypt hash of 32 random bytes nobody knows, deletes all of the user's `session_ids` (browser logins and API tokens) and rotates the RSS token. Subscriptions, history, playlists and preferences stay. |
| `resume` | Sets a new random password and issues a new API credential, both as one-time secrets. |
| `delete` | Deletes the user's `playlist_videos`, `playlists`, `session_ids` and `users` row in one transaction. |
| `status` | Reports whether the account exists, plus sign-in state and the number of subscriptions, playlists, watch-history entries and sessions. |
| `reset_password` | Sets a new random password, or one the user chooses (8 to 55 bytes; Invidious rejects passwords longer than 55 bytes). Optionally signs out every browser session but keeps the bridgerr-issued API credential. |
| `rotate_token` | Deletes the session behind the API credential bridgerr issued last and issues a new one. Tokens the user created inside Invidious are left alone. |

Why suspend does not set the password to `NULL`: Invidious would refuse the
login, but only by crashing on `user.password.not_nil!` in `login.cr`. Users
would see an HTTP 500 "NilAssertionError" page that asks them to report a bug
on GitHub. This was observed with a real instance. With an unknown hash they
get the normal "Wrong username or password". The hash uses bcrypt cost 4,
which Invidious never uses itself (it uses 10), so `status` can show the
account as suspended. The low cost weakens nothing because there is no
password behind it to guess.

### API credentials

Invidious's authenticated API (`/api/v1/auth/*`, `AuthHandler` in
`src/invidious/helpers/handlers.cr`) accepts two kinds of credential:

1. **`Cookie: SID=<session id>`.** This is any `session_ids` row whose id
   does not start with `v1:`. It grants every scope and is also a browser
   login.
2. **`Authorization: Bearer <token>`.** This is a JSON token
   `{"session":"v1:…","scopes":[…],"expire"?:…,"signature":"…"}` whose
   signature is an HMAC-SHA256 under the instance's `hmac_key`
   (`src/invidious/helpers/tokens.cr`). Its `session` must exist in
   `session_ids`.

`hmac_key` lives in Invidious's `config.yml`, not in the database. Invidious
mints bearer tokens only through an interactive confirmation page for a
signed-in browser. The service setting `api_token` therefore picks the
credential type:

| `api_token` | What the user gets | Needs |
| --- | --- | --- |
| `session` (default) | A session id to send as `Cookie: SID=…`. It is a full login session: it also signs a browser in. It appears in Invidious under *Settings → Manage tokens*, where the user can revoke it. | Nothing beyond the database |
| `signed` | A real bearer token with `token_scopes` (default `[":*"]`) and an optional expiry (`token_expire_days`) | The service key `hmac` (below) |
| `none` | Only the password | none |

bridgerr never stores the credential. The link state holds only
`sha256(session id)` (`apiSession`), so `rotate_token` can find and delete
the right `session_ids` row with PostgreSQL's built-in `sha256()`, which
needs no extension.

### Per-user feed views

Invidious keeps one materialized view per user,
`subscriptions_<sha256(name)>` (truncated to 63 bytes), and the subscription
feed reads from it. Only the view's owner (Invidious's database role) may
refresh or drop it. The adapter therefore **does not create views**. It sets
`feed_needs_update = true`, and Invidious's `RefreshFeedsJob` creates the
view a few seconds later as its own role. That job is enabled while
`feed_threads` ≥ 1, which is the default. With `feed_threads: 0`, accounts
created by bridgerr have no feed until you create the view by hand.

After a rename or delete, the old view stays behind. It is harmless: if the
name is registered again, Invidious refreshes and reuses it. To remove old
views, run this as the Invidious role:

```sql
-- views whose name no longer matches an existing account
SELECT format('DROP MATERIALIZED VIEW %I;', m.matviewname)
FROM pg_matviews m
WHERE m.matviewname LIKE 'subscriptions\_%'
  AND NOT EXISTS (SELECT 1 FROM users u
                  WHERE left('subscriptions_' || encode(sha256(convert_to(u.email, 'UTF8')), 'hex'), 63) = m.matviewname);
-- review the output, then run it (\gexec in psql)
```

You can also set `drop_feed_views: true` in the service settings. Then the
adapter drops the view in the same transaction as the rename or delete. This
requires a role that is a member of the role that owns the views (`GRANT
kemal TO bridgerr_invidious`). That makes it effectively as powerful as
Invidious itself, which is why it is off by default. Without that membership
the rename or delete fails and rolls back. The audit log says why.

## Setup

### 1. Invidious

- Set **`registration_enabled: false`** in Invidious's `config.yml`. Accounts
  then exist only through bridgerr. Otherwise anyone could register a name
  before its owner does, and that name could no longer be registered through
  bridgerr.
- Keep `login_enabled: true`, because users sign in to Invidious with the
  password bridgerr gives them, and keep `feed_threads` ≥ 1.

### 2. Database role

`grants.sql` creates `bridgerr_invidious` with exactly these privileges:

```sql
GRANT CONNECT ON DATABASE invidious TO bridgerr_invidious;
GRANT USAGE ON SCHEMA public TO bridgerr_invidious;
GRANT SELECT (email, password, subscriptions, watched) ON public.users TO bridgerr_invidious;
GRANT INSERT ON public.users TO bridgerr_invidious;
GRANT UPDATE (email, password, token, feed_needs_update) ON public.users TO bridgerr_invidious;
GRANT DELETE ON public.users TO bridgerr_invidious;
GRANT SELECT (id, email) ON public.session_ids TO bridgerr_invidious;
GRANT INSERT (id, email, issued) ON public.session_ids TO bridgerr_invidious;
GRANT UPDATE (email) ON public.session_ids TO bridgerr_invidious;
GRANT DELETE ON public.session_ids TO bridgerr_invidious;
GRANT SELECT (id, author) ON public.playlists TO bridgerr_invidious;
GRANT UPDATE (author) ON public.playlists TO bridgerr_invidious;
GRANT DELETE ON public.playlists TO bridgerr_invidious;
GRANT SELECT (plid) ON public.playlist_videos TO bridgerr_invidious;
GRANT DELETE ON public.playlist_videos TO bridgerr_invidious;
```

Run it as a superuser or as the table owner (usually `kemal`):

```sh
psql -d invidious -v pw="'$(openssl rand -base64 32)'" -f grants.sql
```

Each table privilege was checked against a real database: revoking any one
of them makes some hook fail. The role cannot read `users.token` (the
private-RSS secret), `preferences` or `notifications`. It cannot touch the
shared caches (`videos`, `channels`, `channel_videos`, `annotations`,
`nonces`), create objects, or refresh or drop feed views. It can read
password hashes, but only so `status` can tell whether an account is
suspended. It can already overwrite any password anyway, so this adds little.

Give bridgerr the DSN as a secret. Use a systemd credential:

```ini
# bridgerr.service drop-in
[Service]
LoadCredential=invidious-dsn:/etc/bridgerr/secrets/invidious-dsn
```

The file holds, for example,
`postgres://bridgerr_invidious:PASSWORD@db.internal:5432/invidious?sslmode=verify-full`.
For a local socket with peer authentication, drop the password from
`grants.sql` and use
`postgres://bridgerr_invidious@/invidious?host=/run/postgresql`. Alternatively,
use `dsn: { file: … }`.

### 3. Pocket ID (v3.2.0 admin UI)

**OIDC client** (*Settings → Administration → Clients → Add*):

- Callback URL: `https://accounts.example.com/auth/callback`, i.e. bridgerr's
  `server.base_url` + `/auth/callback`.
- Client type: *Public* (PKCE, no secret; then remove `client_secret` from
  `config.yaml`), or confidential with PKCE turned on. bridgerr always uses
  the Authorization Code flow with PKCE.
- bridgerr requests the scopes `openid profile email groups`. The `groups`
  scope adds the `groups` claim with group **names**.
- *Who can sign in*: all users, or only the groups that should reach the
  portal at all. This also limits which users the client's SCIM provider
  pushes.
- Put the client ID into `oidc.client_id`. Put the secret, if any, into the
  `oidc-client-secret` credential.

**SCIM** (optional, recommended for automatic suspend and resume):

1. Turn the feature on: *Settings → Administration → Configuration →
   Features → SCIM provisioning*.
2. On the same client's page, in the *SCIM* section, click *Enable
   provisioning*. Enter the SCIM endpoint `https://accounts.example.com/scim/v2`
   and the SCIM token, the same random value as bridgerr's `scim-token`
   credential (`openssl rand -base64 32`). Leave *Sync groups* on, because
   bridgerr uses SCIM groups for access decisions. Then click *Save and sync*.
3. Pocket ID syncs every hour, 5 minutes after any change in Pocket ID, and
   whenever you click *Sync now*. [docs/scim-and-groups.md](../../docs/scim-and-groups.md)
   documents exactly what it sends.

**Groups.** Create a group for Invidious users (name `invidious`) and one for
bridgerr admins (name `bridgerr_admins`).

### Group names: name vs. friendly name

Pocket ID's OIDC `groups` claim carries a group's **name**, such as
`invidious`. Its SCIM pushes carry the group's **friendly name** as
`displayName`, such as `Invidious`. With `groups_source: auto` (the default),
bridgerr uses the OIDC claim until Pocket ID has pushed any group over SCIM,
and SCIM memberships afterwards. Therefore list **both spellings** in
`access.groups` and `admin_groups` when they differ, as the sample config
does. Alternatively, give both the same value, or force one source with
`groups_source: oidc` or `scim`.

### 4. bridgerr

Copy `invidious.js` into `scripts_dir` (default `scripts/` next to the
config) or reference it by absolute path. Merge `config.yaml` into yours.
Then run `bridgerr validate --config /etc/bridgerr/config.yaml`.

`provision: manual` (sample): users click to create the account and see the
password once. With `provision: auto`, accounts are created as soon as a user
becomes eligible, often from a SCIM push when nobody is watching. bridgerr
then discards the one-time password and API credential, and the user gets
them with *Reset password* and *Rotate API token*.

`on_revoke: suspend` (sample): losing access suspends the account, and
regaining access resumes it with new credentials. `delete` removes the
account and its playlists. `ignore` leaves it alone.

### Service settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `api_token` | `session` | `session`, `signed` or `none` (see above) |
| `token_scopes` | `[":*"]` | Scopes of signed tokens, e.g. `["GET:feed", "GET:subscriptions"]` |
| `token_expire_days` | `0` | Expiry of signed tokens in days; `0` = never |
| `preferences` | `{}` | Preferences JSON stored for new accounts. Keys you leave out follow the instance's `default_user_preferences` |
| `allow_rename` | `true` | `false`: username changes fail, and an admin renames by hand |
| `drop_feed_views` | `false` | Drop feed views on rename and delete (needs ownership, see above) |

### Signing key (`api_token: signed` only)

```yaml
services:
  invidious:
    settings: { api_token: signed }
    keys:
      hmac: { credential: invidious-hmac-key } # the hmac_key from Invidious's config.yml
```

`keys:` takes the same sources as other secrets (`file`, `env`,
`credential`). The script gets the handle `ctx.keys.hmac`, which
`ctx.crypto.hmacSha256` accepts as the key. bridgerr computes the signature;
the script cannot read the key.

## Adopting an existing Invidious account

If an account already exists in Invidious (for example one named `zekurio`
that you created before bridgerr), do **not** register: `register` refuses an
existing name on purpose. Link the account instead:

1. The person signs in to the bridgerr portal once, or Pocket ID pushes them
   over SCIM, so that bridgerr knows the identity.
2. In bridgerr's admin panel, open the user, choose *Adopt existing
   account…*, select the *Invidious* service and enter the account identifier
   `zekurio`. That is the Invidious account name exactly as stored: lowercase,
   as listed by `SELECT email FROM users`.
3. bridgerr runs `status` to confirm the account exists and links it.
   Nothing in Invidious changes: the password, sessions and data stay as
   they are.

Adoption records the current options as applied. If the adopted name differs
from the mapped name (the user's lowercased username), `status` shows a
*Note*. The next options change, such as a username change in Pocket ID,
renames the account to the mapped name. Adopt only accounts whose name already
matches, or set `allow_rename: false`. The link state starts empty, so
`rotate_token` revokes nothing on its first run. It only issues a token, and
later rotations revoke that one.

## Testing with `bridgerr test`

Build or install bridgerr, then run from this directory. `config.yaml`
references credentials that only exist on the server. Away from it, check
everything except the secrets:

```sh
bridgerr validate --config config.yaml --skip-secrets
```

`bridgerr test --mock` needs none of them either. A `keys.hmac` it cannot
read is replaced by a stand-in key, with a warning.

**Without a database** (`--mock=fixtures.json`; nothing leaves the process):

```sh
T="bridgerr test --config config.yaml --service invidious --user @user.json --mock=fixtures.json"
S='{"apiSession":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
$T --event options
$T --event register
$T --event status  --external-id zekurio
$T --event update  --external-id old-name --prev-options '{"username":"old-name"}'   # rename
$T --event action:reset_password --external-id zekurio --input '{"sign_out":true}' --state "$S"
$T --event action:reset_password --external-id zekurio --input '{"password":"correct horse battery"}'
$T --event action:rotate_token   --external-id zekurio --state "$S"
$T --event suspend --external-id zekurio
$T --event resume  --external-id zekurio
$T --event delete  --external-id zekurio
# refusal paths: name taken / account gone
bridgerr test --config config.yaml --service invidious --user @user.json --mock=fixtures-taken.json --event register
bridgerr test --config config.yaml --service invidious --user @user.json --mock=fixtures-taken.json --event status --external-id zekurio
```

Each run prints the SQL the hook would execute. One-time secrets are masked
unless you pass `--show-secrets`.

**Against a development database.** Never use production. Load Invidious's
schema (`config/sql/*.sql` in the order of `docker/init-invidious-db.sh`)
into a scratch PostgreSQL, apply `grants.sql`, point the `invidious-dsn`
credential at the scratch database, and run the same commands without
`--mock`. Then check the result with `psql`, for example
`SELECT email, left(password, 7), feed_needs_update FROM users;`. To test the
returned password and token against Invidious itself, run a throwaway
instance on that database with `registration_enabled: false`, then try
`POST /login?type=invidious` with `email` and `password`, and
`GET /api/v1/auth/subscriptions` with the `SID` cookie or bearer token.

## Known limitations

- **`signed` mode shares Invidious's `hmac_key` with bridgerr.** It is also
  Invidious's CSRF and captcha key. bridgerr reads it from a file or
  credential and signs for the script, so the key never reaches the script,
  the YAML or the audit log. The default `session` mode does not need it.
- **`session` credentials are full login sessions.** A `SID` signs a browser
  in and has every API scope. Treat it like a password.
- **Feed after create or rename.** The subscription feed works once
  Invidious's `RefreshFeedsJob` has built the view, within seconds with
  default settings. Until then the feed page fails. Old views are left behind
  (see above).
- **Rename races.** A request Invidious is serving during the rename can
  write to the old name and change nothing, for example one lost "mark as
  watched".
- **No display name or email sync.** Invidious has neither, so only the
  username maps.
- **Usernames.** The account name is the IdP username lowercased, at most
  254 bytes (Invidious's login cut-off). Changing `options()` after accounts
  exist renames every linked account on its next update.
- **Passwords** chosen by users are limited to 55 bytes by Invidious. The
  8-character minimum is this adapter's own policy.
- **Not handled:** Invidious's `users.notifications` and its PubSub state are
  per-user but need no changes. The `channels`, `videos` and
  `channel_videos` caches are shared and untouched.
- **Schema drift.** A future Invidious release that changes `users`,
  `session_ids` or `playlists`, or the token format, will break this script.
  Re-check against its `config/sql/` and `src/invidious/helpers/tokens.cr`.
