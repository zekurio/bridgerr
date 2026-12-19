# Reconciliation and operations

OIDC logins, SCIM pushes, manual portal syncs, and hourly sweeps all feed into the same reconciliation engine. Every run acquires an in-process mutex keyed by `(user_sub, service_id)` so concurrent triggers never race on the same app account.

## Reconciliation steps

For a given `(user, service)` pair, the engine evaluates:

1. **Eligibility.** The user must be active (`active == true`), not deleted at the IdP, and a member of at least one group in `access.groups` (or `access.groups` is empty).
2. **Revocation path.** If the user is not eligible:
   - Unlinked leftovers from a failed registration are removed.
   - `on_revoke: ignore` leaves the link untouched.
   - `on_revoke: suspend` runs `suspend(ctx)` (unless already suspended) and sets status to `suspended`.
   - `on_revoke: delete` runs `delete(ctx)` and deletes the link row.
   - Revocation failures do not back off. They retry on every subsequent trigger so revoked accounts do not linger.
3. **Options hash.** If eligible, bridgerr runs `options(user)`, canonicalizes the returned JSON object, and hashes it with SHA-256.
4. **Registration.** If no link exists yet:
   - With `provision: auto` (or an interactive Activate click), bridgerr runs `register(ctx)`.
   - With `provision: manual`, reconciliation stops and waits for the user to click Activate.
5. **Resume.** If the link is `suspended`:
   - If an admin set the `held` flag by suspending the link manually, automatic reconciliation leaves it suspended until an admin resumes it.
   - Otherwise bridgerr runs `resume(ctx)`.
6. **Update.** If the link is active and `options_hash` differs from the last applied hash:
   - If the adapter exports `update(ctx)`, bridgerr runs it with `ctx.options` and `ctx.prevOptions`.
   - If the adapter omits `update`, the link transitions to `out_of_sync` and stores `desired_options` so an admin can inspect the diff.
   - If `update(ctx)` throws, the link transitions to `error` and stores `desired_options` and `last_error`.
7. **Recovery.** If `options_hash` matches the last applied hash again (for example, a username change was reverted at the IdP), an `out_of_sync` or update-failed link clears its error and returns to `active`.

## Link statuses

| Status | Meaning |
| --- | --- |
| `unlinked` | No account exists in the app for this user. |
| `active` | Account is linked and matches the latest applied options. |
| `suspended` | Account was suspended due to lost access or an admin hold (`held: true`). |
| `out_of_sync` | Options changed, but the adapter has no `update(ctx)` hook. Needs manual intervention and Mark resolved. |
| `error` | A hook (`register`, `update`, `suspend`, `resume`, `options`) failed, or `status(ctx)` reported that the app account no longer exists. |

## Retries and background sweeps

Automatic failures during `register`, `update`, or `resume` wait 10 minutes before the next automatic retry for the same desired options hash. Clicking **Sync** in the portal or **Retry** in the admin panel bypasses the backoff and runs immediately.

Two seconds after startup, and every hour after that, bridgerr runs a full sweep:

- Reconciles every known user across all configured services (applying YAML policy changes and retrying expired backoffs).
- Prunes expired browser sessions.
- Prunes audit log entries older than `database.audit_retention`.

## User portal

Signed-in users see a card for each service they have access to, plus any service where they still hold a link after losing access.

Available actions on a card:

- **Activate**: runs `register(ctx)` when unlinked and eligible.
- **Sync**: runs forced reconciliation, then runs `status(ctx)` if exported. If `status(ctx)` returns `{ exists: false }`, the link moves to `error` with a missing-account notice.
- **Custom actions**: rendered from the adapter's `actions` export when the link is `active`, with dynamic form fields and optional confirmation dialogs.
- **Delete account**: runs `delete(ctx)` and removes the link when the adapter exports `delete`.

## Admin panel

Members of `admin_groups` get four operational views under `/admin`:

- **Users & links**: search users, filter by `attention` (`out_of_sync` or `error`) or `inactive`, inspect side-by-side `last_options` vs `desired_options` diffs, trigger per-user reconciliation, and run link operations (**Retry**, **Mark resolved**, **Suspend**, **Resume**, **Delete**, **Unlink**, **Adopt**).
- **Services**: shows loaded hooks, actions, bound connections, policy settings, script load errors, and link counts per status.
- **Connections**: lists every configured connection's sanitized target and runs live health checks (`SELECT 1` for SQL, `HEAD`/`GET /` for HTTP).
- **Audit log**: paginated log filterable by service, user `sub`, event, outcome, and actor type, including captured script logs and duration.

### Admin operations vs automatic reconciliation

- **Mark resolved** accepts the current `desired_options` as applied without running any hook. Use this after applying a change (such as a manual rename) directly in the app.
- **Suspend** runs `suspend(ctx)` and sets `held = true`, preventing logins or SCIM syncs from auto-resuming the account until an admin clicks **Resume**.
- **Unlink** deletes bridgerr's link row without touching the app account.

### Manual adopt

Use **Adopt** to connect a pre-existing app account to an OIDC user without re-registering or resetting passwords.

1. Ensure the user exists in bridgerr (either they signed in once or SCIM pushed them).
2. Open the user in the admin panel, pick the service, and enter the app's exact `external_id` (plus optional initial `state` JSON).
3. If the adapter exports `status(ctx)`, bridgerr calls it first and refuses adoption if `{ exists: false }`.
4. bridgerr enforces uniqueness per `(service_id, external_id)` so one app account cannot be linked to two users.

Adopt records the user's current `options(user)` as already applied. Nothing runs against the app immediately. If the adopted account's real attributes differ from `options(user)`, they remain as-is until the user's options next change, at which point `update(ctx)` runs against the adopted `externalId`.
