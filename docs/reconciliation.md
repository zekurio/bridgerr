# Reconciliation and operations

OIDC logins, SCIM pushes, manual portal syncs, and hourly sweeps all feed into the same reconciliation engine. Every run acquires an in-process mutex keyed by `(user_sub, service_id)` so concurrent triggers never race on the same app account. The user and the adapter are read after the lock is taken, so a sweep that had to wait acts on the current groups. Once an operation has started it runs to its end, even when the browser tab closes or bridgerr shuts down; only the hook timeout cuts a hook off.

## Reconciliation steps

For a given `(user, service)` pair, the engine evaluates:

1. **Eligibility.** The user must be active (`active == true`), not deleted at the IdP, and a member of at least one group in `access.groups` (or `access.groups` is empty).
2. **Revocation path.** If the user is not eligible:
   - Unlinked leftovers from a failed registration are removed, except after an unfinished one (see below). An admin's hold stays.
   - `on_revoke: ignore` leaves the link untouched.
   - `on_revoke: suspend` runs `suspend(ctx)` (unless already suspended) and sets status to `suspended`.
   - `on_revoke: delete` runs `suspend(ctx)`, and after `delete_after` (7 days by default) `delete(ctx)`, and removes the link row. With `delete_after: 0` it runs `delete(ctx)` right away. See [Deleting later](#deleting-later).
   - Revocation failures do not back off. They retry on every subsequent trigger so revoked accounts do not linger. If the adapter did not load, the link says so and access is revoked once it does.
   - If access comes back after a failed revocation, bridgerr assumes the hook did its work: it runs `resume(ctx)` after a failed `suspend`. After a failed `delete` it runs `status(ctx)`. If the account is still there and had been suspended first, `resume(ctx)` follows. If it is gone, the link says so.
   - If access ends after a failed `resume`, the account may be usable, so bridgerr runs `suspend(ctx)` again.
3. **Options hash.** If eligible, bridgerr runs `options(user)`, canonicalizes the returned JSON object, and hashes it with SHA-256.
4. **Registration.** If no link exists yet:
   - With `provision: auto` (or an interactive Activate click), bridgerr runs `register(ctx)`.
   - With `provision: manual`, reconciliation stops and waits for the user to click Activate.
5. **Resume.** If the link is `suspended`:
   - If an admin holds the account, reconciliation leaves it suspended until an admin resumes it (see [Holds](#holds)).
   - Otherwise bridgerr runs `resume(ctx)`.
6. **Update.** If the link is active and `options_hash` differs from the last applied hash:
   - If the adapter exports `update(ctx)`, bridgerr runs it with `ctx.options` and `ctx.prevOptions`.
   - If the adapter omits `update`, the link transitions to `out_of_sync` and stores `desired_options` so an admin can inspect the diff.
   - If `update(ctx)` throws, the link transitions to `error` and stores `desired_options` and `last_error`.
   - After an update that failed or was cut off, the app may hold some old values and some new ones. bridgerr runs `update(ctx)` again on the next check, even when the profile has gone back to what it was. `ctx.prevOptions` is always the last set that was applied completely, so it can then equal `ctx.options`. Write every field, not only the ones that differ.
7. **Recovery.** If the options match the last applied ones again (for example, a username change was reverted at the IdP), an `out_of_sync` link returns to `active` without running a hook. Nothing was changed in the app, so nothing has to be undone.

## Losing a whole group

bridgerr knows groups by name only. When a name in `access.groups` stops matching, everybody who had access through it loses it at once. Two harmless changes at the identity provider do that:

- Somebody renames the group.
- The first SCIM group arrives while `groups_source` is `auto`. From then on only SCIM groups count, and [their names can differ from the claim](scim-and-groups.md#group-names-vs-friendly-names-in-pocket-id).

With `on_revoke: suspend`, the default, bridgerr blocks these people and lets them back in when the name matches again. With `on_revoke: delete` you have until `delete_after` has passed to notice. The **People** page says how many accounts will be deleted and when. With `delete_after: 0` everybody's account in the app is deleted, with the data in it. With SCIM that starts within seconds, and nothing brings the accounts back. Choose that only for apps where an account holds nothing you would miss.

## Deleting later

With `on_revoke: delete`, the time starts when bridgerr notices that access has ended. It suspends the account at that moment and deletes it at the first check after `delete_after` has passed. Checks run every hour. The audit log announces the deletion with a `delete` entry that has the outcome `skipped`.

- **Access comes back in time:** bridgerr resumes the account. If access ends again later, the time starts from the beginning. bridgerr looks at the person's access once more right before it runs `delete(ctx)`.
- **Groups come from the OIDC claim:** bridgerr then learns about a change only when the person signs in. Giving them access again at the identity provider is not enough, they also have to sign in to bridgerr before the day comes. With groups over SCIM this happens by itself.
- **To keep one account:** give the person access again, or use **Unlink**. Then the account stays in the app, still suspended, and bridgerr forgets it. To bring it back later, see [Manual adopt](#manual-adopt). A hold does not keep an account from being deleted.
- **To keep all of them:** set `on_revoke: suspend` or a longer `delete_after`, and restart bridgerr. The time always counts from the end of access, so a new `delete_after` also applies to accounts that wait already. Shortening it can make them due at once.
- **Accounts that were suspended before you chose `delete`** get the whole time, from the first check after the restart.
- **`suspend(ctx)` fails:** bridgerr tries again at every trigger, and the time runs all the same.
- **bridgerr was off when the day came:** it deletes the account two seconds after the start, before the identity provider can send anything. If you gave somebody access again in the meantime, start bridgerr with `on_revoke: suspend` first.
- **The person was deleted at the identity provider:** their record stays until the account is gone. **Delete** or **Unlink** ends that sooner. Somebody new can have the username in bridgerr right away. In the app the old account still has it, so an adapter that refuses taken names cannot set up the new person's account until then.
- **The clock has to be right.** If it was behind when access ended, the account is deleted that much too early. On a machine that starts with a wrong clock, start bridgerr after the time is synchronized. The NixOS module waits for `time-sync.target`, which only waits for the clock if a service such as `systemd-time-wait-sync.service` is enabled.

## Link statuses

| Status | Meaning |
| --- | --- |
| `unlinked` | No account exists in the app for this user. With `held: true`, an admin's hold keeps the user from setting one up. |
| `active` | Account is linked and matches the latest applied options. |
| `suspended` | Account was suspended due to lost access or an admin hold (`held: true`). |
| `out_of_sync` | Options changed, but the adapter has no `update(ctx)` hook. Apply the change in the app by hand, then use **Mark as up to date**. |
| `error` | A hook (`register`, `update`, `suspend`, `delete`, `options`) failed, or the app account no longer exists (see [Missing accounts](#missing-accounts)). A failed `resume` leaves the link `suspended` with an error. |

## Retries and background sweeps

Automatic failures during `register`, `update`, or `resume` wait 10 minutes before the next automatic retry for the same desired options hash. Clicking **Try again** or **Check now** in the portal or **Retry** in the admin panel bypasses the backoff and runs immediately.

While a hook runs on an account, one sign-in of its owner waits for it. Further sign-ins skip that account, because the one that waits reads the latest data. So nobody can hold up an administrator by signing in again and again.

Two seconds after startup, and every hour after that, bridgerr runs a full sweep:

- Reconciles every known user across all configured services (applying YAML policy changes and retrying expired backoffs). Services do not wait for each other, so an app that hangs only holds up its own accounts. Within a service, accounts that have to be closed come first. A sweep ends after 15 minutes, and the next one goes on with the people it did not reach.
- Prunes expired browser sessions.
- Prunes audit log entries older than `database.audit_retention`.

The admin overview shows when the last complete sweep ended and when the next one is due.

### Unfinished registrations

`register(ctx)` changes the app before bridgerr can store the result. In these cases nobody can tell whether the app now has an account:

- A call that can change something got no usable answer. It timed out, broke off, or was answered with 502, 503 or 504. The note names the call, for example `POST /users answered 503`. After a 503 there is usually no account, because the app was starting or overloaded. After a timeout there often is one.
- `register` ran into its time or memory limit, crashed, or hit a bug in the script such as a `TypeError`, and had changed something in the app by then.
- It returned no `externalId`, or the `externalId` of an account that is linked to somebody else.
- bridgerr stopped while it was running, or could not store the result. The next start or the next operation on the account notices this.

The link then gets the status `error` with a note that the app may already have an account. Sweeps, sign-ins, SCIM pushes and the check of all services of a person leave it alone, because each of them could create a second account. The owner cannot set it up again or delete it either. Look in the app, then use **Adopt** if there is an account or **Retry** if there is none.

Any other failure of `register` counts as "no account was created" and is retried with the usual backoff. That is true for a hook that only read something or did not reach the app. When the script throws an error of its own, it is up to the script: see [Rules](adapters.md#rules).

Two people can end up here when their hooks return the same account at the same moment. The first one to be stored gets it. The other one is `unfinished`, and does not see the password.

When `register` returns a valid `externalId` but another field is unusable (say, `info` with a nested object), the account is linked and the audit log names what was dropped.

### Missing accounts

bridgerr learns that somebody deleted an account in the app when `status(ctx)` returns `{ exists: false }`, or when any other hook or an action throws an `AccountMissingError`. The link gets the status `error` and the note that the account no longer exists.

- bridgerr does not create the account again and does not run `update` or `resume` by itself. **Check now** looks again, so the link recovers when the account is back. Otherwise use **Unlink**, and the user can set up a new account.
- If the account was suspended when it went missing, it may still be disabled in the app when it comes back. bridgerr then runs `resume(ctx)` before it calls the account active again.
- When access ends, bridgerr still runs `suspend(ctx)` on every trigger, in case the account is back.
- For `delete(ctx)`, a missing account counts as deleted.
- A hold stays.

### When bridgerr stops during a hook

On shutdown, bridgerr waits up to 20 seconds for running requests and finishes its background work. An operation with several slow hooks can take longer, and a crash does not wait at all. What happens at the next start depends on the hook:

- `register`: the link is `unfinished`, see above.
- `update` and `resume`: the first sweep runs them again. If the account is on hold or access has ended, it runs `suspend` instead of `resume`.
- `suspend` and `delete` after access ended, and an admin's **Suspend**: the first sweep runs them again.
- `delete` or an action, started by hand: nothing is recorded and nothing is repeated. **Check now** finds out whether the account still exists, if the adapter has a `status` hook.

So hooks should give the same result when they run twice.

## Usernames

Adapters usually derive the app account from the username, so bridgerr never lets two live people have the same one. Capitals, accents typed in different ways and full-width letters make no difference: `Zoë` and `ZOË` are one name, `Zoe` is another. Characters nobody can see, such as a zero-width space, make no difference either. The same goes for characters that draw nothing, such as the empty Braille pattern. bridgerr refuses a name with control characters or line separators, or with nothing visible in it.

- A SCIM push that would give somebody a taken name is answered with `409`. The identity provider tries again with its next sync. If the same push deactivates the person, that part takes effect [all the same](scim-and-groups.md#supported-scim-endpoints).
- A sign-in with a taken name is refused. The person learns that the username belongs to somebody else here and that an administrator has to sort it out. They get no session, and nothing about them is stored. The audit log has a failed `login` with the `sub` of the person who has the name.

This happens when somebody is deleted and created again at the identity provider: it is a new person with a new `sub`. bridgerr never merges the two. To let the new one in, open the old one under **People** and delete or unlink their accounts. After that the old record gives way at the next sign-in: it is deleted, along with its sessions, and the audit log has a `user.forget` entry. The new person can then be connected to an unlinked account with **Adopt**.

Only a record without accounts, holds, SCIM attributes and SCIM groups gives way, and only to exactly the same spelling. `Zoë` does not replace an old `zoë`. A name that bridgerr had to take from another claim, because `username_claim` was missing, never replaces anybody. With SCIM, the identity provider corrects the old record itself.

With the OIDC `groups` claim as the only source of groups, bridgerr learns about a change at the person's next sign-in. Until then, or until the session ends, they keep the groups they signed in with. Use SCIM if access has to end sooner.

## Reloading scripts

`bridgerr serve` reads the adapter scripts at startup and again on `SIGHUP`. A script that does not load is reported in the log and the audit log (`adapter.reload`), and the version that was running stays in use. Changes to the YAML files need a restart.

## User portal

Signed-in users see a card for each service they have access to, plus any service where they still hold a link after losing access.

Available actions on a card:

- **Activate**: runs `register(ctx)` when unlinked and eligible.
- **Check now** (**Try again** after an error): runs forced reconciliation, then runs `status(ctx)` if exported. If `status(ctx)` returns `{ exists: false }`, the link moves to `error` with a missing-account notice.
- **Custom actions**: rendered from the adapter's `actions` export when the link is `active`, with dynamic form fields and optional confirmation dialogs.
- **Delete account**: runs `delete(ctx)` and removes the link when the adapter exports `delete`. Not available while an admin holds the account.

A user on hold sees that an administrator suspended the account, or that they cannot set one up. None of the buttons above get around it.

While something else is running on the same account, a button answers that the user should try again in a moment. An administrator's operation waits instead, so a user who keeps clicking cannot keep an administrator out.

## Admin panel

Members of `admin_groups` get four pages under `/admin`:

- **People**: search users, filter by `attention` (`out_of_sync` or `error`) or `inactive`, inspect side-by-side `last_options` vs `desired_options` diffs, trigger per-user reconciliation, and run link operations (**Retry**, **Mark as up to date**, **Suspend**, **Resume**, **Delete**, **Unlink**, **Adopt**).
- **Services**: shows loaded hooks, actions, bound connections, policy settings, script load errors, and link counts per status.
- **Connections**: lists every configured connection's sanitized target and checks it on request: `SELECT 1` for databases, and for HTTP the path in [`check`](configuration.md#checking-an-http-connection).
- **Audit log**: paginated log filterable by service, user `sub`, event, outcome, and actor type, including captured script logs and duration.

### Admin operations vs automatic reconciliation

- **Mark as up to date** accepts the current `desired_options` as applied without running any hook. Use this after applying a change (such as a manual rename) directly in the app. When `suspend` failed after access ended, it means that you suspended the account by hand. When `delete` failed, it means that you deleted it.
- **Suspend** places a hold and runs `suspend(ctx)`. The hold is stored first. If the hook fails, or bridgerr stops during it, bridgerr runs it again on every trigger until it succeeds.
- **Resume** lifts the hold and runs `resume(ctx)` if the user has access.
- **Unlink** makes bridgerr forget the account without touching it in the app.
- **Retry** and **Resume** can produce one-time secrets, such as a first password. The admin does not see them. They wait in memory for the owner's next visit, for up to 7 days or until bridgerr restarts, and the confirmation says so. Secrets from a sign-in wait in the same way. A SCIM push or a sweep discards them, and the audit log says so.

### Holds

A hold is about the person, not about one account in the app. Logins, SCIM pushes and sweeps leave a held account suspended.

- The hold outlives the account. When a held account is deleted, by an admin or by `on_revoke: delete`, or is unlinked, the link stays as `unlinked` with `held: true`. The user cannot set up a new account, `provision: auto` does not create one, and **Adopt** answers with a conflict.
- Only **Resume** lifts a hold. If there is no account, it removes the rest of the link. Both also work after the service is gone from the configuration.
- When **Resume** fails, the hold stays and nobody knows whether the account is usable. bridgerr runs `suspend(ctx)` right away, and again on every trigger until it succeeds. Until then the link has the status `error`.

### Manual adopt

Use **Adopt** to connect a pre-existing app account to an OIDC user without re-registering or resetting passwords.

1. Ensure the user exists in bridgerr (either they signed in once or SCIM pushed them).
2. Open the user in the admin panel, pick the service, and enter the app's exact `external_id` (plus optional initial `state` JSON).
3. If the adapter exports `status(ctx)`, bridgerr calls it first and refuses adoption if `{ exists: false }`.
4. bridgerr enforces uniqueness per `(service_id, external_id)` so one app account cannot be linked to two users. The same rule applies to an `externalId` that `register`, `update` or an action returns.

If the adapter exports `find(ctx)`, the admin panel asks it for a matching account first and fills in the form. `find` changes nothing, and nothing is linked until you confirm.

Adopt records the user's current `options(user)` as already applied. Nothing runs against the app immediately. If the adopted account's real attributes differ from `options(user)`, they remain as-is until the user's options next change, at which point `update(ctx)` runs against the adopted `externalId`.

bridgerr takes the adopted account for a working one, because `status(ctx)` does not say whether it is suspended. If it is, for example after **Unlink** while the person had no access, use **Suspend** and then **Resume** to turn it on again.
