# SCIM 2.0 and groups

When `scim.enabled` is true, bridgerr mounts a SCIM 2.0 receiver at `<base_url>/scim/v2`, authenticated with the bearer token from `scim.token` (compared in constant time).

## Supported SCIM endpoints

- Discovery: `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`
- Users: `GET`, `POST` on `/Users`; `GET`, `PUT`, `PATCH`, `DELETE` on `/Users/{id}`
- Groups: `GET`, `POST` on `/Groups`; `GET`, `PUT`, `PATCH`, `DELETE` on `/Groups/{id}`

Users are keyed in bridgerr's SQLite store by their immutable OIDC `sub`, which corresponds to SCIM `externalId`. When a user arrives over SCIM, bridgerr assigns `id == externalId` so group membership references and OIDC logins always point to the same record.

Deleting a user over SCIM marks the user as deleted, terminates their active bridgerr browser sessions, and queues revocation for their linked services. Once all links are gone, the user row is removed cleanly. Deactivating a user (`active: false`) also ends their browser sessions immediately.

## Push debouncing

Identity providers often push an entire directory sync as a burst of separate HTTP requests. Creating a user happens before updating the group that grants service access, and moving someone between groups can remove them from the old group before adding them to the new one.

Reconciling after every single HTTP request would briefly revoke access and run `suspend` (clearing passwords and sessions) only to resume seconds later. Instead, bridgerr queues affected users and waits until incoming SCIM writes stay quiet for **3 seconds**, capped at **20 seconds** from the first change in the burst, then reconciles each affected user once against the final state. On shutdown, the server flushes any queued users before closing the database.

## Group sources (`groups_source`)

Both OIDC logins and SCIM pushes can carry group memberships, and identity providers do not always send the same string in both places.

`groups_source` controls which source drives `access.groups` and `admin_groups`:

- `auto` (default): uses the OIDC `groups` claim until the first SCIM group arrives, then permanently switches to SCIM group memberships only.
- `oidc`: uses only the `groups` claim from the user's last OIDC login.
- `scim`: uses only SCIM group memberships.

When you change `groups_source` and restart bridgerr, startup recomputes effective groups for every stored user.

## Pocket ID specifics

Pocket ID's SCIM client was inspected at `pocket-id/pocket-id` `main` commit `442c6bfe1bbd304f9b1374b3a13da285c1c5e77a` (matching release v3.2.0) and replayed in `internal/scim/pocketid_test.go`.

### Sync schedule

Pocket ID does not push individual mutations in real time. It runs a full reconciling sync per OIDC client:

- every hour (`PT1H`),
- 5 minutes after a local change (debounced),
- on demand via **Sync now** in the admin UI.

Up to 4 service providers sync concurrently, with sequential HTTP requests per provider.

### Request sequence per sync

1. `GET /Users?startIndex=1&count=1000` (paginated, no `filter`). `itemsPerPage` must match the page length, and a page with more than 1000 items fails the sync.
2. `GET /Groups?startIndex=1&count=1000` unless group sync is disabled.
3. For each eligible local user, matched by `externalId` equal to the Pocket ID user ID (the OIDC `sub`):
   - Missing remotely: `POST /Users`. Pocket ID uses the returned `id` as the member reference when syncing groups later in the same pass. Users with unverified emails are skipped.
   - Present and different: `PUT /Users/{id}` with the full resource. Pocket ID never sends `PATCH`. It compares `userName`, `name.givenName`, `name.familyName`, `displayName`, `active`, and `emails[].{value,primary}` using exact string equality.
4. Any remote user whose `externalId` is no longer eligible: `DELETE /Users/{id}` (`404` counts as success).
5. For each local group, matched by `externalId` equal to the Pocket ID group ID: `POST /Groups` or `PUT /Groups/{id}` when `displayName` or the member ID set differs. A group response missing `members` (or with `members: null`) is treated as drifted and PUT on every sync, so bridgerr always emits `"members": []` for empty groups.
6. Any remote group with an unknown `externalId`: `DELETE /Groups/{id}`.

On `409` (for example, two users swapping usernames in one pass), bridgerr answers with SCIM `409 uniqueness`. Pocket ID logs the error for that resource, finishes the rest of the sync, and converges on the next pass.

### Echoing SCIM attributes verbatim

Because Pocket ID checks exact string equality on `PUT` diffs, an OIDC login in between syncs must not alter the fields returned to `GET /Users`. bridgerr stores a user's last pushed SCIM attributes separately and echoes them verbatim on SCIM reads.

### Group names vs friendly names in Pocket ID

Pocket ID puts a group's **name** (for example `invidious` or `bridgerr_admins`) in the OIDC `groups` claim, and its **friendly name** (for example `Invidious` or `bridgerr admins`) in SCIM `displayName`.

With `groups_source: auto`:

- Before the first SCIM group push, bridgerr evaluates `access.groups` and `admin_groups` against the OIDC group name.
- After the first SCIM group push, bridgerr evaluates them against the SCIM friendly name.

To avoid a lockout window during initial setup, either make the group name and friendly name identical in Pocket ID, or list both spellings in `access.groups` and `admin_groups`.
