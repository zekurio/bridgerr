// bridgerr reference adapter: Invidious (https://github.com/iv-org/invidious)
//
// UNMAINTAINED REFERENCE RECIPE. Read it, test it against a copy of your
// database, and own it. It is not part of a supported catalog.
//
// Researched against Invidious v2.20261114.0
// (commit 4e9d20ddae3c23e4764df056d2e820aee04feef7). File references below
// are relative to that tree.
//
// The adapter talks to Invidious's PostgreSQL database through one SQL
// connection bound as `db`. It never talks to Invidious over HTTP.
//
// ---------------------------------------------------------------------------
// How Invidious stores accounts (what this script relies on)
// ---------------------------------------------------------------------------
//
// users (config/sql/users.sql)
//   email              text NOT NULL   The account name. It is called "email"
//                                      but Invidious never checks that it is
//                                      one. The login form lowercases it and
//                                      cuts it to 254 bytes
//                                      (src/invidious/routes/login.cr), then
//                                      looks it up with `WHERE email = $1`, so
//                                      a stored name must be lowercase.
//                                      UNIQUE (users_email_key) plus a unique
//                                      index on lower(email) (email_unique_idx).
//   password           text            bcrypt, cost 10, "$2a$..." (Crystal's
//                                      Crypto::Bcrypt::Password.create). Login
//                                      verifies password.byte_slice(0, 55);
//                                      registration and password change refuse
//                                      passwords longer than 55 bytes.
//   token              text            Secret for the private RSS feed
//                                      (/feed/private?token=...), 32 random
//                                      bytes, base64url with padding. The
//                                      User struct reads it as a non-nil
//                                      String, so it must never be NULL.
//   preferences        text            JSON. Missing keys fall back to the
//                                      instance's default_user_preferences
//                                      (src/invidious/user/preferences.cr), so
//                                      "{}" means "instance defaults".
//   notifications, subscriptions, watched   text[]  ('{}' when empty)
//   updated            timestamptz
//   feed_needs_update  boolean         true makes RefreshFeedsJob (re)build
//                                      the user's feed view (see below).
//
// session_ids (config/sql/session_ids.sql): (id text PK, email text, issued)
//   One row per browser login and per API token. A browser session id is
//   Base64.urlsafe_encode(32 random bytes); an API token's session id is
//   "v1:" + the same. Nothing references users by foreign key: the link is
//   the email text.
//
// playlists (config/sql/playlists.sql): `author` holds the owner's email.
// playlist_videos: rows reference playlists(id) through `plid` (a real FK).
//
// Per-user materialized view "subscriptions_<sha256(email)>": the
// subscription feed reads it. Invidious creates it on web registration and
// RefreshFeedsJob creates or refreshes it for every user whose
// feed_needs_update is true (src/invidious/jobs/refresh_feeds_job.cr,
// enabled when feed_threads >= 1, the default). Only the view's owner may
// REFRESH or DROP it, so this script does NOT create views: it sets
// feed_needs_update = true and lets Invidious build the view as its own
// role within a few seconds. See `settings.drop_feed_views` for removal.
//
// ---------------------------------------------------------------------------
// API credentials
// ---------------------------------------------------------------------------
//
// /api/v1/auth/* accepts either (src/invidious/helpers/handlers.cr AuthHandler)
//   1. `Cookie: SID=<session id>` for any session_ids row whose id does not
//      start with "v1:", with every scope (":*"), or
//   2. `Authorization: Bearer <token JSON>` where the token is
//      {"session":"v1:…","scopes":[…],"expire"?:unix,"signature":…},
//      signature = base64url(HMAC-SHA256(hmac_key, sorted "key=value" lines))
//      (src/invidious/helpers/tokens.cr), and the session must exist in
//      session_ids.
//
// A signed token needs the instance's `hmac_key`, which is not in the
// database. So the script offers three modes (`settings.api_token`):
//   "session" (default)  a session id, used as the SID cookie. Works from the
//                        database alone. It is a full login session: it also
//                        signs a browser in. The user sees and can revoke it
//                        under Invidious's "Manage tokens" page.
//   "signed"             a real bearer token, signed with the service key
//                        `hmac` (YAML `keys: { hmac: … }`). bridgerr signs
//                        on the script's behalf: this code never holds the
//                        key, it only passes the handle ctx.keys.hmac.
//   "none"               no API credential, password only.
//
// bridgerr stores only sha256(session id) in the link state, never the
// credential itself, so it can find and revoke "its" session later.
// ---------------------------------------------------------------------------

import { AccountMissingError, defineAdapter, SqlError, UserError } from "bridgerr";

const MAX_NAME_BYTES = 254; // login.cr: email.downcase.byte_slice(0, 254)
const MAX_PASSWORD_BYTES = 55; // login.cr / account.cr: bytesize > 55 is refused
const MIN_PASSWORD_LENGTH = 8; // bridgerr policy; Invidious only requires non-empty
const BCRYPT_COST = 10; // user/users.cr: Crypto::Bcrypt::Password.create(password, cost: 10)
const LOCKED_COST = 4; // marks the unusable hash suspend() writes; see suspend()
const GENERATED_PASSWORD_LENGTH = 32;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/**
 * What the service's YAML has to provide. A key named `hmac` is needed only
 * for api_token: signed, so it is not listed here but checked in credentials().
 */
const requires = /** @type {const} */ ({
  connections: { db: "postgres" },
  settings: {
    api_token: { type: "string", default: "session", description: '"session", "signed" or "none"' },
    token_scopes: { type: "string[]", default: [":*"], description: "Scopes of signed tokens" },
    token_expire_days: { type: "number", default: 0, description: "Days until signed tokens expire, 0 for never" },
    preferences: { type: "object", default: {}, description: "Invidious preferences stored for new accounts" },
    allow_rename: { type: "boolean", default: true, description: "Rename the account when the username changes" },
    drop_feed_views: { type: "boolean", default: false, description: "Drop feed views on rename and delete" },
  },
});

/**
 * @typedef {import("bridgerr").Context<typeof requires, { username: string }, any>} Ctx
 * @typedef {import("bridgerr").SqlExecutor} Sql
 */

/** @param {string} s */
const byteLength = (s) => new TextEncoder().encode(s).length;

/**
 * 32 random bytes as Base64.urlsafe_encode would print them: 43 characters
 * plus one "=" of padding. Same shape as the ids Invidious generates.
 * @param {Ctx} ctx
 */
function randomSessionId(ctx) {
  return ctx.crypto.randomBase64Url(32) + "=";
}

/**
 * The settings that decide about API credentials, checked further than their
 * types.
 * @param {Ctx} ctx
 */
function credentials(ctx) {
  const { api_token: mode, token_scopes: scopes, token_expire_days: expireDays } = ctx.settings;
  if (mode !== "session" && mode !== "signed" && mode !== "none") {
    throw new Error(`settings.api_token must be "session", "signed" or "none", not ${JSON.stringify(mode)}`);
  }
  if (mode === "signed" && !ctx.keys.hmac) {
    throw new Error('settings.api_token is "signed" but the service has no `keys: { hmac: … }` (Invidious\'s hmac_key)');
  }
  if (scopes.length === 0 || scopes.includes("")) {
    throw new Error('settings.token_scopes must be a non-empty list of Invidious scopes, e.g. [":*"] or ["GET:feed"]');
  }
  if (!Number.isInteger(expireDays) || expireDays < 0) {
    throw new Error("settings.token_expire_days must be a whole number of days (0 = never)");
  }
  return { mode, scopes, expireDays };
}

/**
 * The portal shows the value of the first entry next to the status, so the
 * name comes first.
 * @param {Ctx} ctx
 * @param {string} name
 */
function accountInfo(ctx, name) {
  return { Account: name, "Sign in at": ctx.service.url ? ctx.service.url.replace(/\/+$/, "") + "/login" : null };
}

/**
 * Drop the materialized view Invidious keeps per user (users.cr, login.cr).
 * Only with settings.drop_feed_views: dropping needs ownership of the view,
 * i.e. membership in Invidious's own database role.
 * @param {Ctx} ctx
 * @param {Sql} tx
 * @param {string} name
 */
function dropFeedView(ctx, tx, name) {
  if (!ctx.settings.drop_feed_views) return;
  // A name cannot be a parameter, so this is a string and not a template.
  // sha256 hex is [0-9a-f]{64}: safe to splice into SQL as an identifier.
  // PostgreSQL truncates it to 63 bytes, exactly as when Invidious created it.
  const view = "subscriptions_" + ctx.crypto.sha256(name);
  try {
    tx.exec(`DROP MATERIALIZED VIEW IF EXISTS ${view}`);
  } catch (e) {
    if (e instanceof SqlError && e.code === "42501") {
      throw new Error(
        "settings.drop_feed_views is true, but the database role may not drop Invidious's feed views " +
          "(it must be a member of the role that owns them). Grant that or turn the setting off.",
        { cause: e },
      );
    }
    throw e;
  }
}

/**
 * Inside a transaction this also locks the row, so a concurrent change to the
 * account has to wait.
 * @param {Sql} db
 * @param {string} name
 */
function requireAccount(db, name) {
  if (!db.queryOne`SELECT email FROM users WHERE email = ${name} FOR UPDATE`) throw new AccountMissingError();
}

/**
 * True when the error is a PostgreSQL unique violation on the account name.
 * @param {unknown} e
 */
function isNameConflict(e) {
  return e instanceof SqlError && e.code === "23505" && (e.constraint === "users_email_key" || e.constraint === "email_unique_idx");
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/**
 * A random password and its Invidious-compatible bcrypt hash.
 * @param {Ctx} ctx
 */
function newPassword(ctx) {
  // Letters and digits only: easy to paste into a TV app or phone keyboard.
  const password = ctx.crypto.randomPassword({ length: GENERATED_PASSWORD_LENGTH });
  return { password, hash: ctx.crypto.bcryptHash(password, BCRYPT_COST) };
}

/** @param {string} pw */
function validateChosenPassword(pw) {
  if (pw.length < MIN_PASSWORD_LENGTH) {
    throw new UserError(`The password must be at least ${MIN_PASSWORD_LENGTH} characters long.`);
  }
  if (byteLength(pw) > MAX_PASSWORD_BYTES) {
    // Invidious's own limit; longer passwords could never be used to sign in.
    throw new UserError(`Invidious passwords can be at most ${MAX_PASSWORD_BYTES} bytes (characters outside ASCII count as 2–4).`);
  }
}

/**
 * Creates a fresh API credential for `name` inside transaction `tx`. There is
 * no secret when api_token is "none". `state` is the token bookkeeping to store.
 * @param {Ctx} ctx
 * @param {Sql} tx
 * @param {string} name
 */
function issueApiCredential(ctx, tx, name) {
  const { mode, scopes, expireDays } = credentials(ctx);
  if (mode === "none") return { secrets: [], state: { apiSession: null, apiTokenKind: null } };

  const session = (mode === "signed" ? "v1:" : "") + randomSessionId(ctx);
  tx.exec`INSERT INTO session_ids (id, email, issued) VALUES (${session}, ${name}, now())`;
  const state = { apiSession: ctx.crypto.sha256(session), apiTokenKind: mode, apiTokenIssued: new Date().toISOString() };
  if (mode === "session") {
    return {
      secrets: [
        {
          label: "API session (SID)",
          value: session,
          description:
            "Send it as the cookie `SID=<value>` to /api/v1/auth/* (full access). It is a login session: " +
            "keep it secret. Revoke it in Invidious under Settings → Manage tokens, or with “Rotate API token” here.",
        },
      ],
      state,
    };
  }

  // Mirrors Invidious::Helpers::Tokens.generate_token and sign_token: one
  // "key=value" line per field except the signature, arrays sorted and joined
  // with ",", lines sorted and joined with "\n".
  const expire = expireDays > 0 ? Math.floor(Date.now() / 1000) + expireDays * 86400 : null;
  const lines = [`session=${session}`, `scopes=${[...scopes].sort().join(",")}`];
  if (expire) lines.push(`expire=${expire}`);
  // urlsafe_encode pads: 32 bytes are 43 characters and one "=".
  const signature = ctx.crypto.hmac("sha256", /** @type {import("bridgerr").Key} */ (ctx.keys.hmac), lines.sort().join("\n"), "base64url") + "=";
  return {
    secrets: [
      {
        label: "API token",
        value: JSON.stringify({ session, scopes, ...(expire && { expire }), signature }),
        description:
          "Send it as `Authorization: Bearer <token>` to /api/v1/auth/*. Scopes: " + scopes.join(" ") +
          (expire ? `. Expires ${new Date(expire * 1000).toISOString().slice(0, 10)}.` : ". It does not expire."),
      },
    ],
    state,
  };
}

/**
 * Deletes the session behind the API credential bridgerr issued last, if any.
 * @param {Ctx} ctx
 * @param {Sql} tx
 * @param {string} name
 */
function revokeApiCredential(ctx, tx, name) {
  const hash = ctx.link.state.apiSession;
  if (typeof hash !== "string") return 0;
  // sha256(bytea) is built into PostgreSQL 11+; no extension needed.
  return tx.exec`DELETE FROM session_ids WHERE email = ${name} AND encode(sha256(convert_to(id, 'UTF8')), 'hex') = ${hash}`.rowsAffected;
}

export default defineAdapter({
  requires,

  // ---------------------------------------------------------------------------
  // options(user): the desired account, derived only from the IdP user
  // ---------------------------------------------------------------------------

  /**
   * Invidious identifies an account by one string, users.email. We use the
   * IdP username, trimmed and lowercased (Invidious lowercases what users type
   * at login, so an uppercase name could never sign in). The IdP's email is
   * deliberately NOT used: Invidious shows the name in the UI and as playlist
   * author, and a username is what people expect to type.
   *
   * Change this mapping before anyone registers: changing it later renames
   * every linked account (see update()).
   */
  options(user) {
    const username = user.username.trim().toLowerCase();
    if (username === "") throw new UserError("Your account has no username, so no Invidious account name can be derived.");
    if (byteLength(username) > MAX_NAME_BYTES) {
      throw new UserError(`Your username is longer than ${MAX_NAME_BYTES} bytes, which Invidious cannot sign in with.`);
    }
    if (/[\u0000-\u001f\u007f]/.test(username)) throw new UserError("Your username contains control characters.");
    return { username };
  },

  // ---------------------------------------------------------------------------
  // find: an account that predates bridgerr
  // ---------------------------------------------------------------------------

  /** Lets an administrator link the account register() refuses to take over. */
  find(ctx) {
    const row = ctx.conn.db.queryOne`SELECT email FROM users WHERE lower(email) = lower(${ctx.options.username}) /* find */`;
    return row && { externalId: row.email, info: accountInfo(ctx, row.email) };
  },

  // ---------------------------------------------------------------------------
  // register: create the account (never take over an existing one)
  // ---------------------------------------------------------------------------

  register(ctx) {
    const name = ctx.options.username;
    const { password, hash } = newPassword(ctx);
    const rssToken = randomSessionId(ctx); // users.token: private RSS feed secret, never shown here

    let cred;
    try {
      cred = ctx.conn.db.tx((tx) => {
        // 1. Refuse an existing account. lower() matches the unique index, so
        //    "Zekurio" created by hand also blocks "zekurio".
        const existing = tx.queryOne`SELECT email FROM users WHERE lower(email) = lower(${name}) /* register:exists */`;
        if (existing) {
          throw new UserError(
            `An Invidious account named "${existing.email}" already exists. bridgerr will not take it over. ` +
              "If it is yours, ask an administrator to connect it to you.",
          );
        }
        // 2. Refuse leftovers of a deleted account. Invidious's own "delete
        //    account" removes the user and its sessions but keeps its
        //    playlists (routes/account.cr post_delete); a new account with the
        //    same name would inherit them, private ones included.
        const left = tx.queryOne`SELECT count(*)::int AS n FROM playlists WHERE author = ${name} /* register:orphans */`;
        if (left && left.n > 0) {
          throw new UserError(
            `Invidious still holds ${left.n} playlist(s) of an earlier account named "${name}". ` +
              "An administrator must delete or reassign them before this name can be registered again.",
          );
        }
        // 3. Sessions for a name without an account would sign their holder
        //    into the new account. Nobody may hold one: drop them.
        const stale = tx.exec`DELETE FROM session_ids WHERE email = ${name}`.rowsAffected;
        if (stale > 0) ctx.log.warn(`removed ${stale} stale session(s) left behind for "${name}"`);

        // 4. Create the row the way Invidious::User::Users.create_user does.
        tx.exec`
          INSERT INTO users (updated, notifications, subscriptions, email, preferences, password, token, watched, feed_needs_update)
          VALUES (now(), '{}', '{}', ${name}, ${JSON.stringify(ctx.settings.preferences)}, ${hash}, ${rssToken}, '{}', true)`;
        // feed_needs_update = true: RefreshFeedsJob creates the feed view.
        return issueApiCredential(ctx, tx, name);
      });
    } catch (e) {
      if (isNameConflict(e)) {
        throw new UserError(`An Invidious account named "${name}" was created at the same moment. Ask an administrator to connect it to you.`, { cause: e });
      }
      throw e;
    }

    ctx.log.info(`created Invidious account ${name} (api_token=${ctx.settings.api_token})`);
    return {
      externalId: name,
      state: cred.state,
      info: accountInfo(ctx, name),
      secrets: [
        { label: "Password", value: password, description: `Sign in to Invidious as “${name}”. Change it there if you like.` },
        ...cred.secrets,
      ],
    };
  },

  // ---------------------------------------------------------------------------
  // update: apply changed options (a rename)
  // ---------------------------------------------------------------------------

  /**
   * The only option is the account name, so an update is a rename.
   *
   * Renaming is safe in Invidious's schema: nothing references users by
   * foreign key, the name is plain text in three places (users.email,
   * session_ids.email, playlists.author), and all three change in one
   * transaction, so sessions, API tokens, playlists, subscriptions, history and
   * the RSS token keep working.
   *
   * Limits:
   *   - The feed view is named after the old name. feed_needs_update = true
   *     makes RefreshFeedsJob build the new one (it polls every 5 s); until it
   *     has, the subscriptions page errors. The old view stays behind unless
   *     settings.drop_feed_views is true (needs ownership; see the README).
   *   - A request Invidious is serving at that very moment may write to the
   *     old name and hit no row (e.g. one "mark as watched" lost).
   *   - The old name becomes free. With Invidious's open registration enabled
   *     someone else could take it; disable registration (README).
   * Set settings.allow_rename: false to refuse instead; the link then shows
   * the error and the options diff for an administrator.
   */
  update(ctx) {
    const from = ctx.link.externalId; // the account as it is now (also right after an adopt)
    const to = ctx.options.username;
    if (from === to) {
      requireAccount(ctx.conn.db, from);
      return { info: accountInfo(ctx, to) };
    }
    if (!ctx.settings.allow_rename) {
      throw new UserError(
        `Your username changed, but renaming Invidious accounts is disabled here. Your account is still called "${from}"; ` +
          "an administrator has to rename it by hand.",
      );
    }

    try {
      ctx.conn.db.tx((tx) => {
        requireAccount(tx, from);
        const taken = tx.queryOne`SELECT email FROM users WHERE lower(email) = lower(${to}) /* update:taken */`;
        if (taken) {
          throw new UserError(`Your Invidious account cannot be renamed to "${to}": an account with that name already exists.`);
        }
        const orphans = tx.queryOne`SELECT count(*)::int AS n FROM playlists WHERE author = ${to} /* update:orphans */`;
        if (orphans && orphans.n > 0) {
          throw new UserError(`Invidious still holds playlists of an earlier account named "${to}"; an administrator must remove them first.`);
        }
        tx.exec`DELETE FROM session_ids WHERE email = ${to}`; // stale sessions for the new name (see register)

        tx.exec`UPDATE users SET email = ${to}, feed_needs_update = true WHERE email = ${from}`;
        tx.exec`UPDATE session_ids SET email = ${to} WHERE email = ${from}`;
        tx.exec`UPDATE playlists SET author = ${to} WHERE author = ${from}`;
        dropFeedView(ctx, tx, from);
      });
    } catch (e) {
      if (isNameConflict(e)) throw new UserError(`Your Invidious account cannot be renamed to "${to}": that name was just taken.`, { cause: e });
      throw e;
    }
    ctx.log.info(`renamed Invidious account ${from} -> ${to}`);
    return { externalId: to, info: accountInfo(ctx, to) };
  },

  // ---------------------------------------------------------------------------
  // suspend / resume
  // ---------------------------------------------------------------------------

  /**
   * Block sign-in, keep the data. Replaces the password, deletes every session
   * (browser logins and API tokens alike: Invidious keeps both in session_ids)
   * and replaces the private-RSS-feed token with an unknown one.
   *
   * Why not `password = NULL`: Invidious would refuse the login, but through
   * `user.password.not_nil!` in login.cr, i.e. an HTTP 500 "NilAssertionError"
   * page that asks the user to report a bug on GitHub (observed with a real
   * v2.20261114.0 instance). Instead the password becomes the bcrypt hash of 32
   * random bytes nobody ever sees: a normal 401 "Wrong username or password".
   * It is hashed with cost 4, which Invidious never uses (it uses 10), so
   * status() can tell a suspended account apart. The low cost does not weaken
   * anything: there is no password behind it to guess.
   */
  suspend(ctx) {
    const name = ctx.link.externalId;
    const sessions = ctx.conn.db.tx((tx) => {
      const locked = ctx.crypto.bcryptHash(ctx.crypto.randomHex(32), LOCKED_COST);
      const { rowsAffected } = tx.exec`UPDATE users SET password = ${locked}, token = ${randomSessionId(ctx)} WHERE email = ${name}`;
      if (rowsAffected === 0) throw new AccountMissingError();
      return tx.exec`DELETE FROM session_ids WHERE email = ${name}`.rowsAffected;
    });
    ctx.log.info(`suspended ${name}: password locked, ${sessions} session(s) deleted`);
    return {
      state: { apiSession: null, apiTokenKind: null },
      info: { Account: name, "Sign-in": "suspended" },
    };
  },

  /** Undo suspend: suspend destroyed every credential, so hand out new ones. */
  resume(ctx) {
    const name = ctx.link.externalId;
    const { password, hash } = newPassword(ctx);
    const cred = ctx.conn.db.tx((tx) => {
      requireAccount(tx, name);
      tx.exec`UPDATE users SET password = ${hash} WHERE email = ${name}`;
      return issueApiCredential(ctx, tx, name);
    });
    return {
      message: "Your Invidious account is active again. Your old password and tokens no longer work.",
      state: cred.state,
      info: accountInfo(ctx, name),
      secrets: [
        { label: "Password", value: password, description: `Your Invidious account “${name}” was re-enabled with this new password.` },
        ...cred.secrets,
      ],
    };
  },

  // ---------------------------------------------------------------------------
  // delete
  // ---------------------------------------------------------------------------

  /**
   * Remove the account and everything keyed by its name: playlist entries,
   * playlists, sessions/tokens and the user row (subscriptions, history,
   * preferences live in it). Goes further than Invidious's own "delete
   * account", which leaves playlists behind.
   *
   * Not removed: the feed materialized view (unless settings.drop_feed_views),
   * and shared caches (videos, channels, channel_videos) that belong to no user.
   */
  delete(ctx) {
    const name = ctx.link.externalId;
    const n = ctx.conn.db.tx((tx) => {
      const pv = tx.exec`DELETE FROM playlist_videos WHERE plid IN (SELECT id FROM playlists WHERE author = ${name})`.rowsAffected;
      const pl = tx.exec`DELETE FROM playlists WHERE author = ${name}`.rowsAffected;
      const s = tx.exec`DELETE FROM session_ids WHERE email = ${name}`.rowsAffected;
      const u = tx.exec`DELETE FROM users WHERE email = ${name}`.rowsAffected;
      dropFeedView(ctx, tx, name);
      return { pv, pl, s, u };
    });
    ctx.log.info(`deleted ${name}: user=${n.u} sessions=${n.s} playlists=${n.pl} playlist_videos=${n.pv}`);
  },

  // ---------------------------------------------------------------------------
  // status: does the account exist, plus a few cheap facts
  // ---------------------------------------------------------------------------

  status(ctx) {
    const name = ctx.link.externalId;
    // Without a password (old Google-login accounts) or with a cost of 4 (see
    // suspend) nobody can sign in.
    const row = ctx.conn.db.queryOne`
      SELECT u.email,
             (u.password IS NULL OR u.password LIKE '$2a$04$%') AS locked,
             coalesce(cardinality(u.subscriptions), 0) AS subscriptions,
             coalesce(cardinality(u.watched), 0) AS watched,
             (SELECT count(*)::int FROM playlists p WHERE p.author = u.email) AS playlists,
             (SELECT count(*)::int FROM session_ids s WHERE s.email = u.email) AS sessions
        FROM users u WHERE u.email = ${name} /* status */`;
    if (!row) return { exists: false };
    const info = {
      Account: row.email,
      "Sign-in": row.locked ? "disabled (suspended or no password)" : "enabled",
      Subscriptions: row.subscriptions,
      Playlists: row.playlists,
      "Watch history": row.watched,
      "Sessions & tokens": row.sessions,
      // After an admin linked an account under another name, say so: update()
      // renames it to the mapped name on the next options change.
      ...(ctx.options.username !== row.email && { Note: `account name differs from the mapped name "${ctx.options.username}"` }),
    };
    return { exists: true, info };
  },

  // ---------------------------------------------------------------------------
  // actions
  // ---------------------------------------------------------------------------

  actions: {
    reset_password: {
      label: "Reset password",
      description: "Set a new Invidious password. Leave the field empty to get a random one.",
      confirm: "Your current Invidious password will stop working. Continue?",
      inputs: [
        {
          name: "password",
          label: "New password (optional)",
          type: "password",
          description: `${MIN_PASSWORD_LENGTH}–${MAX_PASSWORD_BYTES} characters (Invidious's limit is ${MAX_PASSWORD_BYTES} bytes). Empty: generate one.`,
          maxLength: MAX_PASSWORD_BYTES,
        },
        {
          name: "sign_out",
          label: "Sign out all browsers",
          type: "checkbox",
          default: false,
          description: "Also end every Invidious login session. The API token issued here keeps working.",
        },
      ],
      run(ctx) {
        const name = ctx.link.externalId;
        const { password: chosen, sign_out: signOut } = ctx.input;
        if (chosen) validateChosenPassword(chosen);
        const { password, hash } = chosen ? { password: chosen, hash: ctx.crypto.bcryptHash(chosen, BCRYPT_COST) } : newPassword(ctx);
        const keep = ctx.link.state.apiSession ?? null; // the API credential stays valid
        const ended = ctx.conn.db.tx((tx) => {
          requireAccount(tx, name);
          tx.exec`UPDATE users SET password = ${hash} WHERE email = ${name}`;
          if (!signOut) return 0;
          return tx.exec`
            DELETE FROM session_ids WHERE email = ${name}
               AND (${keep}::text IS NULL OR encode(sha256(convert_to(id, 'UTF8')), 'hex') <> ${keep})`.rowsAffected;
        });
        return {
          message: "Password changed." + (signOut ? ` Signed out ${ended} session(s).` : ""),
          info: { ...accountInfo(ctx, name), "Sign-in": "enabled" },
          // A password the user typed is not echoed back.
          secrets: chosen ? [] : [{ label: "Password", value: password, description: `New password for “${name}”.` }],
        };
      },
    },

    rotate_token: {
      label: "Rotate API token",
      description: "Revoke the API token bridgerr issued for you and issue a new one. Tokens you created inside Invidious are not touched.",
      confirm: "Apps using your current API token will be signed out. Continue?",
      run(ctx) {
        if (credentials(ctx).mode === "none") throw new UserError("This Invidious service does not issue API tokens.");
        const name = ctx.link.externalId;
        let revoked = 0;
        const cred = ctx.conn.db.tx((tx) => {
          requireAccount(tx, name);
          revoked = revokeApiCredential(ctx, tx, name);
          return issueApiCredential(ctx, tx, name);
        });
        return {
          message: revoked > 0 ? "The old API token was revoked." : "No earlier API token from bridgerr was found; a new one was issued.",
          state: cred.state,
          secrets: cred.secrets,
        };
      },
    },
  },
});
