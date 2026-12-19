/// <reference path="./adapter.d.ts" />
// (editor support only: create the file with `bridgerr sdk > adapter.d.ts`)
//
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

const MAX_NAME_BYTES = 254; // login.cr: email.downcase.byte_slice(0, 254)
const MAX_PASSWORD_BYTES = 55; // login.cr / account.cr: bytesize > 55 is refused
const MIN_PASSWORD_LENGTH = 8; // bridgerr policy; Invidious only requires non-empty
const BCRYPT_COST = 10; // user/users.cr: Crypto::Bcrypt::Password.create(password, cost: 10)
const LOCKED_COST = 4; // marks the unusable hash suspend() writes; see suspend()
const LOCKED_SQL = "(password IS NULL OR password LIKE '$2a$04$%')"; // NULL: e.g. old Google-login accounts
const GENERATED_PASSWORD_LENGTH = 32;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/** Number of bytes `s` takes in UTF-8 (QuickJS has no TextEncoder). */
function utf8Length(s) {
  let n = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    n += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
  }
  return n;
}

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** Hex string to base64url WITH padding, like Crystal's Base64.urlsafe_encode. */
function hexToBase64Url(hex) {
  const bytes = [];
  for (let i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64URL[a >> 2] + B64URL[((a & 3) << 4) | (b >> 4)];
    out += i + 1 < bytes.length ? B64URL[((b & 15) << 2) | (c >> 6)] : "=";
    out += i + 2 < bytes.length ? B64URL[c & 63] : "=";
  }
  return out;
}

/**
 * 32 random bytes as Base64.urlsafe_encode would print them: 43 characters
 * plus one "=" of padding. Same shape as the ids Invidious generates.
 */
function randomSessionId(ctx) {
  return ctx.crypto.randomBase64Url(32) + "=";
}

function settings(ctx) {
  const s = ctx.service.settings || {};
  const mode = s.api_token === undefined ? "session" : String(s.api_token);
  if (mode !== "session" && mode !== "signed" && mode !== "none") {
    throw new Error(`settings.api_token must be "session", "signed" or "none", not ${JSON.stringify(mode)}`);
  }
  if (mode === "signed" && !ctx.keys.hmac) {
    throw new Error('settings.api_token is "signed" but the service has no `keys: { hmac: … }` (Invidious\'s hmac_key)');
  }
  let scopes = s.token_scopes === undefined ? [":*"] : s.token_scopes;
  if (!Array.isArray(scopes) || scopes.length === 0 || scopes.some((x) => typeof x !== "string" || x === "")) {
    throw new Error("settings.token_scopes must be a non-empty list of Invidious scopes, e.g. [\":*\"] or [\"GET:feed\"]");
  }
  const days = s.token_expire_days === undefined ? 0 : Number(s.token_expire_days);
  if (!Number.isInteger(days) || days < 0) throw new Error("settings.token_expire_days must be a whole number of days (0 = never)");
  let prefs = s.preferences === undefined ? {} : s.preferences;
  if (prefs === null || typeof prefs !== "object" || Array.isArray(prefs)) {
    throw new Error("settings.preferences must be a mapping of Invidious preference names to values");
  }
  return {
    apiToken: mode,
    hmacKey: ctx.keys.hmac, // an opaque handle, or undefined
    scopes,
    expireDays: days,
    preferences: prefs,
    allowRename: s.allow_rename === undefined ? true : s.allow_rename === true,
    dropFeedViews: s.drop_feed_views === true,
  };
}

/** Where users sign in; shown on the service card. */
function loginUrl(ctx) {
  return ctx.service.url ? ctx.service.url.replace(/\/+$/, "") + "/login" : null;
}

/** Hash a session id the way we keep it in state (hex SHA-256 of the UTF-8 id). */
function sessionHash(ctx, sid) {
  return ctx.crypto.sha256(sid);
}

/**
 * Drop the materialized view Invidious keeps per user (users.cr, login.cr).
 * Only with settings.drop_feed_views: dropping needs ownership of the view,
 * i.e. membership in Invidious's own database role.
 */
function dropFeedView(ctx, tx, name) {
  // sha256 hex is [0-9a-f]{64}: safe to splice into SQL as an identifier.
  // PostgreSQL truncates it to 63 bytes, exactly as when Invidious created it.
  const view = "subscriptions_" + ctx.crypto.sha256(name);
  try {
    tx.exec(`DROP MATERIALIZED VIEW IF EXISTS ${view}`);
  } catch (e) {
    if (e.code === "42501") {
      throw new Error(
        "settings.drop_feed_views is true, but the database role may not drop Invidious's feed views " +
          "(it must be a member of the role that owns them). Grant that or turn the setting off.",
      );
    }
    throw e;
  }
}

function requireAccount(db, name) {
  const row = db.queryOne("SELECT email FROM users WHERE email = $1", [name]);
  if (!row) {
    throw new UserError(`The Invidious account "${name}" no longer exists. Ask an administrator to re-link or re-create it.`);
  }
  return row;
}

/** True when the error is a PostgreSQL unique violation on the account name. */
function isNameConflict(e) {
  return e && e.code === "23505" && (e.constraint === "users_email_key" || e.constraint === "email_unique_idx");
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/** A random password and its Invidious-compatible bcrypt hash. */
function newPassword(ctx) {
  // Letters and digits only: easy to paste into a TV app or phone keyboard.
  const password = ctx.crypto.randomPassword({ length: GENERATED_PASSWORD_LENGTH, symbols: false });
  return { password, hash: ctx.crypto.bcryptHash(password, BCRYPT_COST) };
}

function validateChosenPassword(pw) {
  if (pw.length < MIN_PASSWORD_LENGTH) {
    throw new UserError(`The password must be at least ${MIN_PASSWORD_LENGTH} characters long.`);
  }
  if (utf8Length(pw) > MAX_PASSWORD_BYTES) {
    // Invidious's own limit; longer passwords could never be used to sign in.
    throw new UserError(`Invidious passwords can be at most ${MAX_PASSWORD_BYTES} bytes (characters outside ASCII count as 2–4).`);
  }
}

/**
 * Create a fresh API credential for `name` inside transaction `tx` and return
 * `{ secret, state }`, or `{ secret: null, state }` when api_token is "none".
 * `state` replaces/merges the stored token bookkeeping.
 */
function issueApiCredential(ctx, tx, name, cfg) {
  if (cfg.apiToken === "none") {
    return { secret: null, state: { apiSession: null, apiTokenKind: null } };
  }
  const issuedAt = new Date().toISOString();
  if (cfg.apiToken === "session") {
    const sid = randomSessionId(ctx);
    tx.exec("INSERT INTO session_ids (id, email, issued) VALUES ($1, $2, now())", [sid, name]);
    return {
      secret: {
        label: "API session (SID)",
        value: sid,
        description:
          "Send it as the cookie `SID=<value>` to /api/v1/auth/* (full access). It is a login session: " +
          "keep it secret. Revoke it in Invidious under Settings → Manage tokens, or with “Rotate API token” here.",
      },
      state: { apiSession: sessionHash(ctx, sid), apiTokenKind: "session", apiTokenIssued: issuedAt },
    };
  }

  // "signed": mirror Invidious::Helpers::Tokens.generate_token.
  const session = "v1:" + randomSessionId(ctx);
  tx.exec("INSERT INTO session_ids (id, email, issued) VALUES ($1, $2, now())", [session, name]);
  const token = { session, scopes: cfg.scopes.slice() };
  if (cfg.expireDays > 0) token.expire = Math.floor(Date.now() / 1000) + cfg.expireDays * 86400;
  // sign_token: one "key=value" line per field except signature, arrays
  // sorted and joined with ",", lines sorted and joined with "\n".
  const lines = Object.keys(token).map((k) =>
    Array.isArray(token[k]) ? `${k}=${token[k].slice().sort().join(",")}` : `${k}=${token[k]}`,
  );
  const toSign = lines.sort().join("\n");
  token.signature = hexToBase64Url(ctx.crypto.hmacSha256(cfg.hmacKey, toSign));
  return {
    secret: {
      label: "API token",
      value: JSON.stringify(token),
      description:
        "Send it as `Authorization: Bearer <token>` to /api/v1/auth/*. Scopes: " + cfg.scopes.join(" ") +
        (token.expire ? `. Expires ${new Date(token.expire * 1000).toISOString().slice(0, 10)}.` : ". It does not expire."),
    },
    state: { apiSession: sessionHash(ctx, session), apiTokenKind: "signed", apiTokenIssued: issuedAt },
  };
}

/** Delete the session behind the API credential bridgerr issued last, if any. */
function revokeApiCredential(ctx, tx, name) {
  const h = ctx.link.state && ctx.link.state.apiSession;
  if (typeof h !== "string" || !/^[0-9a-f]{64}$/.test(h)) return 0;
  // sha256(bytea) is built into PostgreSQL 11+; no extension needed.
  return tx.exec("DELETE FROM session_ids WHERE email = $1 AND encode(sha256(convert_to(id, 'UTF8')), 'hex') = $2", [name, h])
    .rowsAffected;
}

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
export function options(user) {
  const username = String(user.username || "").trim().toLowerCase();
  if (username === "") throw new UserError("Your account has no username, so no Invidious account name can be derived.");
  if (utf8Length(username) > MAX_NAME_BYTES) {
    throw new UserError(`Your username is longer than ${MAX_NAME_BYTES} bytes, which Invidious cannot sign in with.`);
  }
  if (/[\u0000-\u001f\u007f]/.test(username)) throw new UserError("Your username contains control characters.");
  return { username };
}

// ---------------------------------------------------------------------------
// register: create the account (never take over an existing one)
// ---------------------------------------------------------------------------

export function register(ctx) {
  const cfg = settings(ctx);
  const name = ctx.options.username;
  const { password, hash } = newPassword(ctx);
  const rssToken = randomSessionId(ctx); // users.token: private RSS feed secret, never shown here

  let cred;
  try {
    cred = ctx.conn.db.tx((tx) => {
      // 1. Refuse an existing account. lower() matches the unique index, so
      //    "Zekurio" created by hand also blocks "zekurio".
      const existing = tx.queryOne("SELECT email FROM users WHERE lower(email) = lower($1) /* register:exists */", [name]);
      if (existing) {
        throw new UserError(
          `An Invidious account named "${existing.email}" already exists. bridgerr will not take it over. ` +
            "If it is yours, ask an administrator to link it (Admin → Adopt) instead of registering.",
        );
      }
      // 2. Refuse leftovers of a deleted account. Invidious's own "delete
      //    account" removes the user and its sessions but keeps its
      //    playlists (routes/account.cr post_delete); a new account with the
      //    same name would inherit them, private ones included.
      const left = tx.queryOne("SELECT count(*)::int AS n FROM playlists WHERE author = $1 /* register:orphans */", [name]);
      if (left && left.n > 0) {
        throw new UserError(
          `Invidious still holds ${left.n} playlist(s) of an earlier account named "${name}". ` +
            "An administrator must delete or reassign them before this name can be registered again.",
        );
      }
      // 3. Sessions for a name without an account would sign their holder
      //    into the new account. Nobody may hold one: drop them.
      const stale = tx.exec("DELETE FROM session_ids WHERE email = $1", [name]).rowsAffected;
      if (stale > 0) ctx.log.warn(`removed ${stale} stale session(s) left behind for "${name}"`);

      // 4. Create the row the way Invidious::User::Users.create_user does.
      tx.exec(
        `INSERT INTO users (updated, notifications, subscriptions, email, preferences, password, token, watched, feed_needs_update)
         VALUES (now(), '{}', '{}', $1, $2, $3, $4, '{}', true)`,
        [name, JSON.stringify(cfg.preferences), hash, rssToken],
      );
      // feed_needs_update = true: RefreshFeedsJob creates the feed view.
      return issueApiCredential(ctx, tx, name, cfg);
    });
  } catch (e) {
    if (isNameConflict(e)) {
      throw new UserError(`An Invidious account named "${name}" was created at the same moment. Ask an administrator to link it.`);
    }
    throw e;
  }

  const secrets = [
    { label: "Password", value: password, description: `Sign in to Invidious as “${name}”. Change it there if you like.` },
  ];
  if (cred.secret) secrets.push(cred.secret);
  ctx.log.info(`created Invidious account ${name} (api_token=${cfg.apiToken})`);
  return {
    externalId: name,
    state: cred.state,
    info: { Account: name, "Sign in at": loginUrl(ctx) },
    secrets,
  };
}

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
export function update(ctx) {
  const cfg = settings(ctx);
  const from = ctx.link.externalId; // the account as it is now (also right after an adopt)
  const to = ctx.options.username;
  if (from === to) {
    requireAccount(ctx.conn.db, from);
    return { info: { Account: to, "Sign in at": loginUrl(ctx) } };
  }
  if (!cfg.allowRename) {
    throw new UserError(
      `Your username changed, but renaming Invidious accounts is disabled here. Your account is still called "${from}"; ` +
        "an administrator has to rename it by hand.",
    );
  }

  try {
    ctx.conn.db.tx((tx) => {
      // Lock the row so a concurrent hook for this link cannot interleave.
      const row = tx.queryOne("SELECT email FROM users WHERE email = $1 FOR UPDATE", [from]);
      if (!row) throw new UserError(`The Invidious account "${from}" no longer exists, so it cannot be renamed to "${to}".`);
      const taken = tx.queryOne("SELECT email FROM users WHERE lower(email) = lower($1) /* update:taken */", [to]);
      if (taken) {
        throw new UserError(`Your Invidious account cannot be renamed to "${to}": an account with that name already exists.`);
      }
      const orphans = tx.queryOne("SELECT count(*)::int AS n FROM playlists WHERE author = $1 /* update:orphans */", [to]);
      if (orphans && orphans.n > 0) {
        throw new UserError(`Invidious still holds playlists of an earlier account named "${to}"; an administrator must remove them first.`);
      }
      tx.exec("DELETE FROM session_ids WHERE email = $1", [to]); // stale sessions for the new name (see register)

      tx.exec("UPDATE users SET email = $2, feed_needs_update = true WHERE email = $1", [from, to]);
      tx.exec("UPDATE session_ids SET email = $2 WHERE email = $1", [from, to]);
      tx.exec("UPDATE playlists SET author = $2 WHERE author = $1", [from, to]);
      if (cfg.dropFeedViews) dropFeedView(ctx, tx, from);
    });
  } catch (e) {
    if (isNameConflict(e)) throw new UserError(`Your Invidious account cannot be renamed to "${to}": that name was just taken.`);
    throw e;
  }
  ctx.log.info(`renamed Invidious account ${from} -> ${to}`);
  return { externalId: to, info: { Account: to, "Sign in at": loginUrl(ctx) } };
}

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
export function suspend(ctx) {
  const name = ctx.link.externalId;
  const sessions = ctx.conn.db.tx((tx) => {
    const r = tx.exec("UPDATE users SET password = $2, token = $3 WHERE email = $1", [
      name,
      ctx.crypto.bcryptHash(ctx.crypto.randomHex(32), LOCKED_COST),
      randomSessionId(ctx),
    ]);
    if (r.rowsAffected === 0) {
      // Nothing left to block. Not an error: revoking access must not get stuck.
      ctx.log.warn(`account ${name} does not exist; nothing to suspend`);
      return 0;
    }
    return tx.exec("DELETE FROM session_ids WHERE email = $1", [name]).rowsAffected;
  });
  ctx.log.info(`suspended ${name}: password locked, ${sessions} session(s) deleted`);
  return {
    state: { apiSession: null, apiTokenKind: null },
    info: { Account: name, "Sign-in": "suspended" },
  };
}

/** Undo suspend: suspend destroyed every credential, so hand out new ones. */
export function resume(ctx) {
  const cfg = settings(ctx);
  const name = ctx.link.externalId;
  const { password, hash } = newPassword(ctx);
  const cred = ctx.conn.db.tx((tx) => {
    requireAccount(tx, name);
    tx.exec("UPDATE users SET password = $2 WHERE email = $1", [name, hash]);
    return issueApiCredential(ctx, tx, name, cfg);
  });
  const secrets = [{ label: "Password", value: password, description: `Your Invidious account “${name}” was re-enabled with this new password.` }];
  if (cred.secret) secrets.push(cred.secret);
  return {
    message: "Your Invidious account is active again. Your old password and tokens no longer work.",
    state: cred.state,
    info: { Account: name, "Sign in at": loginUrl(ctx) },
    secrets,
  };
}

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
function remove(ctx) {
  const cfg = settings(ctx);
  const name = ctx.link.externalId;
  const n = ctx.conn.db.tx((tx) => {
    const pv = tx.exec("DELETE FROM playlist_videos WHERE plid IN (SELECT id FROM playlists WHERE author = $1)", [name]).rowsAffected;
    const pl = tx.exec("DELETE FROM playlists WHERE author = $1", [name]).rowsAffected;
    const s = tx.exec("DELETE FROM session_ids WHERE email = $1", [name]).rowsAffected;
    const u = tx.exec("DELETE FROM users WHERE email = $1", [name]).rowsAffected;
    if (cfg.dropFeedViews) dropFeedView(ctx, tx, name);
    return { pv, pl, s, u };
  });
  ctx.log.info(`deleted ${name}: user=${n.u} sessions=${n.s} playlists=${n.pl} playlist_videos=${n.pv}`);
}
export { remove as delete };

// ---------------------------------------------------------------------------
// status: does the account exist, plus a few cheap facts
// ---------------------------------------------------------------------------

export function status(ctx) {
  const name = ctx.link.externalId;
  const row = ctx.conn.db.queryOne(
    `SELECT u.email,
            ${LOCKED_SQL.replace(/password/g, "u.password")} AS locked,
            coalesce(cardinality(u.subscriptions), 0) AS subscriptions,
            coalesce(cardinality(u.watched), 0) AS watched,
            (SELECT count(*)::int FROM playlists p WHERE p.author = u.email) AS playlists,
            (SELECT count(*)::int FROM session_ids s WHERE s.email = u.email) AS sessions
       FROM users u WHERE u.email = $1 /* status */`,
    [name],
  );
  if (!row) return { exists: false };
  const info = {
    Account: row.email,
    "Sign-in": row.locked ? "disabled (suspended or no password)" : "enabled",
    Subscriptions: row.subscriptions,
    Playlists: row.playlists,
    "Watch history": row.watched,
    "Sessions & tokens": row.sessions,
  };
  // After an admin adopted an account under another name, say so: update()
  // renames it to the mapped name on the next options change.
  if (ctx.options && ctx.options.username && ctx.options.username !== row.email) {
    info.Note = `account name differs from the mapped name "${ctx.options.username}"`;
  }
  return { exists: true, info };
}

// ---------------------------------------------------------------------------
// actions
// ---------------------------------------------------------------------------

export const actions = {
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
      const chosen = typeof ctx.input.password === "string" && ctx.input.password !== "" ? ctx.input.password : null;
      let password;
      let hash;
      if (chosen !== null) {
        validateChosenPassword(chosen);
        password = chosen;
        hash = ctx.crypto.bcryptHash(chosen, BCRYPT_COST);
      } else {
        ({ password, hash } = newPassword(ctx));
      }
      const keep = ctx.link.state && ctx.link.state.apiSession;
      const ended = ctx.conn.db.tx((tx) => {
        requireAccount(tx, name);
        tx.exec("UPDATE users SET password = $2 WHERE email = $1", [name, hash]);
        if (ctx.input.sign_out !== true) return 0;
        return tx.exec(
          "DELETE FROM session_ids WHERE email = $1 AND ($2::text IS NULL OR encode(sha256(convert_to(id, 'UTF8')), 'hex') <> $2)",
          [name, typeof keep === "string" ? keep : null],
        ).rowsAffected;
      });
      const message = "Password changed." + (ctx.input.sign_out === true ? ` Signed out ${ended} session(s).` : "");
      // A password the user typed is not echoed back.
      if (chosen !== null) return { message, info: { Account: name, "Sign in at": loginUrl(ctx), "Sign-in": "enabled" } };
      return {
        message,
        info: { Account: name, "Sign in at": loginUrl(ctx), "Sign-in": "enabled" },
        secrets: [{ label: "Password", value: password, description: `New password for “${name}”.` }],
      };
    },
  },

  rotate_token: {
    label: "Rotate API token",
    description: "Revoke the API token bridgerr issued for you and issue a new one. Tokens you created inside Invidious are not touched.",
    confirm: "Apps using your current API token will be signed out. Continue?",
    run(ctx) {
      const cfg = settings(ctx);
      if (cfg.apiToken === "none") throw new UserError("This Invidious service does not issue API tokens.");
      const name = ctx.link.externalId;
      let revoked = 0;
      const cred = ctx.conn.db.tx((tx) => {
        requireAccount(tx, name);
        revoked = revokeApiCredential(ctx, tx, name);
        return issueApiCredential(ctx, tx, name, cfg);
      });
      return {
        message: revoked > 0 ? "The old API token was revoked." : "No earlier API token from bridgerr was found; a new one was issued.",
        state: cred.state,
        secrets: [cred.secret],
      };
    },
  },
};
