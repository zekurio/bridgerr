import { AccountMissingError, defineAdapter, SqlError, UserError } from "bridgerr";

/**
 * An example to copy and look after yourself, tried with Calibre-Web 0.6.27. It
 * works on the app.db, see README.md.
 *
 * Permissions are bits in user.role. Calibre-Web cannot disable an account, so
 * suspend() makes the password hash and the Kobo tokens unusable and resume()
 * restores them: the old password works again.
 */

/** @type {Record<string, number>} */
const ROLES = { download: 2, upload: 4, edit: 8, password: 16, shelves: 64, delete: 128, viewer: 256 };

// options(user) cannot see the settings, so the group's name has to be here.
const LIBRARIANS = "librarians";
const LIBRARIAN_BITS = ROLES.upload | ROLES.edit | ROLES.shelves | ROLES.delete;

const MARK = "!suspended";

export default defineAdapter({
  requires: {
    connections: { db: "sqlite" },
    settings: {
      roles: {
        type: "string[]",
        default: ["download", "password", "viewer"],
        description: "Permissions of a new account: download, upload, edit, password, shelves, delete, viewer",
      },
    },
  },

  options(user) {
    return { username: user.username.toLowerCase(), email: user.email, librarian: user.groups.includes(LIBRARIANS) };
  },

  find(ctx) {
    const row = ctx.conn.db.queryOne`SELECT id, name, email, role FROM user WHERE lower(name) = ${ctx.options.username} AND name <> 'Guest'`;
    return row && { externalId: row.id, info: infoOf(row) };
  },

  register(ctx) {
    const { username, email, librarian } = ctx.options;
    const role = bitsOf(ctx.settings.roles) | (librarian ? LIBRARIAN_BITS : 0);
    const password = newPassword(ctx);
    const row = orTaken(username, email, () => {
      refuseTaken(ctx.conn.db, username, email, 0);
      // Calibre-Web keeps its defaults in Python and in the settings table, not in the schema.
      return ctx.conn.db.queryOne`
        INSERT INTO user (name, email, role, password, kindle_mail, locale, sidebar_view, default_language,
          denied_tags, allowed_tags, denied_column_value, allowed_column_value, view_settings, kobo_only_shelves_sync)
        SELECT ${username}, ${email}, ${role}, ${werkzeugHash(ctx, password)}, '', config_default_locale, config_default_show,
          config_default_language, config_denied_tags, config_allowed_tags, config_denied_column_value,
          config_allowed_column_value, '{}', 0
        FROM settings LIMIT 1
        RETURNING id, name, email, role`;
    });
    if (!row) throw new Error("the settings table is empty: open Calibre-Web once to set it up");
    return {
      externalId: row.id,
      info: infoOf(row),
      secrets: [{ label: "Password", value: password, description: `Sign in as ${username}.` }],
    };
  },

  status(ctx) {
    const row = ctx.conn.db.queryOne`SELECT name, email, role FROM user WHERE id = ${ctx.link.externalId}`;
    return row ? { exists: true, info: infoOf(row) } : { exists: false };
  },

  update(ctx) {
    const { username, email, librarian } = ctx.options;
    // Only the librarian bits follow the group. An administrator may have changed the others.
    const bits = librarian ? LIBRARIAN_BITS : bitsOf(ctx.settings.roles) & LIBRARIAN_BITS;
    const row = orTaken(username, email, () => {
      refuseTaken(ctx.conn.db, username, email, ctx.link.externalId);
      return ctx.conn.db.queryOne`
        UPDATE user SET name = ${username}, email = ${email}, role = (role & ~${LIBRARIAN_BITS}) | ${bits}
        WHERE id = ${ctx.link.externalId} RETURNING name, email, role`;
    });
    if (!row) throw new AccountMissingError();
    return { info: infoOf(row) };
  },

  suspend(ctx) {
    const id = ctx.link.externalId;
    ctx.conn.db.tx((tx) => {
      // replace() first, so that a second run does not add a second mark.
      const { rowsAffected } = tx.exec`UPDATE user SET password = replace(password, ${MARK}, '') || ${MARK} WHERE id = ${id}`;
      if (rowsAffected === 0) throw new AccountMissingError();
      tx.exec`UPDATE remote_auth_token SET auth_token = auth_token || ${MARK} WHERE user_id = ${id} AND auth_token NOT LIKE ${"%" + MARK}`;
      tx.exec`DELETE FROM user_session WHERE user_id = ${id}`;
    });
  },

  resume(ctx) {
    const id = ctx.link.externalId;
    ctx.conn.db.tx((tx) => {
      const { rowsAffected } = tx.exec`UPDATE user SET password = replace(password, ${MARK}, '') WHERE id = ${id}`;
      if (rowsAffected === 0) throw new AccountMissingError();
      tx.exec`UPDATE remote_auth_token SET auth_token = replace(auth_token, ${MARK}, '') WHERE user_id = ${id}`;
    });
    return { message: "Your account works again, with the password you had." };
  },

  delete(ctx) {
    // What Calibre-Web itself deletes with a user. The schema has no ON DELETE.
    const id = ctx.link.externalId;
    ctx.conn.db.tx((tx) => {
      tx.exec`DELETE FROM book_shelf_link WHERE shelf IN (SELECT id FROM shelf WHERE user_id = ${id})`;
      tx.exec`DELETE FROM kobo_statistics WHERE kobo_reading_state_id IN (SELECT id FROM kobo_reading_state WHERE user_id = ${id})`;
      tx.exec`DELETE FROM kobo_bookmark WHERE kobo_reading_state_id IN (SELECT id FROM kobo_reading_state WHERE user_id = ${id})`;
      const tables = ["shelf", "shelf_archive", "book_read_link", "bookmark", "archived_book", "kobo_synced_books",
        "kobo_reading_state", "downloads", "remote_auth_token", "user_session"];
      for (const table of tables) tx.exec(`DELETE FROM ${table} WHERE user_id = ?`, [id]);
      tx.exec`DELETE FROM user WHERE id = ${id}`;
    });
  },

  actions: {
    set_password: {
      label: "Change password",
      description: "Choose a password, or leave the field empty to get one.",
      confirm: "You are signed out everywhere. Continue?",
      inputs: [{ name: "password", label: "New password", type: "password", maxLength: 128 }],
      run(ctx) {
        const chosen = ctx.input.password;
        if (chosen) checkPolicy(ctx.conn.db, chosen);
        const password = chosen ?? newPassword(ctx);
        const hash = werkzeugHash(ctx, password);
        ctx.conn.db.tx((tx) => {
          const { rowsAffected } = tx.exec`UPDATE user SET password = ${hash} WHERE id = ${ctx.link.externalId}`;
          if (rowsAffected === 0) throw new AccountMissingError();
          tx.exec`DELETE FROM user_session WHERE user_id = ${ctx.link.externalId}`;
        });
        return { message: "Your password was changed.", secrets: chosen ? [] : [{ label: "Password", value: password }] };
      },
    },
  },
});

/** @param {import("bridgerr").Row} row */
function infoOf(row) {
  const roles = Object.entries(ROLES).filter(([, bit]) => row.role & bit).map(([name]) => name);
  return { Username: row.name, Email: row.email, Permissions: (row.role & 1 ? ["admin", ...roles] : roles).join(", ") };
}

/** @param {readonly string[]} names */
function bitsOf(names) {
  let bits = 0;
  for (const name of names) {
    if (!(name in ROLES)) throw new Error(`settings.roles: "${name}" is none of ${Object.keys(ROLES).join(", ")}`);
    bits |= ROLES[name];
  }
  return bits;
}

/**
 * @param {import("bridgerr").SqlExecutor} db
 * @param {string} username
 * @param {string} email
 * @param {string | number} id
 */
function refuseTaken(db, username, email, id) {
  const taken = db.queryOne`SELECT name FROM user
    WHERE id <> ${id} AND (lower(name) = lower(${username}) OR lower(email) = lower(${email}))`;
  if (taken) throw new UserError(takenText(username, email));
}

/**
 * @param {string} username
 * @param {string} email
 */
function takenText(username, email) {
  return `Calibre-Web already has an account named "${username}" or with the address ${email}. Ask an administrator to connect it to you.`;
}

/**
 * The check above leaves a gap, the UNIQUE columns do not.
 * @template T
 * @param {string} username
 * @param {string} email
 * @param {() => T} write
 */
function orTaken(username, email, write) {
  try {
    return write();
  } catch (e) {
    if (e instanceof SqlError && e.code === "SQLITE_CONSTRAINT_UNIQUE") throw new UserError(takenText(username, email), { cause: e });
    throw e;
  }
}

/** @param {import("bridgerr").SqlExecutor} db */
function policyOf(db) {
  const row = db.queryOne`SELECT config_password_policy AS active, config_password_min_length AS length, config_password_number AS number,
    config_password_lower AS lower, config_password_upper AS upper, config_password_special AS special FROM settings`;
  return row?.active ? row : { length: 0 };
}

/** @param {import("bridgerr").Context<any, any, any>} ctx */
function newPassword(ctx) {
  return ctx.crypto.randomPassword({ length: Math.max(24, policyOf(ctx.conn.db).length), symbols: true });
}

/**
 * @param {import("bridgerr").SqlExecutor} db
 * @param {string} password
 */
function checkPolicy(db, password) {
  const p = policyOf(db);
  const missing = [];
  if ([...password].length < p.length) missing.push(`at least ${p.length} characters`);
  if (p.number && !/\d/.test(password)) missing.push("a digit");
  if (p.lower && !/\p{Ll}/u.test(password)) missing.push("a lower-case letter");
  if (p.upper && !/\p{Lu}/u.test(password)) missing.push("an upper-case letter");
  if (p.special && !/[^\p{L}\s0-9]/u.test(password)) missing.push("a symbol");
  if (missing.length) throw new UserError(`Calibre-Web wants a password with ${missing.join(", ")}.`);
}

/**
 * From docs/adapters.md.
 * @param {import("bridgerr").Context<any, any, any>} ctx
 * @param {string} password
 */
function werkzeugHash(ctx, password, salt = ctx.crypto.randomPassword({ length: 16 })) {
  const hash = ctx.crypto.scrypt(password, salt, { N: 32768, r: 8, p: 1, keyLength: 64 });
  return `scrypt:32768:8:1$${salt}$${hash}`;
}
