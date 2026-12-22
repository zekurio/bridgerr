// Test adapter for a SQLite-backed app with an `accounts` table.
import { AccountMissingError, defineAdapter, SqlError, UserError } from "bridgerr";

/** @param {{ rowsAffected: number }} result */
function mustHit(result) {
  if (result.rowsAffected === 0) throw new AccountMissingError();
}

export default defineAdapter({
  requires: {
    connections: { db: "sqlite" },
    settings: { greeting: { type: "string", description: "Only here to show that settings arrive" } },
    keys: ["signing"],
  },

  options(user) {
    return { username: user.username.toLowerCase(), email: user.email };
  },

  register(ctx) {
    const { username, email } = ctx.options;
    const password = ctx.crypto.randomPassword({ length: 20 });
    try {
      ctx.conn.db.exec`INSERT INTO accounts (name, email, password) VALUES (${username}, ${email}, ${ctx.crypto.bcryptHash(password)})`;
    } catch (e) {
      if (e instanceof SqlError && e.code === "SQLITE_CONSTRAINT_PRIMARYKEY") {
        throw new UserError("That username is already taken in Demo App.", { cause: e });
      }
      throw e;
    }
    ctx.log.info(`${ctx.settings.greeting}, created ${username}`);
    return { externalId: username, info: { Username: username }, secrets: [{ label: "Password", value: password }] };
  },

  update(ctx) {
    const { username, email } = ctx.options;
    mustHit(ctx.conn.db.exec`UPDATE accounts SET name = ${username}, email = ${email} WHERE name = ${ctx.link.externalId}`);
    return { externalId: username, info: { Username: username } };
  },

  suspend(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE accounts SET disabled = 1 WHERE name = ${ctx.link.externalId}`);
  },

  resume(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE accounts SET disabled = 0 WHERE name = ${ctx.link.externalId}`);
  },

  delete(ctx) {
    ctx.conn.db.exec`DELETE FROM accounts WHERE name = ${ctx.link.externalId}`;
  },

  status(ctx) {
    const row = ctx.conn.db.queryOne`SELECT name FROM accounts WHERE name = ${ctx.link.externalId}`;
    if (!row) return { exists: false };
    // The service's signing key: usable through the handle, never readable.
    const tag = ctx.crypto.hmac("sha256", ctx.keys.signing, row.name).slice(0, 8);
    return { exists: true, info: { Username: row.name, Tag: tag } };
  },

  actions: {
    reset_password: {
      label: "Reset password",
      confirm: "Generate a new password?",
      run(ctx) {
        const password = ctx.crypto.randomPassword({ length: 20 });
        mustHit(ctx.conn.db.exec`UPDATE accounts SET password = ${ctx.crypto.bcryptHash(password)} WHERE name = ${ctx.link.externalId}`);
        return { message: "Password reset.", secrets: [{ label: "Password", value: password }] };
      },
    },
  },
});
