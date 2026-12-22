// Test adapter for a Postgres-backed app with an `accounts` table.
import { AccountMissingError, defineAdapter } from "bridgerr";

/** @param {{ rowsAffected: number }} result */
function mustHit(result) {
  if (result.rowsAffected === 0) throw new AccountMissingError();
}

export default defineAdapter({
  requires: { connections: { db: "postgres" } },

  options(user) {
    return { username: user.username.toLowerCase(), email: user.email };
  },

  find(ctx) {
    const row = ctx.conn.db.queryOne`SELECT name, email FROM accounts WHERE name = ${ctx.options.username}`;
    return row && { externalId: row.name, info: { Username: row.name, Email: row.email } };
  },

  register(ctx) {
    const { username, email } = ctx.options;
    ctx.conn.db.exec`INSERT INTO accounts (name, email) VALUES (${username}, ${email})`;
    return { externalId: username, info: { Username: username } };
  },

  suspend(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE accounts SET disabled = true WHERE name = ${ctx.link.externalId}`);
  },

  resume(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE accounts SET disabled = false WHERE name = ${ctx.link.externalId}`);
  },

  status(ctx) {
    const row = ctx.conn.db.queryOne`SELECT name FROM accounts WHERE name = ${ctx.link.externalId}`;
    return row ? { exists: true, info: { Username: row.name } } : { exists: false };
  },
});
