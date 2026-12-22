import { AccountMissingError, defineAdapter, UserError } from "bridgerr";

/**
 * An UPDATE that hits no row means that somebody deleted the account in the app.
 * @param {{ rowsAffected: number }} result
 */
function mustHit(result) {
  if (result.rowsAffected === 0) throw new AccountMissingError();
}

export default defineAdapter({
  requires: { connections: { db: "postgres" } },

  options(user) {
    return { username: user.username.toLowerCase(), email: user.email };
  },

  find(ctx) {
    const { db } = ctx.conn;
    const account = db.queryOne`SELECT id, username, email FROM users WHERE username = ${ctx.options.username}`;
    return account && { externalId: account.id, info: { Username: account.username, Email: account.email } };
  },

  register(ctx) {
    const { db } = ctx.conn;
    const { username, email } = ctx.options;
    if (db.queryOne`SELECT 1 AS taken FROM users WHERE username = ${username} OR email = ${email}`) {
      throw new UserError("An account with your username or email already exists. Ask an administrator to link it.");
    }

    const password = ctx.crypto.randomPassword();
    const [account] = db.query`
      INSERT INTO users (username, email, password)
      VALUES (${username}, ${email}, ${ctx.crypto.bcryptHash(password)})
      RETURNING id`;
    return {
      externalId: account.id,
      info: { Username: username, Email: email },
      secrets: [{ label: "Password", value: password, description: `Sign in as ${username}.` }],
    };
  },

  status(ctx) {
    const { db } = ctx.conn;
    const account = db.queryOne`SELECT username, email FROM users WHERE id = ${ctx.link.externalId}`;
    if (!account) return { exists: false };
    return { exists: true, info: { Username: account.username, Email: account.email } };
  },

  update(ctx) {
    const { db } = ctx.conn;
    const { username, email } = ctx.options;
    if (db.queryOne`SELECT 1 AS taken FROM users WHERE id <> ${ctx.link.externalId} AND (username = ${username} OR email = ${email})`) {
      throw new UserError(`Another account already uses "${username}" or ${email}.`);
    }
    mustHit(db.exec`UPDATE users SET username = ${username}, email = ${email} WHERE id = ${ctx.link.externalId}`);
    return { info: { Username: username, Email: email } };
  },

  suspend(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE users SET disabled = true WHERE id = ${ctx.link.externalId}`);
  },

  resume(ctx) {
    mustHit(ctx.conn.db.exec`UPDATE users SET disabled = false WHERE id = ${ctx.link.externalId}`);
  },

  delete(ctx) {
    ctx.conn.db.exec`DELETE FROM users WHERE id = ${ctx.link.externalId}`;
  },

  actions: {
    reset_password: {
      label: "Reset password",
      confirm: "Your current password stops working. Continue?",
      run(ctx) {
        const { db } = ctx.conn;
        const password = ctx.crypto.randomPassword();
        mustHit(db.exec`UPDATE users SET password = ${ctx.crypto.bcryptHash(password)} WHERE id = ${ctx.link.externalId}`);
        return { message: "Your password was changed.", secrets: [{ label: "Password", value: password }] };
      },
    },
  },
});
