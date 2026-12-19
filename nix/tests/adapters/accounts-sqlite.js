// Test adapter for a SQLite-backed app with an `accounts` table.
export function options(user) {
  return { username: user.username.toLowerCase(), email: user.email };
}

export function register(ctx) {
  const password = ctx.crypto.randomPassword({ length: 20 });
  const hash = ctx.crypto.bcryptHash(password, 10);
  try {
    ctx.conn.db.exec("INSERT INTO accounts (name, email, password) VALUES (?, ?, ?)", [ctx.options.username, ctx.options.email, hash]);
  } catch (e) {
    if (e.code === "SQLITE_CONSTRAINT_PRIMARYKEY") throw new UserError("That username is already taken in Demo App.");
    throw e;
  }
  ctx.log.info("created " + ctx.options.username);
  return {
    externalId: ctx.options.username,
    info: { Username: ctx.options.username },
    secrets: [{ label: "Password", value: password }],
  };
}

export function update(ctx) {
  ctx.conn.db.exec("UPDATE accounts SET name = ?, email = ? WHERE name = ?", [ctx.options.username, ctx.options.email, ctx.link.externalId]);
  return { externalId: ctx.options.username, info: { Username: ctx.options.username } };
}

export function suspend(ctx) {
  ctx.conn.db.exec("UPDATE accounts SET disabled = 1 WHERE name = ?", [ctx.link.externalId]);
}

export function resume(ctx) {
  ctx.conn.db.exec("UPDATE accounts SET disabled = 0 WHERE name = ?", [ctx.link.externalId]);
}

function remove(ctx) {
  ctx.conn.db.exec("DELETE FROM accounts WHERE name = ?", [ctx.link.externalId]);
}
export { remove as delete };

export function status(ctx) {
  const row = ctx.conn.db.queryOne("SELECT name, disabled FROM accounts WHERE name = ?", [ctx.link.externalId]);
  // The service's signing key: usable through the handle, never readable.
  return { exists: !!row, info: { Tag: ctx.crypto.hmacSha256(ctx.keys.signing, ctx.link.externalId).slice(0, 8) } };
}

export const actions = {
  reset_password: {
    label: "Reset password",
    confirm: "Generate a new password?",
    run(ctx) {
      const password = ctx.crypto.randomPassword({ length: 20 });
      ctx.conn.db.exec("UPDATE accounts SET password = ? WHERE name = ?", [ctx.crypto.bcryptHash(password, 10), ctx.link.externalId]);
      return { message: "Password reset.", secrets: [{ label: "Password", value: password }] };
    },
  },
};
