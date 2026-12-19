// Test adapter for a Postgres-backed app with an `accounts` table.
export function options(user) {
  return { username: user.username.toLowerCase(), email: user.email };
}

export function register(ctx) {
  ctx.conn.db.exec("INSERT INTO accounts (name, email) VALUES ($1, $2)", [ctx.options.username, ctx.options.email]);
  return { externalId: ctx.options.username, info: { Username: ctx.options.username } };
}

export function suspend(ctx) {
  ctx.conn.db.exec("UPDATE accounts SET disabled = true WHERE name = $1", [ctx.link.externalId]);
}

export function resume(ctx) {
  ctx.conn.db.exec("UPDATE accounts SET disabled = false WHERE name = $1", [ctx.link.externalId]);
}

export function status(ctx) {
  return { exists: !!ctx.conn.db.queryOne("SELECT name FROM accounts WHERE name = $1", [ctx.link.externalId]) };
}
