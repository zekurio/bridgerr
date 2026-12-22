// The named-export style. Without defineAdapter there is nothing to infer
// from, so types come from JSDoc and are loose.

/** @param {import("bridgerr").User} user */
export function options(user) {
  return { username: user.username };
}

/**
 * @param {import("bridgerr").Context} ctx
 * @returns {import("bridgerr").RegisterResult}
 */
export function register(ctx) {
  ctx.conn.db.exec("SELECT 1");
  if (ctx.settings.closed) throw new UserError("Registration is closed.");
  // @ts-expect-error no such property
  ctx.connection;
  return { externalId: ctx.options.username };
}

/** @type {import("bridgerr").Adapter["actions"]} */
export const actions = {
  ping: { label: "Ping", run: (ctx) => ({ message: ctx.input.text }) },
};
