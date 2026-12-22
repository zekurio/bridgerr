// Thistlenote has no way to change an account, so there is no update():
// a changed name or address is flagged for an administrator.
import { defineAdapter } from "bridgerr";

const lock = (ctx, locked) =>
  ctx.conn.db.exec`UPDATE people SET locked = ${locked} WHERE login = ${ctx.link.externalId}`;

export default defineAdapter({
  requires: { connections: { db: "sqlite" } },

  options(user) {
    return { login: user.username.toLowerCase(), email: user.email };
  },

  register(ctx) {
    const { login, email } = ctx.options;
    const token = ctx.crypto.randomBase64Url(24);
    ctx.conn.db.exec`INSERT INTO people (login, email, token) VALUES (${login}, ${email}, ${ctx.crypto.sha256(token)})`;
    return {
      externalId: login,
      info: { Login: login },
      secrets: [{ label: "Access token", value: token, description: "Paste it into the app once. It replaces a password." }],
    };
  },

  suspend(ctx) {
    lock(ctx, true);
  },

  resume(ctx) {
    lock(ctx, false);
  },

  actions: {
    new_token: {
      label: "New access token",
      confirm: "Apps that use the old token stop syncing. Continue?",
      run(ctx) {
        const token = ctx.crypto.randomBase64Url(24);
        ctx.conn.db.exec`UPDATE people SET token = ${ctx.crypto.sha256(token)} WHERE login = ${ctx.link.externalId}`;
        return { message: "The old token no longer works.", secrets: [{ label: "Access token", value: token }] };
      },
    },
  },
});
