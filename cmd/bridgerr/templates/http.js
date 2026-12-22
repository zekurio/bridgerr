import { AccountMissingError, defineAdapter, path, UserError } from "bridgerr";

/**
 * A 404 means that somebody deleted the account in the app.
 * @param {import("bridgerr").HttpResponse} res
 */
function mustExist(res) {
  if (res.status === 404) throw new AccountMissingError();
}

export default defineAdapter({
  requires: { connections: { api: "http" } },

  options(user) {
    return { username: user.username.toLowerCase(), email: user.email };
  },

  find(ctx) {
    const { api } = ctx.conn;
    const [account] = api.get("/users", { query: { username: ctx.options.username }, expect: 200 }).json;
    return account && { externalId: account.id, info: { Username: account.username, Email: account.email } };
  },

  register(ctx) {
    const { api } = ctx.conn;
    const { username, email } = ctx.options;
    const taken = new UserError("An account with your username or email already exists. Ask an administrator to link it.");
    // Ask first. If the app is down, this fails before anything could create an account, and the user can try again.
    if (api.get("/users", { query: { username }, expect: 200 }).json.length > 0) throw taken;
    const password = ctx.crypto.randomPassword();
    const res = api.post("/users", { json: { username, email, password }, expect: [201, 409] });
    if (res.status === 409) throw taken;
    return {
      externalId: res.json.id,
      info: { Username: username, Email: email },
      secrets: [{ label: "Password", value: password, description: `Sign in as ${username}.` }],
    };
  },

  status(ctx) {
    const res = ctx.conn.api.get(path`/users/${ctx.link.externalId}`, { expect: [200, 404] });
    if (res.status === 404) return { exists: false };
    return { exists: true, info: { Username: res.json.username, Email: res.json.email } };
  },

  update(ctx) {
    const { username, email } = ctx.options;
    const res = ctx.conn.api.patch(path`/users/${ctx.link.externalId}`, { json: { username, email }, expect: [200, 404, 409] });
    mustExist(res);
    if (res.status === 409) throw new UserError(`Another account already uses "${username}" or ${email}.`);
    return { info: { Username: username, Email: email } };
  },

  suspend(ctx) {
    mustExist(ctx.conn.api.patch(path`/users/${ctx.link.externalId}`, { json: { disabled: true }, expect: [200, 404] }));
  },

  resume(ctx) {
    mustExist(ctx.conn.api.patch(path`/users/${ctx.link.externalId}`, { json: { disabled: false }, expect: [200, 404] }));
  },

  delete(ctx) {
    ctx.conn.api.delete(path`/users/${ctx.link.externalId}`, { expect: [204, 404] });
  },

  actions: {
    reset_password: {
      label: "Reset password",
      confirm: "Your current password stops working. Continue?",
      run(ctx) {
        const password = ctx.crypto.randomPassword();
        mustExist(ctx.conn.api.patch(path`/users/${ctx.link.externalId}`, { json: { password }, expect: [200, 404] }));
        return { message: "Your password was changed.", secrets: [{ label: "Password", value: password }] };
      },
    },
  },
});
