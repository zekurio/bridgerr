import { AccountMissingError, defineAdapter, path, UserError } from "bridgerr";

/**
 * An example to copy and look after yourself, tried with Navidrome 0.65.0. The
 * connection signs in as an administrator, see README.md.
 *
 * Navidrome cannot disable an account, so suspend() replaces the password with
 * one nobody knows. That ends every session too.
 */
export default defineAdapter({
  requires: { connections: { api: "http" } },

  options(user) {
    return { username: user.username.toLowerCase(), email: user.email, name: user.name || user.username };
  },

  find(ctx) {
    const account = findByName(ctx.conn.api, ctx.options.username);
    return account && { externalId: account.id, info: infoOf(account) };
  },

  register(ctx) {
    const { api } = ctx.conn;
    const { username, email, name } = ctx.options;
    // Asking first also means that nothing was created when Navidrome is down.
    if (findByName(api, username)) throw taken(username);
    const password = ctx.crypto.randomPassword();
    const res = api.post("/api/user", {
      json: { userName: username, name, email, password, isAdmin: false },
      expect: [200, 400],
    });
    if (res.status === 400) throw refused(res, username);
    return {
      externalId: res.json.id,
      info: infoOf({ userName: username, email, name }),
      secrets: [{ label: "Password", value: password, description: `Sign in as ${username}. Music apps need it too.` }],
    };
  },

  status(ctx) {
    const account = getUser(ctx.conn.api, ctx.link.externalId);
    return account ? { exists: true, info: infoOf(account) } : { exists: false };
  },

  update(ctx) {
    const { username, email, name } = ctx.options;
    const account = change(ctx, { userName: username, email, name });
    return { info: infoOf(account) };
  },

  suspend(ctx) {
    change(ctx, { password: ctx.crypto.randomPassword({ length: 64 }) });
  },

  resume(ctx) {
    const password = ctx.crypto.randomPassword();
    change(ctx, { password });
    return { message: "Your account works again, with a new password.", secrets: [{ label: "Password", value: password }] };
  },

  delete(ctx) {
    ctx.conn.api.delete(path`/api/user/${ctx.link.externalId}`, { expect: [200, 404] });
  },

  actions: {
    set_password: {
      label: "Change password",
      description: "Choose a password, or leave the field empty to get one.",
      confirm: "You are signed out everywhere, and music apps need the new password. Continue?",
      inputs: [{ name: "password", label: "New password", type: "password", minLength: 10, maxLength: 128 }],
      run(ctx) {
        const chosen = ctx.input.password;
        const password = chosen ?? ctx.crypto.randomPassword();
        change(ctx, { password });
        return { message: "Your password was changed.", secrets: chosen ? [] : [{ label: "Password", value: password }] };
      },
    },
  },
});

/** @param {{ userName: string, email: string, name: string }} account */
function infoOf(account) {
  return { Username: account.userName, Email: account.email, Name: account.name };
}

/**
 * @param {import("bridgerr").HttpConnection} api
 * @param {string} id
 */
function getUser(api, id) {
  const res = api.get(path`/api/user/${id}`, { expect: [200, 404] });
  return res.status === 404 ? null : res.json;
}

/**
 * The filter of the API also finds names that only contain the text.
 * @param {import("bridgerr").HttpConnection} api
 * @param {string} username
 */
function findByName(api, username) {
  const res = api.get("/api/user", { query: { user_name: username }, expect: 200 });
  return res.json.find((/** @type {any} */ u) => u.userName.toLowerCase() === username) ?? null;
}

/**
 * PUT replaces the whole user, so a field that is left out would be emptied.
 * @param {import("bridgerr").Context<any, any, any>} ctx
 * @param {{ userName?: string, email?: string, name?: string, password?: string }} fields
 */
function change(ctx, fields) {
  const { api } = ctx.conn;
  const current = getUser(api, ctx.link.externalId);
  if (!current) throw new AccountMissingError();
  const { libraries, ...user } = current;
  const res = api.put(path`/api/user/${ctx.link.externalId}`, { json: { ...user, ...fields }, expect: [200, 400] });
  if (res.status === 400) throw refused(res, fields.userName);
  return res.json;
}

/**
 * @param {import("bridgerr").HttpResponse} res
 * @param {string | undefined} username
 */
function refused(res, username) {
  if (username && res.json?.errors?.userName === "ra.validation.unique") return taken(username);
  return new Error(`Navidrome refused the user: ${res.body}`);
}

/** @param {string} username */
function taken(username) {
  return new UserError(`The name "${username}" is taken in Navidrome. Ask an administrator to connect the account to you.`);
}
