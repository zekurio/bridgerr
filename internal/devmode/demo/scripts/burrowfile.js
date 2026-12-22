// Burrowfile has an HTTP API. The token it needs is added by bridgerr: this
// script never sees it.
import { defineAdapter, UserError, path } from "bridgerr";

const account = (ctx) => path`/users/${ctx.link.externalId}`;

const info = (user) => ({ Login: user.login, Quota: `${user.quota_gb} GB`, Used: `${user.used_gb} GB` });

export default defineAdapter({
  requires: {
    connections: { api: "http" },
    settings: { quota_gb: { type: "number", default: 50, description: "Space a new account gets" } },
  },

  options(user) {
    return { login: user.username.toLowerCase(), email: user.email };
  },

  find(ctx) {
    if (!ctx.user.emailVerified) return null;
    const [user] = ctx.conn.api.get("/users", { query: { email: ctx.options.email }, expect: 200 }).json;
    return user ? { externalId: user.id, info: info(user) } : null;
  },

  register(ctx) {
    const res = ctx.conn.api.post("/users", {
      json: { ...ctx.options, quota_gb: ctx.settings.quota_gb },
      expect: [201, 409],
    });
    if (res.status === 409) throw new UserError("Burrowfile already has an account with that name.");
    const user = res.json;
    return {
      externalId: user.id,
      info: info(user),
      secrets: [
        { label: "Password", value: user.password, description: "For the website and the desktop app." },
        { label: "Recovery code", value: user.recovery_code, description: "Keep it offline. It is the only way back in if you lose the password." },
      ],
    };
  },

  update(ctx) {
    const res = ctx.conn.api.patch(account(ctx), { json: ctx.options, expect: [200, 409] });
    if (res.status === 409) throw new UserError(`The name "${ctx.options.login}" is taken in Burrowfile.`);
    return { info: info(res.json) };
  },

  suspend(ctx) {
    ctx.conn.api.post(`${account(ctx)}/suspend`, { expect: 200 });
  },

  resume(ctx) {
    ctx.conn.api.post(`${account(ctx)}/resume`, { expect: 200 });
  },

  delete(ctx) {
    ctx.conn.api.delete(account(ctx), { expect: [200, 404] });
  },

  status(ctx) {
    const res = ctx.conn.api.get(account(ctx), { expect: [200, 404] });
    return res.status === 404 ? { exists: false } : { exists: true, info: info(res.json) };
  },

  actions: {
    reset_password: {
      label: "Reset password",
      confirm: "Your current password stops working at once. Continue?",
      run(ctx) {
        const { password } = ctx.conn.api.post(`${account(ctx)}/password`, { expect: 200 }).json;
        return { message: "Password reset.", secrets: [{ label: "Password", value: password }] };
      },
    },
    add_device: {
      label: "Add a device",
      description: "Creates a sync profile for one computer or phone.",
      inputs: [
        { name: "name", label: "Device name", type: "text", required: true, maxLength: 30, placeholder: "Kitchen tablet" },
        { name: "system", label: "System", type: "select", options: ["Linux", "macOS", "Windows", "Phone"], default: "Linux" },
      ],
      run(ctx) {
        const { profile } = ctx.conn.api.post(`${account(ctx)}/devices`, { json: ctx.input, expect: 200 }).json;
        return {
          message: `${ctx.input.name} is ready to sync.`,
          secrets: [{ label: "Sync profile", value: profile, description: "Save it as burrow.conf and import it in the app." }],
        };
      },
    },
    empty_trash: {
      label: "Empty the trash",
      confirm: "Deleted files are gone for good after this.",
      dangerous: true,
      run(ctx) {
        const { freed_gb } = ctx.conn.api.delete(`${account(ctx)}/trash`, { expect: 200 }).json;
        return { message: `Freed ${freed_gb} GB.` };
      },
    },
  },
});
