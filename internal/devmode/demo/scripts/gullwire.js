// The chat server behind this one went down a few days ago.
import { defineAdapter, path, UserError } from "bridgerr";

export default defineAdapter({
  requires: { connections: { api: "http" } },

  options(user) {
    return { nick: user.username.toLowerCase(), email: user.email };
  },

  register(ctx) {
    // This also stops an outage here, before anything is sent that could make a member.
    const { nick } = ctx.options;
    if (ctx.conn.api.get("/members", { query: { nick }, expect: 200 }).json.length > 0) {
      throw new UserError(`Somebody in the chat is already called "${nick}". Ask an administrator to sort it out.`);
    }
    const m = ctx.conn.api.post("/members", { json: ctx.options, expect: [200, 201] }).json;
    return { externalId: m.id, info: { Nick: m.nick }, secrets: [{ label: "Invite code", value: m.invite }] };
  },

  update(ctx) {
    const m = ctx.conn.api.put(path`/members/${ctx.link.externalId}`, { json: ctx.options, expect: 200 }).json;
    return { info: { Nick: m.nick } };
  },

  status(ctx) {
    ctx.conn.api.get(path`/members/${ctx.link.externalId}`, { expect: 200 });
    return { exists: true };
  },
});
