import { defineAdapter } from "bridgerr";

const pause = (ctx, paused) =>
  ctx.conn.db.exec`UPDATE listeners SET paused = ${paused} WHERE subject = ${ctx.link.externalId}`;

export default defineAdapter({
  requires: { connections: { db: "sqlite" } },

  options(user) {
    return { handle: user.username.toLowerCase() };
  },

  register(ctx) {
    const { handle } = ctx.options;
    const password = ctx.crypto.randomPassword({ length: 14 });
    ctx.conn.db.exec`
      INSERT INTO listeners (handle, subject, password)
      VALUES (${handle}, ${ctx.user.sub}, ${ctx.crypto.sha256(password)})`;
    return { externalId: ctx.user.sub, info: { Handle: handle }, secrets: [{ label: "Password", value: password }] };
  },

  update(ctx) {
    const { handle } = ctx.options;
    ctx.conn.db.exec`UPDATE listeners SET handle = ${handle} WHERE subject = ${ctx.link.externalId}`;
    return { info: { Handle: handle } };
  },

  suspend(ctx) {
    pause(ctx, true);
  },

  resume(ctx) {
    pause(ctx, false);
  },

  delete(ctx) {
    ctx.conn.db.exec`DELETE FROM listeners WHERE subject = ${ctx.link.externalId}`;
  },

  actions: {
    start_station: {
      label: "Start a station",
      inputs: [
        { name: "title", label: "Title", required: true, maxLength: 60 },
        { name: "mood", label: "Mood", type: "select", options: ["calm", "loud", "rainy"], default: "calm" },
      ],
      run(ctx) {
        const { title, mood } = ctx.input;
        ctx.conn.db.exec`INSERT INTO stations (handle, title, mood) VALUES (${ctx.options.handle}, ${title}, ${mood})`;
        return { message: `"${title}" is on air.` };
      },
    },
  },
});
