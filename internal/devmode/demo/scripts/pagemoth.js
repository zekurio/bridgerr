import { defineAdapter, SqlError, UserError } from "bridgerr";

export default defineAdapter({
  requires: { connections: { db: "sqlite" } },

  options(user) {
    return { username: user.username.toLowerCase(), email: user.email };
  },

  find(ctx) {
    if (!ctx.user.emailVerified) return null;
    const r = ctx.conn.db.queryOne`SELECT id, username FROM readers WHERE email = ${ctx.options.email}`;
    return r ? { externalId: r.id, info: { Username: r.username } } : null;
  },

  register(ctx) {
    const { username, email } = ctx.options;
    const password = ctx.crypto.randomPassword({ length: 16, symbols: true });
    let id;
    try {
      id = ctx.conn.db.exec`
        INSERT INTO readers (username, email, password)
        VALUES (${username}, ${email}, ${ctx.crypto.sha256(password)})`.lastInsertId;
    } catch (e) {
      if (e instanceof SqlError && e.code === "SQLITE_CONSTRAINT_UNIQUE") throw new UserError("That username is taken.");
      throw e;
    }
    return {
      externalId: id,
      info: { Username: username, Shelves: "All" },
      secrets: [{ label: "Password", value: password, description: "Type it into the reader app once. It stays signed in." }],
    };
  },

  update(ctx) {
    const { username, email } = ctx.options;
    ctx.conn.db.exec`UPDATE readers SET username = ${username}, email = ${email} WHERE id = ${ctx.link.externalId}`;
    return { info: { Username: username, Shelves: "All" } };
  },

  delete(ctx) {
    ctx.conn.db.exec`DELETE FROM readers WHERE id = ${ctx.link.externalId}`;
  },

  status(ctx) {
    return { exists: !!ctx.conn.db.queryOne`SELECT 1 FROM readers WHERE id = ${ctx.link.externalId}` };
  },

  actions: {
    pair_reader: {
      label: "Pair an e-reader",
      inputs: [
        { name: "device", label: "Which one?", type: "select", required: true, options: ["Living room", "Bedside", "Travel"] },
      ],
      run(ctx) {
        const token = ctx.crypto.randomHex(8).toUpperCase().match(/.{4}/g).join("-");
        ctx.conn.db.exec`
          INSERT INTO sync_tokens (reader_id, device, hash)
          VALUES (${ctx.link.externalId}, ${ctx.input.device}, ${ctx.crypto.sha256(token)})`;
        return {
          message: `${ctx.input.device} can sync now.`,
          secrets: [{ label: "Pairing code", value: token, description: "Enter it on the e-reader under Settings, Sync." }],
        };
      },
    },
  },
});
