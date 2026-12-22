// Lanternbox keeps its members in SQLite. This adapter has every hook and an
// action for every kind of input.
import { defineAdapter, SqlError, UserError } from "bridgerr";

const hash = (ctx, password) => ctx.crypto.bcryptHash(password, ctx.settings.hash_cost);

const card = (ctx, id) => {
  const m = ctx.conn.db.queryOne`SELECT login, quality, daily_limit FROM members WHERE id = ${id}`;
  return { Login: m.login, Quality: m.quality, "Daily limit": m.daily_limit ? `${m.daily_limit} h` : "none" };
};

const loginTaken = (login) =>
  new UserError(`Lanternbox already has an account called "${login}". Ask an administrator to link it to you.`);

export default defineAdapter({
  requires: {
    connections: { db: "sqlite" },
    settings: { hash_cost: { type: "number", default: 10, description: "bcrypt cost of new passwords" } },
  },

  options(user) {
    return { login: user.username.toLowerCase(), email: user.email, name: user.name };
  },

  find(ctx) {
    const { login } = ctx.options;
    const email = ctx.user.emailVerified ? ctx.options.email : null; // null equals nothing in SQL
    const m = ctx.conn.db.queryOne`
      SELECT id, login, email FROM members
      WHERE email = ${email} OR login = ${login} ORDER BY email = ${email} DESC LIMIT 1`;
    return m && { externalId: m.id, info: { Login: m.login, Email: m.email } };
  },

  register(ctx) {
    const { db } = ctx.conn;
    const { login, email, name } = ctx.options;
    if (db.queryOne`SELECT 1 FROM members WHERE login = ${login}`) throw loginTaken(login);
    const password = ctx.crypto.randomPassword({ length: 20 });
    const { lastInsertId } = db.exec`
      INSERT INTO members (login, email, display_name, password_hash)
      VALUES (${login}, ${email}, ${name}, ${hash(ctx, password)})`;
    ctx.log.info("created member", lastInsertId);
    return {
      externalId: lastInsertId,
      info: card(ctx, lastInsertId),
      secrets: [
        { label: "Login", value: login },
        { label: "Password", value: password, description: "For the website and the TV app. You can change it later." },
      ],
    };
  },

  update(ctx) {
    const { login, email, name } = ctx.options;
    try {
      ctx.conn.db.exec`
        UPDATE members SET login = ${login}, email = ${email}, display_name = ${name}
        WHERE id = ${ctx.link.externalId}`;
    } catch (e) {
      if (e instanceof SqlError && e.code === "SQLITE_CONSTRAINT_UNIQUE") throw loginTaken(login);
      throw e;
    }
    return { info: card(ctx, ctx.link.externalId) };
  },

  suspend(ctx) {
    ctx.conn.db.tx((tx) => {
      tx.exec`UPDATE members SET enabled = 0 WHERE id = ${ctx.link.externalId}`;
      const { rowsAffected } = tx.exec`DELETE FROM devices WHERE member_id = ${ctx.link.externalId}`;
      ctx.log.info(`signed out ${rowsAffected} device(s)`);
    });
  },

  resume(ctx) {
    ctx.conn.db.exec`UPDATE members SET enabled = 1 WHERE id = ${ctx.link.externalId}`;
  },

  delete(ctx) {
    ctx.conn.db.exec`DELETE FROM members WHERE id = ${ctx.link.externalId}`;
  },

  status(ctx) {
    const m = ctx.conn.db.queryOne`SELECT id FROM members WHERE id = ${ctx.link.externalId}`;
    return m ? { exists: true, info: card(ctx, m.id) } : { exists: false };
  },

  actions: {
    set_password: {
      label: "Change password",
      description: "Pick a password, or leave the field empty to get a random one.",
      inputs: [
        { name: "password", label: "New password", type: "password", minLength: 10, maxLength: 72,
          description: "At least 10 characters. It must not contain your login." },
      ],
      run(ctx) {
        const chosen = ctx.input.password;
        if (chosen && chosen.toLowerCase().includes(ctx.options.login)) {
          throw new UserError("The password must not contain your login. Pick another one.");
        }
        const password = chosen || ctx.crypto.randomPassword({ length: 20 });
        ctx.conn.db.exec`UPDATE members SET password_hash = ${hash(ctx, password)} WHERE id = ${ctx.link.externalId}`;
        return {
          message: "Password changed.",
          secrets: chosen ? [] : [{ label: "Password", value: password, description: "Your devices stay signed in." }],
        };
      },
    },
    edit_profile: {
      label: "Edit profile",
      description: "How you show up in Lanternbox and how it plays.",
      inputs: [
        { name: "display_name", label: "Display name", type: "text", required: true, minLength: 2, maxLength: 40, placeholder: "What the others see" },
        { name: "contact", label: "Newsletter address", type: "email", description: "New arrivals, once a week." },
        { name: "quality", label: "Picture quality", type: "select", default: "auto", options: [
          { value: "auto", label: "Automatic" }, { value: "sd", label: "Save data" }, { value: "uhd", label: "Best available" },
        ] },
        { name: "daily_limit", label: "Daily limit in hours", type: "number", min: 0, max: 24, default: 0, description: "0 means no limit." },
        { name: "pin", label: "Profile PIN", type: "password", pattern: "[0-9]{4}", placeholder: "Four digits" },
        { name: "about", label: "About you", type: "textarea", maxLength: 280 },
        { name: "autoplay", label: "Play the next episode by itself", type: "checkbox", default: true },
      ],
      run(ctx) {
        const i = ctx.input;
        ctx.conn.db.exec`
          UPDATE members SET display_name = ${i.display_name}, quality = ${i.quality}, daily_limit = ${i.daily_limit ?? 0},
            pin = coalesce(${i.pin || null}, pin), about = ${i.about ?? ""}, autoplay = ${i.autoplay}
          WHERE id = ${ctx.link.externalId}`;
        return { message: "Profile saved.", info: card(ctx, ctx.link.externalId) };
      },
    },
    sign_out: {
      label: "Sign out all devices",
      confirm: "Every TV, phone and browser has to sign in again. Continue?",
      run(ctx) {
        const { rowsAffected } = ctx.conn.db.exec`DELETE FROM devices WHERE member_id = ${ctx.link.externalId}`;
        return { message: rowsAffected === 1 ? "Signed out one device." : `Signed out ${rowsAffected} devices.` };
      },
    },
    erase_history: {
      label: "Erase watch history",
      description: "Removes everything you watched, including where you stopped.",
      confirm: "This erases your whole watch history. It cannot be undone.",
      dangerous: true,
      run(ctx) {
        const { rowsAffected } = ctx.conn.db.exec`DELETE FROM history WHERE member_id = ${ctx.link.externalId}`;
        ctx.log.warn(`erased ${rowsAffected} history entries`);
        return { message: "Your watch history is empty now." };
      },
    },
  },
});
