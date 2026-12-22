import { defineAdapter, UserError } from "bridgerr";

const setActive = (ctx, active) =>
  ctx.conn.db.exec`UPDATE cooks SET active = ${active} WHERE id = ${ctx.link.externalId}`;

export default defineAdapter({
  requires: {
    connections: { db: "sqlite" },
    settings: { hash_cost: { type: "number", default: 10, description: "bcrypt cost of new passwords" } },
  },

  options(user) {
    return { name: user.username.toLowerCase(), email: user.email };
  },

  find(ctx) {
    const cook = ctx.conn.db.queryOne`SELECT id, name, email FROM cooks WHERE name = ${ctx.options.name}`;
    return cook ? { externalId: cook.id, info: { Name: cook.name, Email: cook.email } } : null;
  },

  register(ctx) {
    const { db } = ctx.conn;
    const { name, email } = ctx.options;
    if (db.queryOne`SELECT 1 FROM cooks WHERE name = ${name}`) {
      throw new UserError(`There is already a cook called "${name}". If that is you, ask an administrator to link it.`);
    }
    const password = ctx.crypto.randomPassword();
    const { lastInsertId } = db.exec`
      INSERT INTO cooks (name, email, password)
      VALUES (${name}, ${email}, ${ctx.crypto.bcryptHash(password, ctx.settings.hash_cost)})`;
    return { externalId: lastInsertId, info: { Name: name }, secrets: [{ label: "Password", value: password }] };
  },

  update(ctx) {
    const { name, email } = ctx.options;
    ctx.conn.db.exec`UPDATE cooks SET name = ${name}, email = ${email} WHERE id = ${ctx.link.externalId}`;
    return { info: { Name: name } };
  },

  suspend(ctx) {
    setActive(ctx, false);
  },

  resume(ctx) {
    setActive(ctx, true);
  },

  status(ctx) {
    const cook = ctx.conn.db.queryOne`SELECT name FROM cooks WHERE id = ${ctx.link.externalId}`;
    return cook ? { exists: true, info: { Name: cook.name } } : { exists: false };
  },

  actions: {
    diet: {
      label: "What do you eat?",
      inputs: [
        { name: "diet", label: "Diet", type: "select", default: "everything", options: ["everything", "vegetarian", "vegan"] },
        { name: "allergies", label: "Allergies", type: "textarea", placeholder: "One per line" },
      ],
      run(ctx) {
        ctx.conn.db.exec`UPDATE cooks SET diet = ${ctx.input.diet} WHERE id = ${ctx.link.externalId}`;
        return { message: "The meal plan follows your diet from tomorrow on.", state: { allergies: ctx.input.allergies || "" } };
      },
    },
  },
});
