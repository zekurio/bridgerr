// Every line below has to type-check, and every line after @ts-expect-error
// has to fail: tsc reports an expectation that nothing violates.
import { AccountMissingError, defineAdapter, HttpError, path, SqlError, UserError } from "bridgerr";

/**
 * Hooks and actions share helpers, so a plain Context takes all of them.
 * @param {import("bridgerr").Context} ctx
 */
function touch(ctx) {
  ctx.conn.db.exec`UPDATE users SET seen = now() WHERE id = ${ctx.link.externalId}`;
}

/** @param {import("bridgerr").UpdateContext} ctx */
const renamed = (ctx) => ctx.options.username !== ctx.prevOptions.username;

export default defineAdapter({
  requires: {
    connections: { db: "postgres", either: ["postgres", "sqlite"], api: "http" },
    settings: {
      table: { type: "string", default: "users", description: "Table that holds the accounts" },
      quota: { type: "number" },
      beta: { type: "boolean", optional: true },
      roles: { type: "string[]", default: ["user"] },
      preferences: { type: "object", optional: true },
    },
    keys: ["hmac"],
  },

  options(user, { settings }) {
    // @ts-expect-error user has no such field
    user.mail;
    /** @type {readonly string[]} */ (settings.roles);
    // @ts-expect-error not declared in requires.settings
    settings.tabel;
    return { username: user.username.toLowerCase(), groups: user.groups.length, admin: user.groups.includes("admins") };
  },

  find(ctx) {
    const row = ctx.conn.db.queryOne`SELECT id FROM users WHERE name = ${ctx.options.username}`;
    // @ts-expect-error there may be no such account
    row.id;
    return row && { externalId: row.id, info: { Username: row.name } };
  },

  register(ctx) {
    const { db, either, api } = ctx.conn;
    /** @type {string} */ (ctx.options.username);
    /** @type {number} */ (ctx.options.groups);
    /** @type {boolean} */ (ctx.options.admin);
    // @ts-expect-error options(user) does not return an email
    ctx.options.email;
    // @ts-expect-error the data in ctx is frozen
    ctx.options.username = "x";

    /** @type {string} */ (ctx.settings.table);
    ctx.settings.quota.toFixed();
    ctx.settings.roles.map((role) => role.toUpperCase());
    ctx.settings.preferences?.theme;
    // @ts-expect-error an optional setting may be missing
    ctx.settings.beta.valueOf();
    // @ts-expect-error not declared in requires.settings
    ctx.settings.tabel;
    // @ts-expect-error replaced by ctx.settings
    ctx.service.settings;

    /** @type {"postgres"} */ (db.type);
    /** @type {"postgres" | "sqlite"} */ (either.type);
    /** @type {"http"} */ (api.type);
    either.query`SELECT 1`;
    // @ts-expect-error not declared in requires.connections
    ctx.conn.main;
    // @ts-expect-error a database has no get()
    db.get("/users");
    // @ts-expect-error an API has no exec()
    api.exec`DELETE FROM users`;

    db.exec("INSERT INTO users (name, at, data) VALUES ($1, $2, $3)", ["ada", new Date(), { a: [1, null] }]);
    db.exec`INSERT INTO users VALUES (${"ada"}, ${null}, ${1n}, ${new Uint8Array(2)}, ${[1, 2]})`;
    // @ts-expect-error undefined is a mistake, not NULL
    db.exec`INSERT INTO users VALUES (${undefined})`;
    // @ts-expect-error parameters go into an array
    db.exec("DELETE FROM users WHERE id = $1", 5);
    // @ts-expect-error a key cannot be stored
    db.exec`INSERT INTO users VALUES (${() => 1})`;
    /** @type {number} */ (db.tx((tx) => tx.exec`DELETE FROM users`.rowsAffected));
    // @ts-expect-error a transaction cannot be nested
    db.tx((tx) => tx.tx(() => {}));

    const res = api.post(path`/users/${5}`, { json: { a: 1 }, query: { a: undefined, b: [1, 2] }, expect: [200, 201] });
    res.json.id.anything;
    // @ts-expect-error replaced by expect
    api.get("/users", { throwOnError: true });
    // @ts-expect-error path refuses missing values
    path`/users/${undefined}`;

    /** @type {string} */ (ctx.crypto.hmac("sha256", ctx.keys.hmac, "data"));
    /** @type {Uint8Array} */ (ctx.crypto.hmac("sha512", "key", "data", "bytes"));
    /** @type {Uint8Array} */ (ctx.crypto.pbkdf2("a", "b", { iterations: 1000, encoding: "bytes" }));
    /** @type {string} */ (ctx.crypto.scrypt("a", "b"));
    /** @type {string} */ (ctx.crypto.base64.encode(ctx.crypto.hex.decode("00")));
    // @ts-expect-error a key that requires.keys does not list may be missing
    ctx.crypto.hmac("sha256", ctx.keys.other, "data");
    // @ts-expect-error unknown hash
    ctx.crypto.hmac("sha3", "key", "data");
    // @ts-expect-error iterations have no default
    ctx.crypto.pbkdf2("a", "b", {});

    // @ts-expect-error only an action has a form
    ctx.input.password;
    // @ts-expect-error only update() has previous options
    ctx.prevOptions.username;

    try {
      api.get("/x", { expect: 200 });
    } catch (e) {
      if (e instanceof HttpError && e.status === 404) throw new UserError("Not there.", { cause: e });
      if (e instanceof SqlError && e.code === "23505") ctx.log.warn(e.constraint);
      throw e;
    }
    return { externalId: res.json.id, info: { Username: "ada", Admin: true }, secrets: [{ label: "Password", value: "x" }] };
  },

  update(ctx) {
    /** @type {string} */ (ctx.prevOptions.username);
    touch(ctx);
    return { state: { renamed: renamed(ctx) } };
  },

  async status(ctx) {
    ctx.log.info("nothing to await, but allowed");
    return { exists: true, info: [{ label: "Username", value: "ada" }] };
  },

  suspend(ctx) {
    touch(ctx);
    if (ctx.conn.db.exec`UPDATE users SET off = true`.rowsAffected === 0) throw new AccountMissingError();
  },

  resume(ctx) {
    try {
      ctx.conn.api.post("/x");
    } catch (e) {
      if (e instanceof HttpError && e.status === 404) throw new AccountMissingError(undefined, { cause: e });
      // @ts-expect-error the message is text
      throw new AccountMissingError(404);
    }
  },

  actions: {
    reset_password: {
      label: "Reset password",
      inputs: [
        { name: "password", label: "New password", type: "password", minLength: 8 },
        { name: "reason", label: "Reason", required: true },
        { name: "length", label: "Length", type: "number", default: 24 },
        { name: "sign_out", label: "Sign out", type: "checkbox" },
        { name: "role", label: "Role", type: "select", required: true, options: ["user", { value: "admin", label: "Administrator" }] },
      ],
      run(ctx) {
        touch(ctx);
        /** @type {string} */ (ctx.options.username);
        /** @type {string} */ (ctx.input.reason);
        /** @type {boolean} */ (ctx.input.sign_out);
        /** @type {"user" | "admin"} */ (ctx.input.role);
        ctx.input.length?.toFixed();
        // @ts-expect-error an empty field is null
        ctx.input.password.length;
        // @ts-expect-error the select has no such option
        if (ctx.input.role === "owner") return;
        // @ts-expect-error not one of the inputs
        ctx.input.passwort;
        return { message: "Done.", secrets: [{ label: "Password", value: ctx.input.password ?? "x" }] };
      },
    },
    ping: {
      label: "Ping",
      run(ctx) {
        touch(ctx);
        // @ts-expect-error this action has no form
        ctx.input.anything;
      },
    },
  },
});

// Without options(user) the defaults apply.
defineAdapter({
  register(ctx) {
    /** @type {string} */ (ctx.options.email);
    // Without requires nothing is known about these, so everything goes.
    ctx.conn.db.query`SELECT 1`[0].id;
    ctx.settings.anything.at.all;
    return { externalId: ctx.options.username };
  },
});

defineAdapter({
  // @ts-expect-error "mysql" is not a connection type
  requires: { connections: { db: "mysql" } },
  register: () => ({ externalId: 1 }),
});

defineAdapter({
  // @ts-expect-error the default has to match the type
  requires: { settings: { quota: { type: "number", default: "5" } } },
  register: () => ({ externalId: 1 }),
});

defineAdapter({
  register: () => ({ externalId: 1 }),
  // @ts-expect-error a misspelled hook
  suspnd() {},
});

defineAdapter({
  register: () => ({ externalId: 1 }),
  actions: {
    a: {
      label: "A",
      // @ts-expect-error a misspelled property
      input: [{ name: "a", label: "A" }],
      run() {},
    },
    // @ts-expect-error a misspelled property of an input
    b: { label: "B", inputs: [{ name: "a", label: "A", minlength: 8 }], run() {} },
  },
});

defineAdapter({
  requires: { connections: { db: "sqlite" } },
  register: () => ({ externalId: 1 }),
  // @ts-expect-error a hook returns what bridgerr knows, not what exec() returns
  suspend: (ctx) => ctx.conn.db.exec`UPDATE users SET off = true`,
});

// @ts-expect-error register is missing
defineAdapter({ suspend() {} });

defineAdapter({
  // @ts-expect-error register has to return an externalId
  register() {
    return { info: { Username: "ada" } };
  },
});

defineAdapter({
  // @ts-expect-error options must not be async
  options: async (user) => ({ username: user.username }),
  register: () => ({ externalId: 1 }),
});
