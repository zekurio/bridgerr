// What defineAdapter infers, exactly: `any` or a wider type would pass every
// assignment in adapter.js, but not this.
import { defineAdapter, type HttpConnection, type Key, type SqlConnection } from "bridgerr";

type Same<A, B> = (<X>() => X extends A ? 1 : 2) extends <X>() => X extends B ? 1 : 2 ? true : false;
declare function is<Want>(): <Got>(value: Got, ...same: Same<Want, Got> extends true ? [] : ["the types differ"]) => void;

defineAdapter({
  requires: {
    connections: { db: "postgres", either: ["postgres", "sqlite"], api: "http" },
    settings: {
      table: { type: "string", default: "users" },
      quota: { type: "number" },
      beta: { type: "boolean", optional: true },
      roles: { type: "string[]", default: [] },
    },
    keys: ["hmac"],
  },
  options: (user) => ({ username: user.username, admin: user.groups.includes("admins"), quota: 5 }),
  register(ctx) {
    is<Readonly<{ username: string; admin: boolean; quota: number }>>()(ctx.options);
    is<string>()(ctx.settings.table);
    is<number>()(ctx.settings.quota);
    is<boolean | undefined>()(ctx.settings.beta);
    is<readonly string[]>()(ctx.settings.roles);
    is<SqlConnection<"postgres">>()(ctx.conn.db);
    is<SqlConnection<"postgres" | "sqlite">>()(ctx.conn.either);
    is<HttpConnection>()(ctx.conn.api);
    is<Key | undefined>()(ctx.keys.other);
    ctx.keys.hmac.$key;
    is<null>()(ctx.input);
    // @ts-expect-error proves that is() can fail
    is<string>()(ctx.settings.quota);
    return { externalId: 1 };
  },
  update(ctx) {
    is<Readonly<{ username: string; admin: boolean; quota: number }>>()(ctx.prevOptions);
  },
  actions: {
    first: { label: "No form", run: (ctx) => is<{}>()(ctx.input) },
    second: {
      label: "Form",
      inputs: [
        { name: "text", label: "x" },
        { name: "needed", label: "x", type: "email", required: true },
        { name: "count", label: "x", type: "number", default: 3 },
        { name: "check", label: "x", type: "checkbox" },
        { name: "pick", label: "x", type: "select", options: ["a", { value: "b" }] },
      ],
      run(ctx) {
        is<string | null>()(ctx.input.text);
        is<string>()(ctx.input.needed);
        is<number | null>()(ctx.input.count);
        is<boolean>()(ctx.input.check);
        is<"a" | "b" | null>()(ctx.input.pick);
        is<string>()(ctx.options.username);
        is<SqlConnection<"postgres">>()(ctx.conn.db);
      },
    },
  },
});
