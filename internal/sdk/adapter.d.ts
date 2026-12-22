declare module "bridgerr" {
  /*
   * Types for bridgerr adapters. `bridgerr sdk > bridgerr.d.ts` prints the copy
   * that matches your binary. Keep it next to your scripts, together with a
   * jsconfig.json that has "checkJs": true, and your editor checks plain
   * JavaScript against it. `bridgerr new` writes both.
   *
   * An adapter is one ES module. It runs in a sandbox without files,
   * environment variables, network or timers: `ctx` is all it can reach.
   * Nothing survives a hook except what it returns. docs/adapters.md is the
   * guide to go with this file.
   */

  // -------------------------------------------------------------------------
  // the adapter
  // -------------------------------------------------------------------------

  /**
   * Describes an adapter. It returns its argument unchanged: what it adds is
   * types. `ctx.conn`, `ctx.settings`, `ctx.keys`, `ctx.options` and each
   * action's `ctx.input` follow from what you write here.
   *
   * Write `requires` and `options` before the hooks. TypeScript reads an object
   * from top to bottom, and a hook only knows what stands above it.
   *
   *     import { defineAdapter } from "bridgerr";
   *
   *     export default defineAdapter({
   *       requires: { connections: { db: "sqlite" } },
   *       options(user) { return { username: user.username.toLowerCase() }; },
   *       register(ctx) {
   *         ctx.conn.db.exec`INSERT INTO users (name) VALUES (${ctx.options.username})`;
   *         return { externalId: ctx.options.username };
   *       },
   *     });
   */
  export function defineAdapter<
    const R extends Requires = {},
    O extends Options = DefaultOptions,
    const A = {},
  >(adapter: Adapter<R, O, A>): Adapter<R, O, A>;

  /** What an adapter exports: named, on the default object, or both. */
  export interface Adapter<R = any, O = any, A = any> {
    /** What the service's YAML has to provide. bridgerr checks it when it loads the adapter. */
    requires?: R;

    /**
     * Maps the user to the account the app should have. Sees nothing but the
     * user and the service's settings, and must return the same for the same
     * input: bridgerr remembers the result, and runs `update` when it changes.
     * Without it the options are `{ username, email, name }`.
     *
     *     options(user, { settings }) {
     *       return { username: user.username, admin: user.groups.includes(settings.admin_group) };
     *     }
     */
    options?(user: User, service: { readonly settings: SettingsOf<R> }): O;

    /**
     * Finds an account the user already has in the app, so that an
     * administrator can link it. Return null when there is none. It only looks:
     * `exec` throws, also inside `tx`. An HTTP request goes out whatever its
     * method is, so stay with GET.
     */
    find?(ctx: Context<R, O, null>): MaybePromise<FindResult | null | undefined | void>;

    /**
     * Creates the account. Refuse a name that is taken with a UserError: an
     * account that already exists may belong to somebody else.
     */
    register(ctx: Context<R, O, null>): MaybePromise<RegisterResult>;

    /** Applies changed options. Without it bridgerr flags the account as out of sync. */
    update?(ctx: UpdateContext<R, O>): MaybePromise<UpdateResult | undefined | void>;

    /** Blocks sign-in and keeps the data. Needed for `on_revoke: suspend` and, unless `delete_after` is 0, for `on_revoke: delete`. */
    suspend?(ctx: Context<R, O, null>): MaybePromise<UpdateResult | undefined | void>;

    /** Undoes `suspend`. Return new `secrets` if suspending destroyed the old ones. */
    resume?(ctx: Context<R, O, null>): MaybePromise<ActionResult | undefined | void>;

    /** Removes the account. Needed for `on_revoke: delete`. */
    delete?(ctx: Context<R, O, null>): MaybePromise<void>;

    /** Looks whether the account still exists. Runs on "Check now" and before an administrator connects an account. */
    status?(ctx: Context<R, O, null>): MaybePromise<StatusResult>;

    /** Buttons in the portal, by id (`[a-z0-9][a-z0-9_-]*`). */
    actions?: { [K in keyof A]: Action<R, O, A[K]> };
  }

  type MaybePromise<T> = T | Promise<T>;

  // -------------------------------------------------------------------------
  // requires
  // -------------------------------------------------------------------------

  export type ConnectionType = "postgres" | "sqlite" | "http";

  export interface Requires {
    /** Connections by the name the adapter uses, `ctx.conn.<name>`. An array lists the types it accepts. */
    readonly connections?: { readonly [name: string]: ConnectionType | readonly ConnectionType[] };
    /** The `settings:` it knows. One without `default` or `optional` has to be in the YAML. */
    readonly settings?: { readonly [name: string]: Setting };
    /** The `keys:` it cannot work without. Leave out a key that is optional. */
    readonly keys?: readonly string[];
  }

  export type Setting =
    | SettingOf<"string", string>
    | SettingOf<"number", number>
    | SettingOf<"boolean", boolean>
    | SettingOf<"string[]", readonly string[]>
    | SettingOf<"object", { readonly [key: string]: unknown }>;

  interface SettingOf<Name extends string, Value> {
    readonly type: Name;
    readonly default?: Value;
    readonly optional?: boolean;
    /** What it is for. `bridgerr validate` prints it when the setting is missing. */
    readonly description?: string;
  }

  interface SettingValues {
    string: string;
    number: number;
    boolean: boolean;
    "string[]": readonly string[];
    object: { readonly [key: string]: any };
  }

  type SettingValue<S> = S extends { readonly type: infer T extends keyof SettingValues }
    ? S extends { readonly default: {} }
      ? SettingValues[T]
      : S extends { readonly optional: true }
        ? SettingValues[T] | undefined
        : SettingValues[T]
    : never;

  // `any` stands for an adapter typed without defineAdapter: nothing is known.
  type IsAny<T> = 0 extends 1 & T ? true : false;
  type Unknown = { readonly [name: string]: any };

  type SettingsOf<R> = IsAny<R> extends true ? Unknown : R extends { readonly settings: infer S }
    ? { readonly [K in keyof S]: SettingValue<S[K]> }
    : Unknown;

  type ConnectionOf<T> = [T] extends ["http"]
    ? HttpConnection
    : [T] extends ["postgres" | "sqlite"]
      ? SqlConnection<T>
      : HttpConnection | SqlConnection;

  type ConnectionsOf<R> = IsAny<R> extends true ? Unknown : R extends { readonly connections: infer C }
    ? { readonly [K in keyof C]: ConnectionOf<C[K] extends readonly (infer T)[] ? T : C[K]> }
    : Unknown;

  type KeysOf<R> = { readonly [name: string]: Key | undefined } & (R extends { readonly keys: readonly (infer K extends string)[] }
    ? { readonly [name in K]: Key }
    : {});

  // -------------------------------------------------------------------------
  // ctx
  // -------------------------------------------------------------------------

  /**
   * What every hook gets. The data in it is frozen. In a helper that hooks and
   * actions share, `@param {import("bridgerr").Context} ctx` accepts them all.
   */
  export interface Context<R = any, O = any, Input = any> {
    readonly user: User;
    /** What `options(user)` returned. */
    readonly options: Readonly<O>;
    /** `update` only: the options applied last. */
    readonly prevOptions: Readonly<O> | null;
    /** In an action the submitted form, checked against its `inputs`. Otherwise null. */
    readonly input: Input;
    readonly link: Link;
    /** The service's `settings:`, with the defaults from `requires`. Never for secrets. */
    readonly settings: SettingsOf<R>;
    readonly service: ServiceInfo;
    /** The hook that runs: `register`, `update`, …, or `action:<id>`. */
    readonly event: string;
    /** The service's connections. bridgerr keeps their addresses and credentials to itself. */
    readonly conn: ConnectionsOf<R>;
    /** The service's `keys:`. Handles to sign with, not the keys themselves. */
    readonly keys: KeysOf<R>;
    readonly crypto: Crypto;
    /** Writes to the audit log entry of this run, without generated secrets. */
    readonly log: Log;
  }

  export interface UpdateContext<R = any, O = any> extends Context<R, O, null> {
    readonly prevOptions: Readonly<O>;
  }

  /** The person as the identity provider knows them. */
  export interface User {
    /** Never changes, unlike the username and email. */
    readonly sub: string;
    readonly username: string;
    readonly email: string;
    /**
     * False when the identity provider does not vouch for the address. Then
     * anybody could have entered it: do not find or admit a person by it.
     */
    readonly emailVerified: boolean;
    /** Display name. */
    readonly name: string;
    readonly groups: readonly string[];
    /** False once the identity provider disabled or deleted the user. */
    readonly active: boolean;
    /** The claims of the last sign-in and the last SCIM push. */
    readonly claims: { readonly [name: string]: any };
  }

  /** What `options(user)` may return: a flat or nested object of JSON values. No secrets. */
  export type Options = { [key: string]: Json | undefined };

  type DefaultOptions = { username: string; email: string; name: string };

  export type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json | undefined };

  /** The user's account in the app. */
  export interface Link {
    /** The app's id for it. Empty before `register`. */
    readonly externalId: string;
    /** What the hooks returned as `state`. */
    readonly state: { readonly [key: string]: any };
    readonly status: "unlinked" | "active" | "suspended" | "out_of_sync" | "error";
  }

  export interface ServiceInfo {
    readonly id: string;
    readonly name: string;
    /** The app's address from the YAML, or "". */
    readonly url: string;
  }

  export interface Log {
    info(...values: unknown[]): void;
    warn(...values: unknown[]): void;
  }

  // -------------------------------------------------------------------------
  // what hooks return
  // -------------------------------------------------------------------------

  /**
   * Facts about the account, shown in the portal in this order. Put the name
   * the person knows themselves by in the app first: the portal shows its value
   * next to the status, as in "Connected as ada". A label that is a whole
   * number moves to the front, as in any JavaScript object. Use the list form
   * if you need one.
   */
  export type Info =
    | { readonly [label: string]: string | number | boolean | null | undefined }
    | readonly { readonly label: string; readonly value: string | number | boolean | null }[];

  /** Data for later hooks, as `ctx.link.state`. bridgerr stores it, so no secrets. */
  export type State = { readonly [key: string]: Json | undefined };

  /** Shown to the user once and never stored. */
  export interface Secret {
    readonly label: string;
    readonly value: string;
    /** A hint below the value. */
    readonly description?: string;
  }

  export interface FindResult {
    readonly externalId: string | number;
    readonly state?: State;
    readonly info?: Info;
  }

  export interface RegisterResult {
    /** The app's id for the account. It should survive a rename, if the app has such an id. */
    readonly externalId: string | number;
    readonly state?: State;
    readonly info?: Info;
    readonly secrets?: readonly Secret[];
  }

  export interface UpdateResult {
    /** Only if the app's id changed. */
    readonly externalId?: string | number;
    /** Merged into the stored state. null removes nothing, it is a value. */
    readonly state?: State;
    /** Replaces the stored info. */
    readonly info?: Info;
  }

  export interface ActionResult extends UpdateResult {
    /** One sentence for the user. */
    readonly message?: string;
    readonly secrets?: readonly Secret[];
  }

  export interface StatusResult {
    /** False when the account is gone. */
    readonly exists: boolean;
    readonly info?: Info;
  }

  // -------------------------------------------------------------------------
  // actions
  // -------------------------------------------------------------------------

  export interface Action<R = any, O = any, I = any> {
    /** The button. */
    label: string;
    description?: string;
    /** Asked before the action runs. */
    confirm?: string;
    /** Marks a button that destroys something. */
    dangerous?: boolean;
    /** A form to fill in first. The values are in `ctx.input`. */
    inputs?: I & readonly ActionInput[];
    run(ctx: Context<R, O, InputOf<I>>): MaybePromise<ActionResult | undefined | void>;
  }

  export interface ActionInput {
    /** The key in `ctx.input`. */
    readonly name: string;
    readonly label: string;
    /** "text" when left out. */
    readonly type?: "text" | "password" | "email" | "number" | "textarea" | "select" | "checkbox";
    readonly description?: string;
    readonly placeholder?: string;
    readonly required?: boolean;
    readonly default?: string | number | boolean;
    /** For "select". */
    readonly options?: readonly (string | { readonly value: string; readonly label?: string })[];
    /** Characters, for text. */
    readonly minLength?: number;
    readonly maxLength?: number;
    /** A regular expression (RE2) the whole text has to match. */
    readonly pattern?: string;
    /** For "number". */
    readonly min?: number;
    readonly max?: number;
  }

  type ChoiceOf<O> = O extends readonly (infer C)[] ? (C extends { readonly value: infer V } ? V : C) : string;

  /** An empty field arrives as null, a checkbox always as true or false. */
  type InputValue<F> = F extends { readonly type: "checkbox" }
    ? boolean
    :
        | (F extends { readonly type: "number" }
            ? number
            : F extends { readonly type: "select"; readonly options: infer C }
              ? ChoiceOf<C>
              : string)
        | (F extends { readonly required: true } ? never : null);

  type InputOf<I> = IsAny<I> extends true ? Unknown : I extends readonly ActionInput[]
    ? { readonly [F in I[number] as F["name"]]: InputValue<F> }
    : {};

  // -------------------------------------------------------------------------
  // databases
  // -------------------------------------------------------------------------

  /**
   * A value to bind. Objects are stored as JSON text, arrays only by Postgres.
   * undefined throws, because it is nearly always a typing mistake: write null
   * for SQL NULL.
   */
  export type SqlParam =
    | null
    | boolean
    | number
    | bigint
    | string
    | Date
    | Uint8Array
    | readonly SqlParam[]
    | { readonly [key: string]: Json | undefined };

  /**
   * PostgreSQL timestamps are ISO 8601 strings, bytea and blob are Uint8Array, and
   * numbers that JavaScript would round are strings.
   */
  export type Row = { [column: string]: any };

  export interface ExecResult {
    rowsAffected: number;
    /** SQLite only. */
    lastInsertId?: number | string;
  }

  /**
   * Every method takes a template, whose values become parameters:
   *
   *     db.query`SELECT id FROM users WHERE name = ${name}`
   *
   * or a string with placeholders ($1 for Postgres, ? for SQLite) and an array:
   *
   *     db.query("SELECT id FROM users WHERE name = $1", [name])
   */
  export interface SqlExecutor {
    query<T = Row>(sql: TemplateStringsArray, ...values: SqlParam[]): T[];
    query<T = Row>(sql: string, params?: readonly SqlParam[]): T[];
    /** The first row, or null. */
    queryOne<T = Row>(sql: TemplateStringsArray, ...values: SqlParam[]): T | null;
    queryOne<T = Row>(sql: string, params?: readonly SqlParam[]): T | null;
    /** A statement that returns no rows. */
    exec(sql: TemplateStringsArray, ...values: SqlParam[]): ExecResult;
    exec(sql: string, params?: readonly SqlParam[]): ExecResult;
  }

  export interface SqlConnection<Type = "postgres" | "sqlite"> extends SqlExecutor {
    readonly type: Type;
    /**
     * Runs `fn` in a transaction: commits when it returns, rolls back when it
     * throws. Use its argument for every statement inside. `fn` cannot be async.
     */
    tx<T>(fn: (tx: SqlExecutor) => T extends Promise<any> ? never : T): T;
  }

  // -------------------------------------------------------------------------
  // HTTP
  // -------------------------------------------------------------------------

  type Scalar = string | number | bigint | boolean;

  /** Entries that are null or undefined are left out. */
  type Fields = { readonly [name: string]: Scalar | readonly Scalar[] | null | undefined } | URLSearchParams;

  export interface HttpRequestOptions {
    query?: Fields;
    /** The connection's own headers win. */
    headers?: { readonly [name: string]: Scalar | null | undefined };
    /** At most one of `json`, `form` and `body`. */
    json?: unknown;
    form?: Fields;
    body?: string;
    /** The status codes you can handle. Any other throws an HttpError. */
    expect?: number | readonly number[];
  }

  export interface HttpResponse {
    readonly status: number;
    /** True for 200 to 299. */
    readonly ok: boolean;
    /** Names in lower case. */
    readonly headers: { readonly [name: string]: string };
    readonly body: string;
    /** The parsed body, or undefined unless the content type is JSON. */
    readonly json: any;
  }

  /** Paths are relative to the connection's `base_url` and cannot leave it. */
  export interface HttpConnection {
    readonly type: "http";
    get(path: string, options?: HttpRequestOptions): HttpResponse;
    post(path: string, options?: HttpRequestOptions): HttpResponse;
    put(path: string, options?: HttpRequestOptions): HttpResponse;
    patch(path: string, options?: HttpRequestOptions): HttpResponse;
    delete(path: string, options?: HttpRequestOptions): HttpResponse;
    request(method: string, path: string, options?: HttpRequestOptions): HttpResponse;
  }

  /**
   * Builds a request path. Each value is encoded, so it stays one segment
   * whatever it contains. An empty value throws.
   *
   *     api.delete(path`/users/${ctx.link.externalId}`)
   */
  export function path(strings: TemplateStringsArray, ...values: Scalar[]): string;

  // -------------------------------------------------------------------------
  // errors
  // -------------------------------------------------------------------------

  /** The user reads this message. Of any other error they learn only that it did not work. */
  export class UserError extends Error {
    constructor(message: string, options?: { cause?: unknown });
  }

  /**
   * The app no longer has the account of `ctx.link`. Throw it from any hook or
   * action that finds nothing to work on, such as an UPDATE that hits no row.
   * bridgerr then marks the account as missing, and `delete` counts as done.
   */
  export class AccountMissingError extends Error {
    constructor(message?: string, options?: { cause?: unknown });
  }

  /** A response with a status that `expect` does not list. */
  export class HttpError extends Error {
    constructor(message: string, response: HttpResponse, options?: { cause?: unknown });
    readonly status: number;
    readonly response: HttpResponse;
  }

  /** A statement the database refused. */
  export class SqlError extends Error {
    constructor(message: string, details?: { code?: string; constraint?: string }, options?: { cause?: unknown });
    /** SQLSTATE such as "23505", or a name such as "SQLITE_CONSTRAINT_UNIQUE". */
    readonly code: string | undefined;
    /** The violated constraint, if Postgres names one. */
    readonly constraint: string | undefined;
  }

  // -------------------------------------------------------------------------
  // crypto
  // -------------------------------------------------------------------------

  /** One of the service's `keys:`. Pass it to `hmac`. There is no way to read it. */
  export interface Key {
    readonly $key: string;
  }

  /** Text counts as UTF-8. */
  type Data = string | Uint8Array | ArrayBuffer;
  type TextEncoding = "hex" | "base64" | "base64url";
  type HashName = "sha256" | "sha512" | "sha1" | "md5";

  interface Digest {
    (data: Data, encoding?: TextEncoding): string;
    (data: Data, encoding: "bytes"): Uint8Array;
  }

  interface Codec {
    encode(data: Data): string;
    /** Throws when the text is not valid. Padding is optional. */
    decode(text: string): Uint8Array;
  }

  interface DeriveOptions {
    /** Bytes. 32 when left out. */
    keyLength?: number;
  }

  interface Pbkdf2Options extends DeriveOptions {
    /** "sha256" when left out. */
    hash?: HashName;
    iterations: number;
  }

  interface ScryptOptions extends DeriveOptions {
    /** CPU and memory cost, a power of two. 32768 when left out. */
    N?: number;
    /** 8 when left out. */
    r?: number;
    /** 1 when left out. */
    p?: number;
  }

  /**
   * Runs in bridgerr, not in the sandbox. bridgerr removes random values,
   * password hashes and derived keys from logs and error messages, but not
   * UUIDs. Costs have limits, see docs/adapters.md.
   */
  export interface Crypto {
    /** 24 letters and digits unless told otherwise, at least one of every kind. */
    randomPassword(options?: {
      length?: number;
      lower?: boolean;
      upper?: boolean;
      digits?: boolean;
      /** False when left out. */
      symbols?: boolean;
      /** The symbols to choose from. */
      symbolSet?: string;
      /** Use exactly these characters instead. */
      charset?: string;
    }): string;
    /** `n` random bytes as 2n characters. */
    randomHex(n: number): string;
    /** `n` random bytes, without padding. */
    randomBase64Url(n: number): string;
    randomBytes(n: number): Uint8Array;
    randomUUID(): string;

    /** "$2a$…". Cost 10 when left out. Refuses passwords over 72 bytes. */
    bcryptHash(password: string, cost?: number): string;
    bcryptVerify(password: string, hash: string): boolean;
    /** "$argon2id$v=19$m=65536,t=3,p=2$…" */
    argon2idHash(
      password: string,
      options?: { /** KiB */ memory?: number; time?: number; threads?: number; keyLength?: number; saltLength?: number },
    ): string;
    argon2idVerify(password: string, hash: string): boolean;
    pbkdf2(password: Data, salt: Data, options: Pbkdf2Options & { encoding?: TextEncoding }): string;
    pbkdf2(password: Data, salt: Data, options: Pbkdf2Options & { encoding: "bytes" }): Uint8Array;
    scrypt(password: Data, salt: Data, options?: ScryptOptions & { encoding?: TextEncoding }): string;
    scrypt(password: Data, salt: Data, options: ScryptOptions & { encoding: "bytes" }): Uint8Array;

    /** Hex unless told otherwise, like all of these. */
    sha256: Digest;
    sha512: Digest;
    /** @deprecated Broken. Only for apps that still store it. */
    sha1: Digest;
    /** @deprecated Broken. Only for apps that still store it. */
    md5: Digest;
    hmac(hash: HashName, key: Key | Data, data: Data, encoding?: TextEncoding): string;
    hmac(hash: HashName, key: Key | Data, data: Data, encoding: "bytes"): Uint8Array;
    hmacSha256(key: Key | Data, data: Data, encoding?: TextEncoding): string;
    hmacSha256(key: Key | Data, data: Data, encoding: "bytes"): Uint8Array;
    /** Compares without telling by its duration where the difference is. */
    timingSafeEqual(a: Data, b: Data): boolean;

    hex: Codec;
    base64: Codec;
    base64url: Codec;
  }
}

// ---------------------------------------------------------------------------
// globals
// ---------------------------------------------------------------------------
// The web APIs a sandbox has besides the language itself. They are declared so
// that they agree with TypeScript's "dom" library, in case your project uses it.
// setTimeout and setInterval are missing on purpose: a hook has nothing to wait
// for, and both throw.

declare var UserError: typeof import("bridgerr").UserError;
type UserError = import("bridgerr").UserError;

interface Console {
  log(...data: any[]): void;
  info(...data: any[]): void;
  debug(...data: any[]): void;
  warn(...data: any[]): void;
  error(...data: any[]): void;
}
/** Writes to the audit log like `ctx.log`. */
declare var console: Console;

interface Performance {
  now(): number;
}
declare var performance: Performance;

declare function atob(data: string): string;
declare function btoa(data: string): string;
declare function structuredClone<T = any>(value: T): T;

interface TextEncoder {
  readonly encoding: string;
  encode(input?: string): Uint8Array<ArrayBuffer>;
}
declare var TextEncoder: { prototype: TextEncoder; new (): TextEncoder };

interface TextDecoderOptions {
  fatal?: boolean;
  ignoreBOM?: boolean;
}
/** UTF-8 only, and only whole texts. */
interface TextDecoder {
  readonly encoding: string;
  readonly fatal: boolean;
  readonly ignoreBOM: boolean;
  decode(input?: Uint8Array | ArrayBuffer | DataView): string;
}
declare var TextDecoder: { prototype: TextDecoder; new (label?: string, options?: TextDecoderOptions): TextDecoder };

interface URLSearchParams {
  readonly size: number;
  append(name: string, value: string): void;
  delete(name: string, value?: string): void;
  get(name: string): string | null;
  getAll(name: string): string[];
  has(name: string, value?: string): boolean;
  set(name: string, value: string): void;
  sort(): void;
  toString(): string;
  forEach(callbackfn: (value: string, key: string, parent: URLSearchParams) => void, thisArg?: any): void;
  entries(): URLSearchParamsIterator<[string, string]>;
  keys(): URLSearchParamsIterator<string>;
  values(): URLSearchParamsIterator<string>;
  [Symbol.iterator](): URLSearchParamsIterator<[string, string]>;
}
interface URLSearchParamsIterator<T> extends IteratorObject<T, undefined, unknown> {
  [Symbol.iterator](): URLSearchParamsIterator<T>;
}
declare var URLSearchParams: {
  prototype: URLSearchParams;
  new (init?: string[][] | Record<string, string> | string | URLSearchParams): URLSearchParams;
};
