/**
 * bridgerr adapter SDK — type definitions for service scripts.
 *
 * Print the copy that matches your binary with `bridgerr sdk > adapter.d.ts`
 * and reference it from a script for editor support:
 *
 *     /// <reference path="./adapter.d.ts" />
 *
 *     /** @type {import("./adapter").Adapter["register"]} *\/
 *     export function register(ctx) { ... }
 *
 * A script is an ES module with named exports (`export function register`),
 * a default-export object (`export default { register, ... }`), or both.
 * Every export is optional except `register`.
 * Hooks may be plain or `async` functions; all host calls (`ctx.conn.*`,
 * `ctx.crypto.*`, `ctx.log.*`) are synchronous, so `await` is never required.
 *
 * Every hook invocation runs in a fresh QuickJS sandbox: no filesystem, no
 * environment variables, no network other than the connections bound to the
 * service in YAML, a hard wall-clock timeout and a hard memory limit. Nothing
 * survives between invocations except what you return (`state`, `info`).
 */

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/** The identity provider's view of a person. Read-only. */
export interface User {
  /** Immutable OIDC subject. Use this (not the username) as a stable key. */
  readonly sub: string;
  readonly username: string;
  readonly email: string;
  /** Display name. */
  readonly name: string;
  /** Group names, sorted. */
  readonly groups: readonly string[];
  /** False once the IdP has deactivated or deleted the user. */
  readonly active: boolean;
  /** Raw claims from the last OIDC login and/or SCIM push. */
  readonly claims: Readonly<Record<string, unknown>>;
}

/** JSON-serialisable value. */
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/**
 * The desired shape of the app account, derived only from the user.
 * bridgerr hashes this object; when the hash changes for a linked account it
 * runs `update(ctx)`. Keep it small, deterministic and free of secrets.
 */
export type Options = { [key: string]: Json };

// ---------------------------------------------------------------------------
// Link (the stored relationship between a user and their app account)
// ---------------------------------------------------------------------------

export type LinkStatus = "unlinked" | "active" | "suspended" | "out_of_sync" | "error";

export interface Link {
  /** The app's identifier for the account, as returned by `register`. Empty before registration. */
  readonly externalId: string;
  /** Non-secret adapter state persisted by bridgerr (whatever you last returned as `state`). */
  readonly state: Readonly<Record<string, Json>>;
  readonly status: LinkStatus;
}

/** Display metadata shown on the service card, e.g. `{ Username: "ada", "Created": "2026-01-02" }`. */
export type Info = { [label: string]: string | number | boolean | null };

/**
 * A value shown to the user exactly once (copyable dialog) and then forgotten.
 * Secrets are never written to bridgerr's database or audit log.
 */
export interface Secret {
  label: string;
  value: string;
  /** Optional hint rendered under the value. */
  description?: string;
}

// ---------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------

/** A value that can be bound to a SQL placeholder. */
export type SqlParam = null | boolean | number | string | Uint8Array | Date | SqlParam[] | { [key: string]: Json };

/** A value read from a SQL column. Timestamps arrive as ISO-8601 strings, bytea/blob as Uint8Array. */
export type SqlValue = null | boolean | number | string | Uint8Array | Json;

export type Row = { [column: string]: SqlValue };

export interface ExecResult {
  /** Rows affected by the statement. */
  rowsAffected: number;
  /** SQLite only: rowid of the last inserted row. */
  lastInsertId?: number;
}

export interface SqlExecutor {
  /**
   * Run a statement that returns rows. Always use placeholders
   * (`$1, $2, …` for Postgres, `?` for SQLite) — never string concatenation.
   */
  query<T extends Row = Row>(sql: string, params?: SqlParam[]): T[];
  /** Like `query` but returns the first row or `null`. */
  queryOne<T extends Row = Row>(sql: string, params?: SqlParam[]): T | null;
  /** Run a statement that returns no rows. */
  exec(sql: string, params?: SqlParam[]): ExecResult;
}

export interface SqlConnection extends SqlExecutor {
  readonly type: "postgres" | "sqlite";
  /**
   * Run `fn` inside a transaction. Commits when `fn` returns, rolls back when
   * it throws (the error is re-thrown). Returns whatever `fn` returns.
   */
  tx<T>(fn: (tx: SqlExecutor) => T): T;
}

export interface HttpRequestOptions {
  /** Query string parameters appended to the path. */
  query?: Record<string, string | number | boolean | Array<string | number | boolean>>;
  /** Extra request headers. Headers injected by the connection (auth) cannot be overridden. */
  headers?: Record<string, string>;
  /** JSON body. Sets `Content-Type: application/json` unless you set one. */
  json?: Json;
  /** URL-encoded form body. */
  form?: Record<string, string | number | boolean>;
  /** Raw string body. */
  body?: string;
  /** Throw instead of returning when the response status is not 2xx. Default: false. */
  throwOnError?: boolean;
}

export interface HttpResponse {
  status: number;
  /** True for 2xx. */
  ok: boolean;
  /** Response headers, lower-cased names. */
  headers: Record<string, string>;
  /** Response body as text. A body over the connection's `max_response_size` makes the request throw. */
  body: string;
  /** Parsed body when the response is JSON, otherwise `undefined`. */
  json: Json | undefined;
}

export interface HttpConnection {
  readonly type: "http";
  /** `path` is resolved against the connection's `base_url` and can never escape it. */
  get(path: string, options?: HttpRequestOptions): HttpResponse;
  post(path: string, options?: HttpRequestOptions): HttpResponse;
  put(path: string, options?: HttpRequestOptions): HttpResponse;
  patch(path: string, options?: HttpRequestOptions): HttpResponse;
  delete(path: string, options?: HttpRequestOptions): HttpResponse;
  request(method: string, path: string, options?: HttpRequestOptions): HttpResponse;
}

export type Connection = SqlConnection | HttpConnection;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

export interface RandomPasswordOptions {
  /** Default 24. */
  length?: number;
  /** Include a-z. Default true. */
  lower?: boolean;
  /** Include A-Z. Default true. */
  upper?: boolean;
  /** Include 0-9. Default true. */
  digits?: boolean;
  /** Include punctuation from `symbolSet`. Default false. */
  symbols?: boolean;
  /** Characters used when `symbols` is true. Default `!@#$%^&*-_=+`. */
  symbolSet?: string;
  /** Use exactly this alphabet instead of the classes above. */
  charset?: string;
}

export interface Argon2idOptions {
  /** Memory in KiB. Default 65536 (64 MiB). */
  memory?: number;
  /** Iterations. Default 3. */
  time?: number;
  /** Parallelism. Default 2. */
  threads?: number;
  /** Hash length in bytes. Default 32. */
  keyLength?: number;
  /** Salt length in bytes. Default 16. */
  saltLength?: number;
}

/**
 * Cryptographic helpers, executed by the host (Go `crypto/rand`, `x/crypto`).
 * Every random value and hash produced here is redacted from captured logs
 * and error messages.
 */
export interface Crypto {
  /** Cryptographically random password with at least one character of every enabled class. */
  randomPassword(options?: RandomPasswordOptions): string;
  /** `n` random bytes, hex encoded (2n characters). */
  randomHex(n: number): string;
  /** `n` random bytes, base64url encoded without padding. */
  randomBase64Url(n: number): string;
  /** `n` random bytes. */
  randomBytes(n: number): Uint8Array;
  /** RFC 4122 version 4 UUID. */
  randomUUID(): string;
  /** bcrypt hash in modular crypt format (`$2a$…`). Cost defaults to 10; inputs longer than 72 bytes are rejected. */
  bcryptHash(password: string, cost?: number): string;
  /** Constant-time bcrypt verification. */
  bcryptVerify(password: string, hash: string): boolean;
  /** argon2id hash in PHC string format (`$argon2id$v=19$m=…,t=…,p=…$salt$hash`). */
  argon2idHash(password: string, options?: Argon2idOptions): string;
  /** Constant-time argon2id verification of a PHC string. */
  argon2idVerify(password: string, hash: string): boolean;
  /** SHA-256 of the UTF-8 string (or bytes), hex encoded. */
  sha256(data: string | Uint8Array): string;
  /**
   * HMAC-SHA-256, hex encoded. The key is a UTF-8 string, bytes, or one of
   * `ctx.keys` (the host signs; the script never holds that key).
   */
  hmacSha256(key: string | Uint8Array | Key, data: string | Uint8Array): string;
}

/**
 * A handle to one of the service's `keys:` in YAML. It can be passed to
 * `ctx.crypto.hmacSha256` as the key. There is no way to read its value:
 * `String(key)` is `"[key <name>]"`.
 */
export interface Key {
  readonly $key: string;
}

/** Messages are captured into the audit log (sanitised, size-limited). */
export interface Log {
  info(...args: unknown[]): void;
  warn(...args: unknown[]): void;
}

/** Deployment metadata for the service, from YAML. */
export interface ServiceInfo {
  readonly id: string;
  readonly name: string;
  /** Public URL of the app, if configured. */
  readonly url: string;
  /**
   * Free-form, non-secret `settings:` from the service's YAML. A secret the
   * script signs with belongs under `keys:` (see `ctx.keys`), not here.
   */
  readonly settings: Readonly<Record<string, Json>>;
}

// ---------------------------------------------------------------------------
// Hook context
// ---------------------------------------------------------------------------

export interface Context<TConn extends Record<string, Connection> = Record<string, any>> {
  readonly user: User;
  /** Result of `options(user)` for the current user. */
  readonly options: Options;
  /** `update` only: the options that were last applied successfully. `null` otherwise. */
  readonly prevOptions: Options | null;
  /** Actions only: validated values of the action's `inputs`, keyed by input name. */
  readonly input: Record<string, string | number | boolean | null>;
  readonly link: Link;
  readonly service: ServiceInfo;
  /** What triggered this run. */
  readonly event: string;
  /**
   * Connections bound to this service in YAML, keyed by the name (or alias)
   * used there. Scripts never see DSNs, tokens or other connection secrets.
   */
  readonly conn: TConn;
  /**
   * Signing keys bound to this service under `keys:` in YAML, by name.
   * Handles only: pass one to `ctx.crypto.hmacSha256`.
   */
  readonly keys: Readonly<Record<string, Key>>;
  readonly crypto: Crypto;
  readonly log: Log;
}

// ---------------------------------------------------------------------------
// Hook results
// ---------------------------------------------------------------------------

export interface RegisterResult {
  /** The app's stable identifier for the new account (numbers are stringified). Required. */
  externalId: string | number;
  /** Non-secret state to persist; replaces the stored state. */
  state?: Record<string, Json>;
  info?: Info;
  /** Shown once to the user, never stored. */
  secrets?: Secret[];
}

export interface UpdateResult {
  /** Return when the app's identifier changed (e.g. a rename). */
  externalId?: string | number;
  /** Merged into the stored state. */
  state?: Record<string, Json>;
  /** Replaces the stored info. */
  info?: Info;
}

export interface StatusResult {
  /** False marks the link as broken (the app account is gone). */
  exists: boolean;
  info?: Info;
}

export interface ActionResult {
  /** Short confirmation shown to the user. */
  message?: string;
  externalId?: string | number;
  state?: Record<string, Json>;
  info?: Info;
  secrets?: Secret[];
}

type MaybePromise<T> = T | Promise<T>;

// ---------------------------------------------------------------------------
// Custom actions
// ---------------------------------------------------------------------------

export interface ActionInput {
  /** Key in `ctx.input`. */
  name: string;
  label: string;
  /** Default "text". */
  type?: "text" | "password" | "email" | "number" | "textarea" | "select" | "checkbox";
  description?: string;
  placeholder?: string;
  required?: boolean;
  default?: string | number | boolean;
  /** For `type: "select"`. */
  options?: Array<{ value: string; label?: string } | string>;
  minLength?: number;
  maxLength?: number;
  /** Regular expression the value must match (text-like inputs). */
  pattern?: string;
  min?: number;
  max?: number;
}

export interface Action<TConn extends Record<string, Connection> = Record<string, any>> {
  /** Button label. */
  label: string;
  description?: string;
  /** When set, the UI asks for confirmation with this text before running. */
  confirm?: string;
  /** Render as a destructive action. */
  dangerous?: boolean;
  /** Form fields collected before running; values arrive in `ctx.input`. */
  inputs?: ActionInput[];
  run(ctx: Context<TConn>): MaybePromise<ActionResult | void>;
}

// ---------------------------------------------------------------------------
// Adapter module shape
// ---------------------------------------------------------------------------

export interface Adapter<TConn extends Record<string, Connection> = Record<string, any>> {
  /**
   * Map the user to the app's account options. Pure: receives only the user,
   * has no access to connections. Defaults to `{ username, email, name }`.
   */
  options?(user: User): Options;
  /** Create the app account. Required. */
  register(ctx: Context<TConn>): MaybePromise<RegisterResult>;
  /**
   * Apply changed options to an existing account. Omit it (or throw) when the
   * app cannot be updated automatically: the link is then flagged
   * `out_of_sync` / `error` with the options diff for an admin to resolve.
   */
  update?(ctx: Context<TConn>): MaybePromise<UpdateResult | void>;
  /** Block sign-in without destroying data. Required when `on_revoke: suspend`. */
  suspend?(ctx: Context<TConn>): MaybePromise<UpdateResult | void>;
  /** Undo `suspend`. May return fresh `secrets` if suspending destroyed credentials. */
  resume?(ctx: Context<TConn>): MaybePromise<ActionResult | void>;
  /**
   * Remove the app account. Required when `on_revoke: delete`.
   *
   * `delete` is a reserved word, so it cannot be declared as
   * `export function delete`. Export it under that name instead:
   *
   *     function remove(ctx) { ... }
   *     export { remove as delete };
   *
   * or use a default-export object: `export default { register, delete(ctx) { ... } }`.
   */
  delete?(ctx: Context<TConn>): MaybePromise<void>;
  /** Optional live check used by "Sync" and after adopting an existing account. */
  status?(ctx: Context<TConn>): MaybePromise<StatusResult>;
  /** Custom buttons on the service card. Keys are action ids (`[a-z0-9_-]+`). */
  actions?: Record<string, Action<TConn>>;
}

// ---------------------------------------------------------------------------
// Globals available inside the sandbox
// ---------------------------------------------------------------------------

declare global {
  /**
   * Throw this to show `message` to the end user verbatim. Any other error is
   * recorded in the audit log and shown to users only as a generic failure.
   */
  class UserError extends Error {
    constructor(message: string);
  }

  /** Minimal console; `log`/`info`/`debug` map to `ctx.log.info`, `warn`/`error` to `ctx.log.warn`. */
  const console: {
    log(...args: unknown[]): void;
    info(...args: unknown[]): void;
    debug(...args: unknown[]): void;
    warn(...args: unknown[]): void;
    error(...args: unknown[]): void;
  };
}
