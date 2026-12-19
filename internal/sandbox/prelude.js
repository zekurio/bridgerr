// bridgerr sandbox prelude.
//
// Evaluated as a classic script in a fresh QuickJS context before the adapter
// module is loaded. It strips the ambient capabilities the engine ships with,
// captures the single host entry point in a closure, and builds the `ctx`
// object documented in adapter.d.ts on top of it.
(function () {
  "use strict";

  const hostCall = globalThis.__bridgerr_host;
  delete globalThis.__bridgerr_host;

  // QuickJS-NG's std/os modules (file and process access) and friends are of
  // no use here: the WASI sandbox has no filesystem, environment or sockets.
  for (const name of ["std", "os", "bjson", "navigator", "print", "scriptArgs", "gc"]) {
    try {
      delete globalThis[name];
    } catch (_) {
      globalThis[name] = undefined;
    }
  }

  // ---- base64 (QuickJS has no atob/btoa) ---------------------------------
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const B64_REV = new Uint8Array(256).fill(255);
  for (let i = 0; i < B64.length; i++) B64_REV[B64.charCodeAt(i)] = i;

  function b64encode(bytes) {
    let out = "";
    const n = bytes.length;
    for (let i = 0; i < n; i += 3) {
      const a = bytes[i];
      const b = i + 1 < n ? bytes[i + 1] : 0;
      const c = i + 2 < n ? bytes[i + 2] : 0;
      out += B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4)];
      out += i + 1 < n ? B64[((b & 15) << 2) | (c >> 6)] : "=";
      out += i + 2 < n ? B64[c & 63] : "=";
    }
    return out;
  }

  function b64decode(str) {
    let len = str.length;
    while (len > 0 && str[len - 1] === "=") len--;
    const out = new Uint8Array(Math.floor((len * 3) / 4));
    let o = 0;
    for (let i = 0; i < len; i += 4) {
      const a = B64_REV[str.charCodeAt(i)];
      const b = i + 1 < len ? B64_REV[str.charCodeAt(i + 1)] : 0;
      const c = i + 2 < len ? B64_REV[str.charCodeAt(i + 2)] : 0;
      const d = i + 3 < len ? B64_REV[str.charCodeAt(i + 3)] : 0;
      out[o++] = (a << 2) | (b >> 4);
      if (i + 2 < len) out[o++] = ((b & 15) << 4) | (c >> 2);
      if (i + 3 < len) out[o++] = ((c & 3) << 6) | d;
    }
    return out;
  }

  // ---- JSON bridge ------------------------------------------------------
  function toBytes(v) {
    if (v instanceof Uint8Array) return v;
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    return null;
  }

  function replacer(_key, value) {
    if (typeof value === "bigint") {
      return value >= -9007199254740991n && value <= 9007199254740991n ? Number(value) : value.toString();
    }
    if (value !== null && typeof value === "object") {
      const bytes = toBytes(value);
      if (bytes) return { $bytes: b64encode(bytes) };
    }
    return value;
  }

  function reviver(_key, value) {
    if (value !== null && typeof value === "object" && typeof value.$bytes === "string") {
      const keys = Object.keys(value);
      if (keys.length === 1) return b64decode(value.$bytes);
    }
    return value;
  }

  function call(op, payload) {
    const raw = hostCall(op, payload === undefined ? "null" : JSON.stringify(payload, replacer));
    const res = JSON.parse(raw, reviver);
    if (res.err) {
      const e = new Error(res.err.message);
      e.name = res.err.name || "HostError";
      if (res.err.code) e.code = res.err.code;
      if (res.err.constraint) e.constraint = res.err.constraint;
      throw e;
    }
    return res.ok;
  }

  // ---- globals offered to adapters -------------------------------------
  class UserError extends Error {
    constructor(message) {
      super(message);
      this.name = "UserError";
    }
  }
  Object.defineProperty(globalThis, "UserError", { value: UserError, writable: false, configurable: false });

  function formatArg(a) {
    if (typeof a === "string") return a;
    if (a instanceof Error) return a.stack ? `${a.name}: ${a.message}\n${a.stack}` : `${a.name}: ${a.message}`;
    if (a === undefined) return "undefined";
    try {
      const s = JSON.stringify(a, replacer);
      return s === undefined ? String(a) : s;
    } catch (_) {
      return String(a);
    }
  }

  function logAt(level) {
    return function (...args) {
      call("log", { level, msg: args.map(formatArg).join(" ") });
    };
  }

  const log = Object.freeze({ info: logAt("info"), warn: logAt("warn") });
  Object.defineProperty(globalThis, "console", {
    value: Object.freeze({ log: log.info, info: log.info, debug: log.info, warn: log.warn, error: log.warn }),
    writable: false,
    configurable: false,
  });

  // ---- ctx.crypto -------------------------------------------------------
  function str(v, what) {
    if (typeof v !== "string") throw new TypeError(`${what} must be a string`);
    return v;
  }

  function strOrBytes(v, what) {
    if (typeof v === "string") return v;
    const bytes = toBytes(v);
    if (!bytes) throw new TypeError(`${what} must be a string or Uint8Array`);
    return bytes;
  }

  // A handle to one of the service's `keys:`. It names the key; the bytes
  // stay with the host.
  class Key {
    constructor(name) {
      Object.defineProperty(this, "$key", { value: name, enumerable: true });
      Object.freeze(this);
    }
    toString() {
      return `[key ${this.$key}]`;
    }
  }

  function keyArg(v) {
    if (v instanceof Key) return { $key: v.$key };
    if (typeof v === "string") return v;
    const bytes = toBytes(v);
    if (!bytes) throw new TypeError("key must be a string, a Uint8Array or one of ctx.keys");
    return bytes;
  }

  const crypto = Object.freeze({
    randomPassword: (options) => call("crypto.randomPassword", options || {}),
    randomHex: (n) => call("crypto.randomHex", { n }),
    randomBase64Url: (n) => call("crypto.randomBase64Url", { n }),
    randomBytes: (n) => call("crypto.randomBytes", { n }),
    randomUUID: () => call("crypto.randomUUID", {}),
    bcryptHash: (password, cost) => call("crypto.bcryptHash", { password: str(password, "password"), cost }),
    bcryptVerify: (password, hash) =>
      call("crypto.bcryptVerify", { password: str(password, "password"), hash: str(hash, "hash") }),
    argon2idHash: (password, options) =>
      call("crypto.argon2idHash", { password: str(password, "password"), options: options || {} }),
    argon2idVerify: (password, hash) =>
      call("crypto.argon2idVerify", { password: str(password, "password"), hash: str(hash, "hash") }),
    sha256: (data) => call("crypto.sha256", { data: strOrBytes(data, "data") }),
    hmacSha256: (key, data) =>
      call("crypto.hmacSha256", { key: keyArg(key), data: strOrBytes(data, "data") }),
  });

  // ---- ctx.conn ---------------------------------------------------------
  function sqlExecutor(conn, tx) {
    const query = (sql, params) =>
      call("sql.query", { conn, tx, sql: str(sql, "sql"), params: params === undefined ? [] : params });
    const queryOne = (sql, params) => {
      const rows = query(sql, params);
      return rows.length > 0 ? rows[0] : null;
    };
    const exec = (sql, params) =>
      call("sql.exec", { conn, tx, sql: str(sql, "sql"), params: params === undefined ? [] : params });
    return { query, queryOne, exec };
  }

  function sqlConnection(conn, type) {
    const base = sqlExecutor(conn, null);
    base.type = type;
    base.tx = function (fn) {
      if (typeof fn !== "function") throw new TypeError("tx(fn) expects a function");
      const id = call("sql.begin", { conn });
      let result;
      try {
        result = fn(Object.freeze(sqlExecutor(conn, id)));
        if (result !== null && typeof result === "object" && typeof result.then === "function") {
          throw new TypeError("tx(fn): fn must be synchronous; host calls never need await");
        }
      } catch (e) {
        try {
          call("sql.rollback", { tx: id });
        } catch (_) {
          // the original error is the interesting one
        }
        throw e;
      }
      call("sql.commit", { tx: id });
      return result;
    };
    return Object.freeze(base);
  }

  function formEncode(form) {
    const parts = [];
    for (const key of Object.keys(form)) {
      const v = form[key];
      if (v === undefined || v === null) continue;
      parts.push(encodeURIComponent(key) + "=" + encodeURIComponent(String(v)));
    }
    return parts.join("&");
  }

  function httpConnection(conn) {
    const request = (method, path, options) => {
      const o = options || {};
      const payload = { conn, method: str(method, "method"), path: str(path, "path"), headers: {}, query: {} };
      if (o.headers) {
        for (const k of Object.keys(o.headers)) payload.headers[k] = String(o.headers[k]);
      }
      if (o.query) {
        for (const k of Object.keys(o.query)) {
          const v = o.query[k];
          if (v === undefined || v === null) continue;
          payload.query[k] = Array.isArray(v) ? v.map(String) : [String(v)];
        }
      }
      if (o.json !== undefined) {
        payload.body = JSON.stringify(o.json, replacer);
        payload.contentType = "application/json";
      } else if (o.form !== undefined) {
        payload.body = formEncode(o.form);
        payload.contentType = "application/x-www-form-urlencoded";
      } else if (o.body !== undefined) {
        payload.body = str(o.body, "body");
      }
      const res = call("http.request", payload);
      let json;
      const type = String(res.headers["content-type"] || "").toLowerCase();
      if (res.body !== "" && type.indexOf("json") !== -1) {
        try {
          json = JSON.parse(res.body);
        } catch (_) {
          json = undefined;
        }
      }
      const out = {
        status: res.status,
        ok: res.status >= 200 && res.status < 300,
        headers: res.headers,
        body: res.body,
        json,
      };
      if (o.throwOnError && !out.ok) {
        const e = new Error(`HTTP ${res.status} from ${payload.method.toUpperCase()} ${payload.path}`);
        e.name = "HttpError";
        e.status = res.status;
        e.response = out;
        throw e;
      }
      return out;
    };
    return Object.freeze({
      type: "http",
      request,
      get: (path, options) => request("GET", path, options),
      post: (path, options) => request("POST", path, options),
      put: (path, options) => request("PUT", path, options),
      patch: (path, options) => request("PATCH", path, options),
      delete: (path, options) => request("DELETE", path, options),
    });
  }

  // ---- adapter introspection --------------------------------------------
  const HOOKS = ["options", "register", "update", "suspend", "resume", "delete", "status"];

  function resolveAdapter(ns) {
    const adapter = {};
    const def = ns.default;
    if (def !== null && typeof def === "object") {
      for (const k of Object.keys(def)) adapter[k] = def[k];
    }
    for (const k of Object.keys(ns)) {
      if (k !== "default") adapter[k] = ns[k];
    }
    return adapter;
  }

  function describe(adapter) {
    const out = { hooks: HOOKS.filter((h) => typeof adapter[h] === "function"), actions: [], problems: [] };
    for (const h of HOOKS) {
      if (adapter[h] !== undefined && typeof adapter[h] !== "function") {
        out.problems.push(`export \`${h}\` must be a function`);
      }
    }
    const actions = adapter.actions;
    if (actions === undefined || actions === null) return out;
    if (typeof actions !== "object" || Array.isArray(actions)) {
      out.problems.push("export `actions` must be an object keyed by action id");
      return out;
    }
    for (const id of Object.keys(actions)) {
      const a = actions[id];
      if (a === null || typeof a !== "object") {
        out.problems.push(`actions.${id} must be an object`);
        continue;
      }
      out.actions.push({
        id,
        label: a.label,
        description: a.description,
        confirm: a.confirm,
        dangerous: a.dangerous,
        inputs: a.inputs,
        hasRun: typeof a.run === "function",
      });
    }
    return out;
  }

  function serializeError(e) {
    if (e instanceof Error) {
      return {
        name: String(e.name || "Error"),
        message: String(e.message),
        stack: String(e.stack || ""),
        user: e instanceof UserError,
        code: e.code === undefined ? undefined : String(e.code),
      };
    }
    let message;
    try {
      message = typeof e === "string" ? e : JSON.stringify(e);
    } catch (_) {
      message = String(e);
    }
    return { name: "Error", message: `adapter threw a non-Error value: ${message}`, stack: "", user: false };
  }

  function deepFreeze(v) {
    if (v !== null && typeof v === "object" && !Object.isFrozen(v) && !ArrayBuffer.isView(v)) {
      Object.freeze(v);
      for (const k of Object.keys(v)) deepFreeze(v[k]);
    }
    return v;
  }

  // ---- entry point ------------------------------------------------------
  const main = async function (ns) {
    let result;
    try {
      const inv = call("init");
      const adapter = resolveAdapter(ns);
      if (inv.hook === "describe") {
        result = describe(adapter);
      } else if (inv.hook === "options") {
        const user = deepFreeze(inv.user);
        result =
          typeof adapter.options === "function"
            ? adapter.options(user)
            : { username: user.username, email: user.email, name: user.name };
        if (result !== null && typeof result === "object" && typeof result.then === "function") {
          throw new TypeError("options(user) must be synchronous and return a plain object");
        }
      } else {
        const conn = {};
        for (const c of inv.conns) {
          conn[c.name] = c.type === "http" ? httpConnection(c.name) : sqlConnection(c.name, c.type);
        }
        const ctx = Object.freeze({
          user: deepFreeze(inv.user),
          options: deepFreeze(inv.options),
          prevOptions: deepFreeze(inv.prevOptions),
          input: deepFreeze(inv.input),
          link: deepFreeze(inv.link),
          service: deepFreeze(inv.service),
          event: inv.event,
          conn: Object.freeze(conn),
          keys: Object.freeze(Object.fromEntries(inv.keys.map((name) => [name, new Key(name)]))),
          crypto,
          log,
        });
        let fn;
        let self;
        if (inv.hook === "action") {
          const actions = adapter.actions;
          self = actions !== null && typeof actions === "object" ? actions[inv.action] : undefined;
          fn = self !== null && typeof self === "object" ? self.run : undefined;
          if (typeof fn !== "function") throw new Error(`adapter has no action "${inv.action}"`);
        } else {
          fn = adapter[inv.hook];
          if (typeof fn !== "function") throw new Error(`adapter does not export ${inv.hook}()`);
        }
        result = fn.call(self, ctx);
        if (result !== null && typeof result === "object" && typeof result.then === "function") {
          result = await result;
        }
      }
      return JSON.stringify({ ok: result === undefined ? null : result }, replacer);
    } catch (e) {
      return JSON.stringify({ err: serializeError(e) });
    }
  };

  Object.defineProperty(globalThis, "__bridgerr_main", { value: main, writable: false, configurable: false });
})();
