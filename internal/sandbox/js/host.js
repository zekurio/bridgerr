// The bridge to Go: one function, JSON in, JSON out. Errors come back as
// data and are thrown here, so their stack starts at the adapter's own call.

// ---- error classes --------------------------------------------------------

function defineError(cls, name) {
  defineProperty(cls.prototype, "name", { value: name, writable: true, configurable: true });
  return cls;
}

const UserError = defineError(
  class UserError extends Error {
    constructor(message, options) {
      super(message, options);
    }
  },
  "UserError",
);

const AccountMissingError = defineError(
  class AccountMissingError extends Error {
    constructor(message = "the app no longer has this account", options) {
      super(message, options);
    }
  },
  "AccountMissingError",
);

const HttpError = defineError(
  class HttpError extends Error {
    constructor(message, response, options) {
      super(message, options);
      defineProperty(this, "status", { value: response ? response.status : 0, enumerable: true });
      defineProperty(this, "response", { value: response, enumerable: false });
    }
  },
  "HttpError",
);

const SqlError = defineError(
  class SqlError extends Error {
    constructor(message, details, options) {
      super(message, options);
      defineProperty(this, "code", { value: details && details.code, enumerable: true });
      defineProperty(this, "constraint", { value: details && details.constraint, enumerable: true });
    }
  },
  "SqlError",
);

setGlobal("UserError", UserError);

// ---- calls ----------------------------------------------------------------

// Go marks binary values as {"$bytes": base64} and wraps app data that
// happens to look like a mark as {"$json": text}, so data can never pose as
// something else.
function reviver(_key, value) {
  if (value !== null && typeof value === "object" && !isArray(value)) {
    const keys = objectKeys(value);
    if (keys.length === 1) {
      if (keys[0] === "$bytes") return b64decode(value.$bytes);
      if (keys[0] === "$json") return jsonParse(value.$json);
    }
  }
  return value;
}

function call(op, payload, revive) {
  const args = payload === undefined ? "null" : jsonStringify(payload);
  let text;
  try {
    text = hostCall(op, args);
  } catch (e) {
    // Go answers with errors as data, so this one comes from the library, with
    // a Go stack trace for a message.
    if (includes(e.message, "out of memory")) throw new InternalError(`out of memory: the answer to ${op} does not fit into what is left`);
    throw new InternalError(`${op} failed: ${regexpExec(/^.*/, e.message)[0]}`);
  }
  // Reviving visits every value, so it is skipped when no key starts with "$".
  const res = revive && includes(text, '"$') ? jsonParse(text, reviver) : jsonParse(text);
  if (hasOwn(res, "err")) {
    const err = res.err;
    if (err.name === "SqlError") throw new SqlError(err.message, err);
    throw new Error(err.message);
  }
  return res.ok;
}

function bytesMark(bytes) {
  return { $bytes: b64encode(bytes) };
}

/** JSON for data leaving the script. JSON has no bytes and no BigInt. */
function toJSON(value, what) {
  return jsonStringify(value, (_key, v) => {
    if (typeof v === "bigint") return bigintValue(v);
    if (v !== null && typeof v === "object" && toBytes(v)) {
      throw new TypeError(`${what} contains a Uint8Array, which JSON cannot hold. Encode it first, e.g. with ctx.crypto.base64.encode(bytes)`);
    }
    return v;
  });
}

function bigintValue(v) {
  return v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : `${v}`;
}

function str(v, what) {
  if (typeof v !== "string") throw new TypeError(`${what} must be a string, not ${describeValue(v)}`);
  return v;
}

function describeValue(v) {
  if (v === null) return "null";
  if (v instanceof Key) {
    return (
      `ctx.keys.${v.$key}, which works only as the key of ctx.crypto.hmacSha256() and hmac(). ` +
      "A password or token the app asks for belongs in the connection in the YAML"
    );
  }
  if (isArray(v)) return "an array";
  if (toBytes(v)) return "a Uint8Array";
  if (isThenable(v)) return "a promise";
  const type = typeof v;
  return type === "undefined" ? "undefined" : type === "object" ? "an object" : `a ${type}`;
}

/**
 * Freezes an object and answers a name it does not have with the names it
 * has. "cannot read property 'query' of undefined" helps nobody.
 */
function strict(target, what) {
  return new Proxy(freeze(target), {
    __proto__: null,
    get(_target, name) {
      // Promises ask for then, JSON for toJSON, and neither minds undefined.
      if (typeof name === "symbol" || name in target || name === "then" || name === "toJSON") return target[name];
      const names = objectKeys(target);
      throw new TypeError(`${what} has no "${name}". ${names.length > 0 ? `It has: ${join(names, ", ")}` : "The service has no connections"}`);
    },
  });
}

/** Rejects misspelled or removed options instead of ignoring them. */
function checkOptions(options, allowed, where) {
  if (options === undefined || options === null) return {};
  if (typeof options !== "object" || isArray(options)) throw new TypeError(`${where}: options must be an object`);
  const keys = objectKeys(options);
  for (let i = 0; i < keys.length; i++) {
    let known = false;
    for (let j = 0; j < allowed.length; j++) known = known || allowed[j] === keys[i];
    if (!known) throw new TypeError(`${where}: unknown option "${keys[i]}" (options: ${join(allowed, ", ")})`);
  }
  return options;
}

// ---- log ------------------------------------------------------------------

const MAX_LOG_TEXT = 4000; // Go keeps less; this only avoids copying more
let logging = false; // while a log line is put together

function formatArg(a) {
  if (typeof a === "string") return a;
  if (a instanceof Error) return a.stack ? `${a.name}: ${a.message}\n${a.stack}` : `${a.name}: ${a.message}`;
  if (a === undefined || typeof a === "function" || typeof a === "symbol" || typeof a === "bigint") return String(a);
  const own = a !== null && typeof a === "object" ? toBytes(a) : null;
  if (own) return `[${own.length} bytes]`;
  try {
    const s = jsonStringify(a, (_key, v) => {
      if (typeof v === "bigint") return `${v}`;
      // Bytes are often key material: print the size, never the content.
      const bytes = v !== null && typeof v === "object" ? toBytes(v) : null;
      return bytes ? `[${bytes.length} bytes]` : v;
    });
    return s === undefined ? String(a) : s;
  } catch (_) {
    return "[unprintable value]";
  }
}

function logAt(level) {
  return function (...args) {
    let msg = "";
    logging = true;
    try {
      for (let i = 0; i < args.length && msg.length < MAX_LOG_TEXT; i++) msg += (i > 0 ? " " : "") + formatArg(args[i]);
    } finally {
      logging = false;
    }
    call("log", { level, msg: slice(msg, 0, MAX_LOG_TEXT) });
  };
}

const log = freeze({ info: logAt("info"), warn: logAt("warn") });
delete globalThis.console;
setGlobal("console", freeze({ log: log.info, info: log.info, debug: log.info, warn: log.warn, error: log.warn }));
