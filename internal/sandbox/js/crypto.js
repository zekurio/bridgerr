// ctx.crypto and ctx.keys. Everything secret or slow happens in Go; this
// file only checks and packs arguments.

const ENCODINGS = ["hex", "base64", "base64url", "bytes"];

// A handle to one of the service's `keys:`. It names the key; the bytes stay
// with the host. Turning it into text would send the app that name in place of
// a secret, so it throws everywhere but in a log line.
class Key {
  constructor(name) {
    defineProperty(this, "$key", { value: name });
    freeze(this);
  }
  toString() {
    throw new TypeError(`cannot turn ${describeValue(this)} into text`);
  }
  toJSON() {
    if (logging) return `[key ${this.$key}]`;
    throw new TypeError(`JSON cannot hold ${describeValue(this)}`);
  }
}

function dataArg(v, what) {
  if (typeof v === "string") return v;
  const bytes = toBytes(v);
  if (!bytes) throw new TypeError(`${what} must be a string or Uint8Array, not ${describeValue(v)}`);
  return bytesMark(bytes);
}

function keyArg(v) {
  if (v instanceof Key) return { $key: v.$key };
  if (typeof v === "string") return v;
  const bytes = toBytes(v);
  if (!bytes) throw new TypeError(`key must be a string, a Uint8Array or one of ctx.keys, not ${describeValue(v)}`);
  return bytesMark(bytes);
}

function encodingArg(v) {
  if (v === undefined) return "hex";
  for (let i = 0; i < ENCODINGS.length; i++) if (ENCODINGS[i] === v) return v;
  throw new TypeError(`encoding must be one of ${join(ENCODINGS, ", ")}`);
}

const cryptoCall = (op, payload) => call(`crypto.${op}`, payload, true);

const digest = (hash) => (data, encoding) =>
  cryptoCall("hash", { hash, data: dataArg(data, "data"), encoding: encodingArg(encoding) });

function hmac(hash, key, data, encoding) {
  return cryptoCall("hmac", {
    hash: str(hash, "hash"),
    key: keyArg(key),
    data: dataArg(data, "data"),
    encoding: encodingArg(encoding),
  });
}

function derive(op, allowed) {
  return (password, salt, options) => {
    const o = checkOptions(options, allowed, op);
    const payload = { password: dataArg(password, "password"), salt: dataArg(salt, "salt"), encoding: encodingArg(o.encoding) };
    for (let i = 0; i < allowed.length; i++) if (allowed[i] !== "encoding") payload[allowed[i]] = o[allowed[i]];
    return cryptoCall(op, payload);
  };
}

function codec(encoding) {
  return freeze({
    encode: (data) => cryptoCall("encode", { encoding, data: dataArg(data, "data") }),
    decode: (text) => cryptoCall("decode", { encoding, text: str(text, "text") }),
  });
}

const PASSWORD_OPTIONS = ["length", "lower", "upper", "digits", "symbols", "symbolSet", "charset"];
const ARGON2_OPTIONS = ["memory", "time", "threads", "keyLength", "saltLength"];

const crypto = freeze({
  randomPassword: (options) => cryptoCall("randomPassword", checkOptions(options, PASSWORD_OPTIONS, "randomPassword")),
  randomHex: (n) => cryptoCall("randomHex", { n }),
  randomBase64Url: (n) => cryptoCall("randomBase64Url", { n }),
  randomBytes: (n) => cryptoCall("randomBytes", { n }),
  randomUUID: () => cryptoCall("randomUUID", {}),

  bcryptHash: (password, cost) => cryptoCall("bcryptHash", { password: str(password, "password"), cost }),
  bcryptVerify: (password, hash) => cryptoCall("bcryptVerify", { password: str(password, "password"), hash: str(hash, "hash") }),
  argon2idHash: (password, options) =>
    cryptoCall("argon2idHash", { password: str(password, "password"), options: checkOptions(options, ARGON2_OPTIONS, "argon2idHash") }),
  argon2idVerify: (password, hash) =>
    cryptoCall("argon2idVerify", { password: str(password, "password"), hash: str(hash, "hash") }),
  pbkdf2: derive("pbkdf2", ["hash", "iterations", "keyLength", "encoding"]),
  scrypt: derive("scrypt", ["N", "r", "p", "keyLength", "encoding"]),

  sha256: digest("sha256"),
  sha512: digest("sha512"),
  sha1: digest("sha1"),
  md5: digest("md5"),
  hmac,
  hmacSha256: (key, data, encoding) => hmac("sha256", key, data, encoding),
  timingSafeEqual: (a, b) => cryptoCall("timingSafeEqual", { a: dataArg(a, "a"), b: dataArg(b, "b") }),

  hex: codec("hex"),
  base64: codec("base64"),
  base64url: codec("base64url"),
});
