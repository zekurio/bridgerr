// Web platform pieces adapters (and the libraries bundled into them) expect
// and QuickJS does not have. Only the parts that make sense here.

// ---- base64 ---------------------------------------------------------------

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

/** Decodes base64 with or without padding; null when str is not base64. */
function b64decode(str) {
  let len = str.length;
  if (len % 4 === 0 && len > 0 && str[len - 1] === "=") len -= str[len - 2] === "=" ? 2 : 1;
  if (len % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((len * 3) / 4));
  let o = 0;
  for (let i = 0; i < len; i += 4) {
    const part = [0, 0, 0, 0];
    for (let j = 0; j < 4 && i + j < len; j++) {
      const code = charCodeAt(str, i + j);
      const v = code < 256 ? B64_REV[code] : 255;
      if (v === 255) return null;
      part[j] = v;
    }
    out[o++] = (part[0] << 2) | (part[1] >> 4);
    if (i + 2 < len) out[o++] = ((part[1] & 15) << 4) | (part[2] >> 2);
    if (i + 3 < len) out[o++] = ((part[2] & 3) << 6) | part[3];
  }
  return out;
}

setGlobal("btoa", function btoa(data) {
  const s = String(data);
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const code = charCodeAt(s, i);
    if (code > 255) {
      throw new DOMException(
        "btoa() takes characters up to U+00FF. Encode text first: btoa(String.fromCharCode(...new TextEncoder().encode(text)))",
        "InvalidCharacterError",
      );
    }
    bytes[i] = code;
  }
  return b64encode(bytes);
});

setGlobal("atob", function atob(data) {
  const bytes = b64decode(replace(String(data), /[\t\n\f\r ]+/g, ""));
  if (bytes === null) throw new DOMException("atob() got a string that is not valid base64", "InvalidCharacterError");
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += fromCharCode(bytes[i]);
  return out;
});

// ---- UTF-8 ----------------------------------------------------------------

function utf8Encode(s) {
  // At most three bytes per UTF-16 unit (a surrogate pair takes four for two).
  const out = new Uint8Array(s.length * 3);
  let o = 0;
  for (let i = 0; i < s.length; i++) {
    let c = charCodeAt(s, i);
    if (c >= 0xd800 && c <= 0xdfff) {
      const next = c <= 0xdbff && i + 1 < s.length ? charCodeAt(s, i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        c = 0x10000 + ((c - 0xd800) << 10) + (next - 0xdc00);
        i++;
      } else {
        c = 0xfffd;
      }
    }
    if (c < 0x80) {
      out[o++] = c;
    } else if (c < 0x800) {
      out[o++] = 0xc0 | (c >> 6);
      out[o++] = 0x80 | (c & 63);
    } else if (c < 0x10000) {
      out[o++] = 0xe0 | (c >> 12);
      out[o++] = 0x80 | ((c >> 6) & 63);
      out[o++] = 0x80 | (c & 63);
    } else {
      out[o++] = 0xf0 | (c >> 18);
      out[o++] = 0x80 | ((c >> 12) & 63);
      out[o++] = 0x80 | ((c >> 6) & 63);
      out[o++] = 0x80 | (c & 63);
    }
  }
  return new Uint8Array(out.buffer.slice(0, o));
}

/** The WHATWG UTF-8 decoder, one U+FFFD per maximal invalid sequence. */
function utf8Decode(bytes, fatal, i) {
  const chunks = [];
  let text = "";
  let cp = 0;
  let need = 0;
  let lower = 0x80;
  let upper = 0xbf;
  const bad = () => {
    if (fatal) throw new TypeError("the bytes are not valid UTF-8");
    text += "\ufffd";
  };
  for (; i < bytes.length; i++) {
    const b = bytes[i];
    if (need === 0) {
      if (b < 0x80) text += fromCharCode(b);
      else if (b >= 0xc2 && b <= 0xdf) (need = 1), (cp = b & 31);
      else if (b >= 0xe0 && b <= 0xef) {
        if (b === 0xe0) lower = 0xa0;
        if (b === 0xed) upper = 0x9f;
        (need = 2), (cp = b & 15);
      } else if (b >= 0xf0 && b <= 0xf4) {
        if (b === 0xf0) lower = 0x90;
        if (b === 0xf4) upper = 0x8f;
        (need = 3), (cp = b & 7);
      } else bad();
    } else if (b < lower || b > upper) {
      need = 0;
      (lower = 0x80), (upper = 0xbf);
      bad();
      i--; // this byte may start a new character
    } else {
      (lower = 0x80), (upper = 0xbf);
      cp = (cp << 6) | (b & 63);
      if (--need === 0) {
        if (cp > 0xffff) text += fromCharCode(0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 0x3ff));
        else text += fromCharCode(cp);
      }
    }
    if (text.length > 4096) {
      append(chunks, text);
      text = "";
    }
  }
  if (need > 0) bad();
  append(chunks, text);
  return join(chunks, "");
}

setGlobal(
  "TextEncoder",
  class TextEncoder {
    get encoding() {
      return "utf-8";
    }
    encode(input = "") {
      return utf8Encode(String(input));
    }
    encodeInto(source, destination) {
      const s = String(source);
      let read = 0;
      let written = 0;
      while (read < s.length) {
        const units = s.codePointAt(read) > 0xffff ? 2 : 1;
        const bytes = utf8Encode(slice(s, read, read + units));
        if (written + bytes.length > destination.length) break;
        destination.set(bytes, written);
        read += units;
        written += bytes.length;
      }
      return { read, written };
    }
  },
);

setGlobal(
  "TextDecoder",
  class TextDecoder {
    #fatal;
    #ignoreBOM;
    constructor(label = "utf-8", options) {
      const name = toLowerCase(String(label)).trim();
      if (name !== "utf-8" && name !== "utf8" && name !== "unicode-1-1-utf-8") {
        throw new RangeError(`TextDecoder supports only UTF-8 here, not "${label}"`);
      }
      this.#fatal = Boolean(options && options.fatal);
      this.#ignoreBOM = Boolean(options && options.ignoreBOM);
    }
    get encoding() {
      return "utf-8";
    }
    get fatal() {
      return this.#fatal;
    }
    get ignoreBOM() {
      return this.#ignoreBOM;
    }
    decode(input, options) {
      if (options && options.stream) throw new TypeError("TextDecoder.decode() does not support { stream: true } here");
      if (input === undefined) return "";
      const bytes = toBytes(input);
      if (!bytes) throw new TypeError("TextDecoder.decode() expects a Uint8Array or ArrayBuffer");
      const bom = !this.#ignoreBOM && bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
      return utf8Decode(bytes, this.#fatal, bom ? 3 : 0);
    }
  },
);

// ---- URLSearchParams ------------------------------------------------------

function formEscape(s) {
  // application/x-www-form-urlencoded: like encodeURIComponent, but a space
  // is "+" and !'()~ are escaped too.
  const escaped = encodeURIComponent(s.isWellFormed() ? s : s.toWellFormed());
  return replace(replace(escaped, /[!'()~]/g, (c) => "%" + toUpperCase(charCodeAt(c, 0).toString(16))), /%20/g, "+");
}

function formUnescape(s) {
  const bytes = [];
  const raw = utf8Encode(replace(s, /\+/g, " "));
  for (let i = 0; i < raw.length; i++) {
    const hex = raw[i] === 0x25 && i + 2 < raw.length ? fromCharCode(raw[i + 1], raw[i + 2]) : "";
    if (regexpExec(/^[0-9A-Fa-f]{2}$/, hex)) {
      append(bytes, parseInt(hex, 16));
      i += 2;
    } else {
      append(bytes, raw[i]);
    }
  }
  return utf8Decode(new Uint8Array(bytes), false, 0);
}

class URLSearchParams {
  #list = [];
  constructor(init) {
    if (init === undefined || init === null) return;
    if (typeof init === "object" && typeof init[Symbol.iterator] === "function") {
      for (const pair of init) {
        const [name, value, ...rest] = pair;
        if (value === undefined || rest.length > 0) throw new TypeError("URLSearchParams expects [name, value] pairs");
        this.append(name, value);
      }
    } else if (typeof init === "object") {
      for (const name of objectKeys(init)) this.append(name, init[name]);
    } else {
      for (const part of replace(String(init), /^\?/, "").split("&")) {
        if (part === "") continue;
        const eq = part.indexOf("=");
        this.append(formUnescape(eq < 0 ? part : slice(part, 0, eq)), eq < 0 ? "" : formUnescape(slice(part, eq + 1)));
      }
    }
  }
  get size() {
    return this.#list.length;
  }
  append(name, value) {
    append(this.#list, [String(name), String(value)]);
  }
  delete(name, value) {
    const keep = (p) => p[0] !== String(name) || (value !== undefined && p[1] !== String(value));
    this.#list = this.#list.filter(keep);
  }
  get(name) {
    const hit = this.#list.find((p) => p[0] === String(name));
    return hit ? hit[1] : null;
  }
  getAll(name) {
    return this.#list.filter((p) => p[0] === String(name)).map((p) => p[1]);
  }
  has(name, value) {
    return this.#list.some((p) => p[0] === String(name) && (value === undefined || p[1] === String(value)));
  }
  set(name, value) {
    const at = this.#list.findIndex((p) => p[0] === String(name));
    if (at < 0) return this.append(name, value);
    this.#list = this.#list.filter((p, i) => i === at || p[0] !== String(name));
    this.#list[at] = [String(name), String(value)];
  }
  sort() {
    this.#list.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  }
  forEach(fn, thisArg) {
    for (const [name, value] of this.#list) fn.call(thisArg, value, name, this);
  }
  *entries() {
    for (const [name, value] of this.#list) yield [name, value];
  }
  *keys() {
    for (const pair of this.#list) yield pair[0];
  }
  *values() {
    for (const pair of this.#list) yield pair[1];
  }
  [Symbol.iterator]() {
    return this.entries();
  }
  toString() {
    let out = "";
    for (let i = 0; i < this.#list.length; i++) {
      out += (i > 0 ? "&" : "") + formEscape(this.#list[i][0]) + "=" + formEscape(this.#list[i][1]);
    }
    return out;
  }
}
setGlobal("URLSearchParams", URLSearchParams);
const searchParamsToString = uncurry(URLSearchParams.prototype.toString);

// ---- structuredClone ------------------------------------------------------

const ERROR_TYPES = { Error, EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError };

function cloneValue(v, seen) {
  if (typeof v === "function" || typeof v === "symbol") {
    throw new DOMException(`structuredClone() cannot copy a ${typeof v}`, "DataCloneError");
  }
  if (v === null || typeof v !== "object") return v;
  if (seen.has(v)) return seen.get(v);
  const keep = (copy) => (seen.set(v, copy), copy);
  if (v instanceof Date) return keep(new Date(v.getTime()));
  if (v instanceof RegExp) return keep(new RegExp(v.source, v.flags));
  if (v instanceof Boolean || v instanceof Number || v instanceof String) return keep(Object(v.valueOf()));
  if (v instanceof ArrayBuffer) return keep(v.slice(0));
  if (isView(v)) {
    const buffer = cloneValue(v.buffer, seen);
    return keep(new v.constructor(buffer, v.byteOffset, v instanceof DataView ? v.byteLength : v.length));
  }
  if (v instanceof Map) {
    const out = keep(new Map());
    for (const [k, e] of v) out.set(cloneValue(k, seen), cloneValue(e, seen));
    return out;
  }
  if (v instanceof Set) {
    const out = keep(new Set());
    for (const e of v) out.add(cloneValue(e, seen));
    return out;
  }
  if (v instanceof Error) {
    const out = keep(new (hasOwn(ERROR_TYPES, v.name) ? ERROR_TYPES[v.name] : Error)(v.message));
    if (hasOwn(v, "cause")) defineProperty(out, "cause", { value: cloneValue(v.cause, seen), writable: true, configurable: true });
    if (typeof v.stack === "string") defineProperty(out, "stack", { value: v.stack, writable: true, configurable: true });
    return out;
  }
  if (v instanceof Promise || v instanceof WeakMap || v instanceof WeakSet || v instanceof WeakRef) {
    throw new DOMException("structuredClone() cannot copy this object", "DataCloneError");
  }
  const out = keep(isArray(v) ? new Array(v.length) : {});
  for (const k of objectKeys(v)) {
    defineProperty(out, k, { value: cloneValue(v[k], seen), writable: true, enumerable: true, configurable: true });
  }
  return out;
}

setGlobal("structuredClone", function structuredClone(value) {
  return cloneValue(value, new Map());
});
