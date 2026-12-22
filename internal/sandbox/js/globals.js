// Runs first. Takes the host entry point out of the script's reach, removes
// what the engine ships with but a hook cannot use, and keeps private copies
// of the built-ins the rest of the runtime relies on: a script may replace
// JSON.parse or Array.prototype.push, and host calls must still work.

// Shadows the globals for all of the runtime.
const {
  Array, ArrayBuffer, Boolean, DataView, Date, DOMException, Error, EvalError, Function, InternalError, Map, Number, Object, Promise, Proxy,
  RangeError, ReferenceError, RegExp, Set, String, Symbol, SyntaxError, TypeError, Uint8Array, URIError, WeakMap,
  WeakRef, WeakSet, encodeURIComponent, parseInt,
} = globalThis;

// What the library exports is a script function that runs handler.call(…) on
// every call. A script that replaced Function.prototype.call would break host
// calls that way, and be handed the raw handler. So it is called once with a
// stand-in that keeps what it passes, and bound without the detour.
const hostCall = (() => {
  const call = Function.prototype.call;
  const wrapped = globalThis.__bridgerr_host;
  delete globalThis.__bridgerr_host;
  let bound;
  Function.prototype.call = function (self, ...handles) {
    bound = [this, undefined, ...handles];
  };
  try {
    wrapped();
  } finally {
    Function.prototype.call = call;
  }
  return Function.prototype.bind.apply(call, bound);
})();

for (const name of ["std", "os", "bjson", "navigator", "print", "scriptArgs", "gc", "QJS_PROXY_VALUE"]) {
  delete globalThis[name];
}

const jsonParse = JSON.parse;
const jsonStringify = JSON.stringify;
const {
  create: objectCreate,
  defineProperty,
  freeze,
  getPrototypeOf,
  hasOwn,
  isFrozen,
  keys: objectKeys,
  prototype: objectPrototype,
} = Object;
const isArray = Array.isArray;
const isView = ArrayBuffer.isView;
const isFiniteNumber = Number.isFinite;
const isInteger = Number.isInteger;
const fromCharCode = String.fromCharCode;

// uncurry(fn)(self, ...args) calls the method captured now, whatever the
// script later puts on the prototype.
const uncurry = Function.prototype.bind.bind(Function.prototype.call);
const join = uncurry(Array.prototype.join);
const charCodeAt = uncurry(String.prototype.charCodeAt);
const slice = uncurry(String.prototype.slice);
const toLowerCase = uncurry(String.prototype.toLowerCase);
const toUpperCase = uncurry(String.prototype.toUpperCase);
const includes = uncurry(String.prototype.includes);
const replace = uncurry(String.prototype.replace);
const regexpExec = uncurry(RegExp.prototype.exec);
const promiseThen = uncurry(Promise.prototype.then);
const dateToISOString = uncurry(Date.prototype.toISOString);
const dateGetTime = uncurry(Date.prototype.getTime);

function append(list, value) {
  // Not push(): see above. defineProperty also ignores setters a script may
  // have put on Array.prototype.
  defineProperty(list, list.length, { value, writable: true, enumerable: true, configurable: true });
}

function setGlobal(name, value) {
  defineProperty(globalThis, name, { value, writable: false, enumerable: false, configurable: false });
}

function isThenable(v) {
  return v !== null && typeof v === "object" && typeof v.then === "function";
}

/** The bytes of a typed array, DataView or ArrayBuffer, or null. */
function toBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  return null;
}

// ---- time -----------------------------------------------------------------
// A hook is one uninterrupted run: host calls block, and nothing is left to
// wake it up later. A timer would either never fire or hold a sandbox slot
// while it sleeps, so asking for one is an error with an explanation.

function noTimer(name) {
  const fn = {
    [name]() {
      throw new TypeError(
        `${name}() is not available: a hook runs to completion and has no event loop to wait on. ` +
          "Host calls (SQL, HTTP, crypto) already block until they are done.",
      );
    },
  }[name];
  setGlobal(name, fn);
}
delete globalThis.setTimeout;
delete globalThis.setInterval;
delete globalThis.clearTimeout;
delete globalThis.clearInterval;
noTimer("setTimeout");
noTimer("setInterval");
// No timer can exist, so there is nothing to clear.
setGlobal("clearTimeout", function clearTimeout() {});
setGlobal("clearInterval", function clearInterval() {});

{
  // A monotonic clock for measuring, and nothing else.
  const engine = globalThis.performance;
  const now = engine.now.bind(engine);
  delete globalThis.performance;
  setGlobal("performance", freeze({ now: () => now() }));
}
