// The entry point: Go calls main(namespace) with the adapter module's
// exports and gets JSON back.

const HOOKS = ["options", "register", "update", "suspend", "resume", "delete", "status", "find"];

/** Named exports win over the default object; both may be used together. */
function resolveAdapter(ns) {
  const adapter = objectCreate(null);
  const def = ns.default;
  if (def !== null && typeof def === "object") {
    const keys = objectKeys(def);
    for (let i = 0; i < keys.length; i++) adapter[keys[i]] = def[keys[i]];
  }
  const names = objectKeys(ns);
  for (let i = 0; i < names.length; i++) if (names[i] !== "default") adapter[names[i]] = ns[names[i]];
  return adapter;
}

/** What the adapter exports, for Go to validate. */
function describe(ns, adapter) {
  const hooks = [];
  const actions = [];
  const problems = [];
  for (let i = 0; i < HOOKS.length; i++) {
    const hook = adapter[HOOKS[i]];
    if (typeof hook === "function") append(hooks, HOOKS[i]);
    else if (hook !== undefined) append(problems, `export \`${HOOKS[i]}\` must be a function`);
  }

  const def = ns.default;
  if (def !== undefined && (def === null || typeof def !== "object" || isArray(def))) {
    append(problems, `the default export must be an adapter object, not ${typeof def === "function" ? "a function" : describeValue(def)}`);
  }

  if (adapter.actions !== undefined && adapter.actions !== null) {
    if (typeof adapter.actions !== "object" || isArray(adapter.actions)) {
      append(problems, "export `actions` must be an object keyed by action id");
    } else {
      const ids = objectKeys(adapter.actions);
      for (let i = 0; i < ids.length; i++) {
        const a = adapter.actions[ids[i]];
        if (a === null || typeof a !== "object") {
          append(problems, `actions.${ids[i]} must be an object`);
          continue;
        }
        append(actions, {
          id: ids[i],
          keys: objectKeys(a),
          label: a.label,
          description: a.description,
          confirm: a.confirm,
          dangerous: a.dangerous,
          inputs: a.inputs,
          hasRun: typeof a.run === "function",
        });
      }
    }
  }
  // A named export may be anything (a helper for tests, say), so only the
  // keys of the default object are checked.
  const keys = def !== null && typeof def === "object" ? objectKeys(def) : [];
  return { keys, hooks, actions, problems, requires: adapter.requires };
}

function deepFreeze(v) {
  if (v !== null && typeof v === "object" && !isFrozen(v)) {
    freeze(v);
    const keys = objectKeys(v);
    for (let i = 0; i < keys.length; i++) deepFreeze(v[keys[i]]);
  }
  return v;
}

/** The YAML settings with the declared defaults filled in. */
function withDefaults(settings, requires) {
  const declared = requires !== null && typeof requires === "object" ? requires.settings : undefined;
  if (declared !== null && typeof declared === "object") {
    const names = objectKeys(declared);
    for (let i = 0; i < names.length; i++) {
      const spec = declared[names[i]];
      if (hasOwn(settings, names[i]) && settings[names[i]] !== null) continue;
      delete settings[names[i]]; // `quota:` without a value is as good as no quota
      if (spec !== null && typeof spec === "object" && spec.default !== undefined) {
        // A copy: freezing ctx.settings must not freeze the declaration.
        defineProperty(settings, names[i], {
          value: jsonParse(jsonStringify(spec.default)),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
  }
  return settings;
}

const settingsOf = (inv, adapter) => deepFreeze(withDefaults(inv.settings, adapter.requires));

function buildContext(inv, adapter) {
  const conn = objectCreate(null);
  for (let i = 0; i < inv.conns.length; i++) {
    const c = inv.conns[i];
    conn[c.name] = c.type === "http" ? httpConnection(c.name) : sqlConnection(c.name, c.type);
  }
  const keys = objectCreate(null);
  for (let i = 0; i < inv.keys.length; i++) keys[inv.keys[i]] = new Key(inv.keys[i]);
  return freeze({
    user: deepFreeze(inv.user),
    options: deepFreeze(inv.options),
    prevOptions: deepFreeze(inv.prevOptions),
    input: deepFreeze(inv.input),
    link: deepFreeze(inv.link),
    settings: settingsOf(inv, adapter),
    service: deepFreeze(inv.service),
    event: inv.event,
    conn: strict(conn, "ctx.conn"),
    keys: freeze(keys),
    crypto,
    log,
  });
}

function runHook(ns) {
  const inv = call("init");
  const adapter = resolveAdapter(ns);
  if (inv.hook === "describe") return describe(ns, adapter);
  if (inv.hook === "options") {
    const user = deepFreeze(inv.user);
    if (typeof adapter.options !== "function") return { username: user.username, email: user.email, name: user.name };
    const result = adapter.options(user, freeze({ settings: settingsOf(inv, adapter) }));
    if (isThenable(result)) throw new TypeError("options(user) must be synchronous and return a plain object");
    return result;
  }
  const ctx = buildContext(inv, adapter);
  if (inv.hook === "action") {
    const actions = adapter.actions;
    const action = actions !== null && typeof actions === "object" && hasOwn(actions, inv.action) ? actions[inv.action] : undefined;
    if (action === null || typeof action !== "object" || typeof action.run !== "function") {
      throw new Error(`adapter has no action "${inv.action}"`);
    }
    return action.run(ctx);
  }
  if (typeof adapter[inv.hook] !== "function") throw new Error(`adapter does not export ${inv.hook}()`);
  return adapter[inv.hook](ctx);
}

defineProperty(globalThis, "__bridgerr_sdk", {
  value: freeze({ defineAdapter: (adapter) => adapter, path, UserError, AccountMissingError, HttpError, SqlError }),
  configurable: true,
});

// ---- errors ---------------------------------------------------------------

function errorField(e, name) {
  try {
    const v = e[name];
    // Go keeps less than this. Cutting here spares a hook that throws
    // megabytes the time to copy them.
    return v === undefined || v === null ? "" : slice(`${v}`, 0, 10000);
  } catch (_) {
    return "";
  }
}

function describeError(e, depth) {
  if (!(e instanceof Error)) {
    let text;
    try {
      text = typeof e === "string" ? e : jsonStringify(e);
    } catch (_) {
      text = describeValue(e);
    }
    return { name: "Error", message: `${depth === 0 ? "adapter threw a non-Error value: " : ""}${text}`, stack: "" };
  }
  let type = "";
  try {
    type = getPrototypeOf(e).constructor.name;
  } catch (_) {
    // the name of the class only helps to pick the right stack frame
  }
  const out = {
    name: errorField(e, "name") || "Error",
    type: typeof type === "string" ? type : "",
    message: errorField(e, "message"),
    stack: errorField(e, "stack"),
    code: errorField(e, "code"),
    user: e instanceof UserError,
    missing: e instanceof AccountMissingError,
  };
  let cause;
  try {
    cause = e.cause;
  } catch (_) {
    cause = undefined;
  }
  if (cause !== undefined && cause !== null && depth < 5) out.cause = describeError(cause, depth + 1);
  return out;
}

function success(value) {
  // toJSON gives undefined for a function or symbol; "null" then reads as
  // "returned nothing", which is what every hook check reports clearly.
  return `{"ok":${toJSON(value, "the result") ?? "null"}}`;
}

function failure(e) {
  try {
    return jsonStringify({ err: describeError(e, 0) });
  } catch (_) {
    return '{"err":{"name":"Error","message":"adapter threw an error that cannot be described","stack":""}}';
  }
}

/**
 * Runs the hook and returns take(). A promise settles while Go drains the
 * job queue; take() then returns the outcome, or undefined when the promise
 * is still pending and nothing is left that could settle it.
 */
return function main(ns) {
  let outcome;
  const settle = (fn) => (value) => {
    try {
      outcome = fn(value);
    } catch (e) {
      outcome = failure(e);
    }
  };
  try {
    const result = runHook(ns);
    if (result instanceof Promise) promiseThen(result, settle(success), settle(failure));
    else if (isThenable(result)) result.then(settle(success), settle(failure));
    else settle(success)(result);
  } catch (e) {
    outcome = failure(e);
  }
  return () => outcome;
};
