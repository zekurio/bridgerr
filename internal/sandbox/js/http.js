// ctx.conn.<name> for HTTP APIs, and the path`…` helper.

const REQUEST_OPTIONS = ["query", "headers", "json", "form", "body", "expect"];

function scalar(v, where) {
  if (typeof v === "string" || typeof v === "boolean" || typeof v === "bigint") return `${v}`;
  if (typeof v === "number" && isFiniteNumber(v)) return `${v}`;
  throw new TypeError(`${where} must be a string, number or boolean, not ${describeValue(v)}`);
}

/** Null and undefined entries are left out, so optional values need no if. */
function pairs(source, where) {
  const out = [];
  if (source instanceof URLSearchParams) {
    for (const pair of source) append(out, pair);
    return out;
  }
  if (source === null || typeof source !== "object" || isArray(source)) throw new TypeError(`${where} must be an object`);
  const keys = objectKeys(source);
  for (let i = 0; i < keys.length; i++) {
    const v = source[keys[i]];
    if (v === undefined || v === null) continue;
    const list = isArray(v) ? v : [v];
    for (let j = 0; j < list.length; j++) append(out, [keys[i], scalar(list[j], `${where}.${keys[i]}`)]);
  }
  return out;
}

function expected(expect, where) {
  if (expect === undefined) return null;
  const list = isArray(expect) ? expect : [expect];
  for (let i = 0; i < list.length; i++) {
    if (!isInteger(list[i]) || list[i] < 100 || list[i] > 599) {
      throw new TypeError(`${where}: expect must be a status code or an array of status codes, e.g. [200, 201]`);
    }
  }
  if (list.length === 0) throw new TypeError(`${where}: expect must name at least one status code`);
  return list;
}

function httpRequest(conn, method, path, options) {
  const verb = toUpperCase(str(method, "method"));
  const where = `${verb} ${str(path, "path")}`;
  const o = checkOptions(options, REQUEST_OPTIONS, where);
  const expect = expected(o.expect, where);
  const payload = { conn, method: verb, path };
  if (o.query !== undefined) payload.query = pairs(o.query, "query");
  if (o.headers !== undefined) payload.headers = pairs(o.headers, "headers");
  if ((o.json !== undefined) + (o.form !== undefined) + (o.body !== undefined) > 1) {
    throw new TypeError(`${where}: use only one of json, form and body`);
  }
  if (o.json !== undefined) {
    payload.body = toJSON(o.json, "json");
    payload.contentType = "application/json";
  } else if (o.form !== undefined) {
    payload.body = searchParamsToString(new URLSearchParams(pairs(o.form, "form")));
    payload.contentType = "application/x-www-form-urlencoded";
  } else if (o.body !== undefined) {
    payload.body = str(o.body, "body");
  }
  const res = call("http.request", payload);
  const type = hasOwn(res.headers, "content-type") ? toLowerCase(res.headers["content-type"]) : "";
  let json;
  if (res.body !== "" && includes(type, "json")) {
    try {
      json = jsonParse(res.body);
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
  if (expect !== null) {
    let met = false;
    for (let i = 0; i < expect.length; i++) met = met || expect[i] === res.status;
    if (!met) {
      const said = res.excerpt === "" ? "" : `: ${res.excerpt}`;
      throw new HttpError(`${where} answered ${res.status}, expected ${join(expect, " or ")}${said}`, out);
    }
  }
  return out;
}

function httpConnection(conn) {
  const verb = (method) => (path, options) => httpRequest(conn, method, path, options);
  const api = {
    type: "http",
    request: (method, path, options) => httpRequest(conn, method, path, options),
    get: verb("GET"),
    post: verb("POST"),
    put: verb("PUT"),
    patch: verb("PATCH"),
    delete: verb("DELETE"),
  };
  return strict(api, `ctx.conn.${conn}`);
}

/**
 * path`/users/${id}`: each interpolation becomes exactly one path segment (or
 * part of one). Values that would change which resource is addressed throw:
 * an empty id turns DELETE /users/${id} into DELETE /users/.
 */
function path(strings, ...values) {
  if (!isTemplate(strings)) throw new TypeError("path is a template tag: write path`/users/${id}`");
  let out = strings[0];
  for (let i = 0; i < values.length; i++) {
    const text = scalar(values[i], `path: interpolation ${i + 1}`);
    if (text === "") throw new TypeError(`path: interpolation ${i + 1} is empty`);
    const whole = out[out.length - 1] === "/" && (strings[i + 1] === "" || includes("/?#", strings[i + 1][0]));
    if (whole && (text === "." || text === "..")) throw new TypeError(`path: interpolation ${i + 1} is "${text}", which is not a name`);
    out += encodeURIComponent(text) + strings[i + 1];
  }
  return out;
}
