// ctx.conn.<name> for databases: query, queryOne, exec and tx, each taking
// (sql, params) or a tagged template whose interpolations become parameters.

/** Turns a value into what the host binds. Nothing is converted silently. */
function sqlParam(v, where) {
  switch (typeof v) {
    case "string":
    case "boolean":
      return v;
    case "number":
      if (!isFiniteNumber(v)) throw new TypeError(`${where} is ${v}, which SQL cannot store`);
      return v;
    case "bigint":
      return bigintValue(v);
    case "undefined":
      throw new TypeError(`${where} is undefined. Pass null for SQL NULL, or check the name of the variable`);
    case "object":
      break;
    default:
      throw new TypeError(`${where} is a ${typeof v}, which SQL cannot store`);
  }
  if (v === null) return null;
  if (isArray(v)) {
    const out = [];
    for (let i = 0; i < v.length; i++) append(out, sqlParam(v[i], `${where}[${i}]`));
    return out;
  }
  if (v instanceof Date) {
    if (!isFiniteNumber(dateGetTime(v))) throw new TypeError(`${where} is an invalid Date`);
    return dateToISOString(v);
  }
  if (v instanceof Key) throw new TypeError(`${where} is ${describeValue(v)}`);
  if (isThenable(v)) throw new TypeError(`${where} is a promise. Await it before passing it to SQL`);
  const bytes = toBytes(v);
  if (bytes) return bytesMark(bytes);
  return toJSON(v, where); // json, jsonb and text columns
}

/**
 * Finds where in a statement each interpolation sits. Text inside quotes and
 * comments is not SQL, so a parameter there would never be bound; and the
 * script's own placeholders would shift against the generated ones.
 */
function sqlScanner(postgres) {
  let open = ""; // "", "'", '"', "`", "[", "--", "/*" or a dollar quote like $tag$
  let depth = 0; // of nested /* */ (Postgres nests them)
  let escapes = false; // E'…' strings: a backslash escapes the next character

  const word = (c) => regexpExec(/[\w\u0080-\uffff]/, c) !== null;

  function feed(text) {
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      const two = slice(text, i, i + 2);
      if (open === "") {
        const prev = i > 0 ? text[i - 1] : "";
        if (c === "'") {
          open = c;
          escapes = postgres && (prev === "E" || prev === "e") && !(i > 1 && word(text[i - 2]));
        } else if (c === '"' || (!postgres && (c === "`" || c === "["))) {
          open = c;
        } else if (two === "--") {
          open = two;
        } else if (two === "/*") {
          open = two;
          depth = 1;
          i++;
        } else if (postgres && c === "$" && !word(prev)) {
          const tag = regexpExec(/^\$(?:[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*)?\$/, slice(text, i));
          if (tag) {
            open = tag[0];
            i += open.length - 1;
          } else {
            const own = regexpExec(/^\$\d+/, slice(text, i));
            if (own) throw placeholder(own[0]);
          }
        } else if (!postgres) {
          const own = regexpExec(/^(?:\?\d*|[:@$][A-Za-z_]\w*)/, slice(text, i));
          if (own && !(c !== "?" && word(prev))) throw placeholder(own[0]);
        }
      } else if (open === "'") {
        if (escapes && c === "\\") i++;
        else if (c === "'") {
          if (text[i + 1] === "'") i++;
          else open = "";
        }
      } else if (open === "--") {
        if (c === "\n") open = "";
      } else if (open === "/*") {
        if (two === "*/") {
          i++;
          if (--depth === 0) open = "";
        } else if (postgres && two === "/*") {
          i++;
          depth++;
        }
      } else if (open === "[") {
        if (c === "]") open = "";
      } else if (open[0] === "$") {
        if (c === "$" && slice(text, i, i + open.length) === open) {
          i += open.length - 1;
          open = "";
        }
      } else if (c === open) {
        if (text[i + 1] === open) i++;
        else open = "";
      }
    }
  }

  function placeholder(text) {
    return new TypeError(
      `a tagged SQL template numbers its own parameters, so it cannot also contain ${text}. ` +
        "Interpolate the value with ${…}, or call query(sql, params) with parentheses",
    );
  }

  /** Throws when the next interpolation would not be a parameter. */
  function check(n) {
    if (open === "") return;
    if (open === "--" || open === "/*") throw new TypeError(`interpolation ${n} is inside a SQL comment`);
    if (open === '"' || open === "`" || open === "[") {
      throw new TypeError(
        `interpolation ${n} is inside a quoted name: SQL parameters are values, never table or column names. ` +
          "Build such a statement as a string from names you trust and call query(sql, params)",
      );
    }
    throw new TypeError(
      `interpolation ${n} is inside quotes, where SQL does not see a parameter. ` +
        "Remove the quotes and put the rest into the value: LIKE ${`%${text}%`}",
    );
  }

  return { feed, check };
}

/** {sql, params} for a tagged template call. */
function sqlTemplate(strings, values, postgres) {
  const scan = sqlScanner(postgres);
  const params = [];
  let sql = "";
  for (let i = 0; i < strings.raw.length; i++) {
    // The raw text: what the author typed is what the database gets, so
    // LIKE '\_%' and '\d+' keep their backslashes. Only the two escapes a
    // template literal forces on its author are undone.
    const text = replace(strings.raw[i], /\\(`|\$\{)/g, "$1");
    scan.feed(text);
    // Keep "$1" and a digit that follows it apart: together they would name
    // another parameter.
    if (i > 0 && regexpExec(/^\w/, text)) sql += " ";
    sql += text;
    if (i < values.length) {
      scan.check(i + 1);
      append(params, sqlParam(values[i], `interpolation ${i + 1}`));
      sql += postgres ? `$${i + 1}` : "?";
    }
  }
  return { sql, params };
}

function isTemplate(v) {
  return isArray(v) && isArray(v.raw);
}

function sqlArgs(method, args, postgres) {
  const first = args[0];
  if (isTemplate(first)) {
    const values = [];
    for (let i = 1; i < args.length; i++) append(values, args[i]);
    return sqlTemplate(first, values, postgres);
  }
  const sql = str(first, `${method}(sql, params): sql`);
  const params = [];
  if (args[1] !== undefined) {
    if (!isArray(args[1])) throw new TypeError(`${method}(sql, params): params must be an array`);
    for (let i = 0; i < args[1].length; i++) append(params, sqlParam(args[1][i], `params[${i}]`));
  }
  if (args.length > 2) throw new TypeError(`${method}(sql, params) takes the parameters as one array`);
  return { sql, params };
}

function sqlExecutor(conn, postgres, tx) {
  const run = (op, method, args) => {
    const { sql, params } = sqlArgs(method, args, postgres);
    return call(op, { conn, tx, sql, params }, true);
  };
  return {
    query: (...args) => run("sql.query", "query", args),
    queryOne: (...args) => {
      const rows = run("sql.query", "queryOne", args);
      return rows.length > 0 ? rows[0] : null;
    },
    exec: (...args) => run("sql.exec", "exec", args),
  };
}

function sqlConnection(conn, type) {
  const postgres = type === "postgres";
  const db = sqlExecutor(conn, postgres);
  db.type = type;
  db.tx = function (fn) {
    if (typeof fn !== "function") throw new TypeError("tx(fn) expects a function");
    const id = call("sql.begin", { conn });
    let result;
    try {
      result = fn(strict(sqlExecutor(conn, postgres, id), `the transaction of ctx.conn.${conn}`));
      if (isThenable(result)) {
        throw new TypeError("tx(fn): fn must not be async. Host calls block, so nothing inside needs await");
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
  return strict(db, `ctx.conn.${conn}`);
}
