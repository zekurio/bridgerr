package sandbox

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestTaggedSQL(t *testing.T) {
	pg := &fakeDB{name: "pg", kind: "postgres"}
	lite := &fakeDB{name: "lite", kind: "sqlite"}
	runJS(t, "const { pg, lite } = ctx.conn;\n"+
		"const name = \"o'brien\", id = 7, tags = ['a', 'b'];\n"+
		"pg.query`SELECT * FROM users WHERE name = ${name} AND id = ${id}`;\n"+
		"lite.queryOne`SELECT * FROM users WHERE name = ${name} AND id = ${id}`;\n"+
		"pg.exec`UPDATE t SET at = ${new Date(0)}::timestamptz, tags = ${tags}::text[] WHERE id = ANY(${[1, 2]})`;\n"+
		"pg.tx((tx) => { tx.exec`DELETE FROM a WHERE id = ${id}`; tx.exec`DELETE FROM b`; });\n"+
		// raw text: what is typed is what the database gets
		"pg.query`SELECT ${1} WHERE a LIKE '\\_%' AND b ~ '\\d+' AND c = E'it\\'s' AND d = 'it''s'`;\n"+
		"pg.query`SELECT \\`x\\`, ${1}`;\n"+
		// a digit after an interpolation must not become part of its number
		"pg.query`SELECT ${1}0`;\n"+
		"lite.exec`INSERT INTO t VALUES (${null}, ${true}, ${10n}, ${{ a: 1 }}, ${new Uint8Array([1, 2])})`;\n"+
		"return { externalId: 'x' };", withConns(pg, lite))
	wantCalls(t, pg,
		`SELECT * FROM users WHERE name = $1 AND id = $2 <- ["o'brien",7]`,
		`UPDATE t SET at = $1::timestamptz, tags = $2::text[] WHERE id = ANY($3) <- ["1970-01-01T00:00:00.000Z",["a","b"],[1,2]]`,
		`DELETE FROM a WHERE id = $1 <- [7]`,
		`DELETE FROM b <- []`,
		`SELECT $1 WHERE a LIKE '\_%' AND b ~ '\d+' AND c = E'it\'s' AND d = 'it''s' <- [1]`,
		"SELECT `x`, $1 <- [1]",
		`SELECT $1 0 <- [1]`,
	)
	wantCalls(t, lite,
		`SELECT * FROM users WHERE name = ? AND id = ? <- ["o'brien",7]`,
		`INSERT INTO t VALUES (?, ?, ?, ?, ?) <- [null,true,10,"{\"a\":1}",{"$bytes":"AQI="}]`,
	)
	if pg.begun != 1 || strings.Join(pg.ended, ",") != "commit" {
		t.Errorf("transactions: %d begun, %v", pg.begun, pg.ended)
	}
}

// A template that would not do what it looks like never reaches the database.
func TestTaggedSQLMistakes(t *testing.T) {
	pg := &fakeDB{name: "pg", kind: "postgres"}
	lite := &fakeDB{name: "lite", kind: "sqlite"}
	runJS(t, "const { pg, lite } = ctx.conn; const x = 1; let u;\n"+
		"throws(() => pg.query`SELECT ${u}`, 'interpolation 1 is undefined');\n"+
		"throws(() => pg.query`SELECT ${x}, ${[1, u]}`, 'interpolation 2[1] is undefined');\n"+
		"throws(() => pg.query`SELECT ${NaN}`, 'NaN');\n"+
		"throws(() => pg.query`SELECT ${() => 1}`, 'function');\n"+
		"throws(() => pg.query`SELECT ${Promise.resolve(1)}`, 'promise');\n"+
		"throws(() => pg.query`SELECT ${new Date(NaN)}`, 'invalid Date');\n"+
		"throws(() => pg.query`SELECT ${ctx.keys.k}`, 'works only as the key of');\n"+
		"throws(() => pg.query`SELECT $1, ${x}`, 'cannot also contain $1');\n"+
		"throws(() => lite.query`SELECT ?, ${x}`, 'cannot also contain ?');\n"+
		"throws(() => lite.query`SELECT :name, ${x}`, 'cannot also contain :name');\n"+
		"throws(() => pg.query`SELECT 1 WHERE a LIKE '%${x}%'`, 'inside quotes');\n"+
		"throws(() => pg.query`SELECT $$ ${x} $$`, 'inside quotes');\n"+
		"throws(() => pg.query`SELECT * FROM \"${x}\"`, 'inside a quoted name');\n"+
		"throws(() => lite.query`SELECT * FROM [${x}]`, 'inside a quoted name');\n"+
		"throws(() => pg.query`SELECT 1 -- ${x}`, 'inside a SQL comment');\n"+
		"throws(() => pg.query`SELECT 1 /* a /* b */ ${x} */`, 'inside a SQL comment');\n"+
		"throws(() => pg.query('SELECT $1', x), 'must be an array');\n"+
		"throws(() => pg.query('SELECT $1, $2', [x], x), 'one array');\n"+
		"throws(() => pg.query('SELECT $1', [u]), 'params[0] is undefined');\n"+
		"throws(() => pg.query(), 'must be a string');\n"+
		"throws(() => pg.tx(async (tx) => {}), 'must not be async');\n"+
		"return { externalId: 'x' };", func(inv *Invocation) {
		withConns(pg, lite)(inv)
		inv.Keys = map[string][]byte{"k": []byte("material")}
	})
	wantCalls(t, pg)
	wantCalls(t, lite)
	if got := strings.Join(pg.ended, ","); got != "rollback" {
		t.Errorf("async tx: %s", got)
	}
}

// Placeholder lookalikes in strings, casts, JSON operators and dollar quotes
// are none of the scanner's business.
func TestTaggedSQLLookalikes(t *testing.T) {
	pg := &fakeDB{name: "pg", kind: "postgres"}
	lite := &fakeDB{name: "lite", kind: "sqlite"}
	runJS(t, "const { pg, lite } = ctx.conn;\n"+
		"pg.query`SELECT '$1', data ? 'k', a::int, $tag$ it's $1 $tag$, ${1} -- $1\n`;\n"+
		"pg.query`SELECT /* ' /* $1 */ \" */ ${1}`;\n"+
		"lite.query`SELECT 'a?', a.b, '12:30', \"x?\", ${1} /* ? */`;\n"+
		"return { externalId: 'x' };", withConns(pg, lite))
	if len(pg.calls) != 2 || len(lite.calls) != 1 {
		t.Errorf("pg %q lite %q", pg.calls, lite.calls)
	}
}

func TestPath(t *testing.T) {
	runJS(t, "eq(path`/users/${'a/b ?#%é'}/x`, '/users/a%2Fb%20%3F%23%25%C3%A9/x');\n"+
		"eq(path`/users/${7}?v=${true}`, '/users/7?v=true');\n"+
		"eq(path`/files/v${'..'}`, '/files/v..');\n"+
		"throws(() => path`/users/${''}`, 'is empty');\n"+
		"throws(() => path`/users/${undefined}`, 'not undefined');\n"+
		"throws(() => path`/users/${null}`, 'not null');\n"+
		"throws(() => path`/users/${{}}`, 'not an object');\n"+
		"throws(() => path`/users/${'..'}`, 'is not a name');\n"+
		"throws(() => path`/users/${'.'}/x`, 'is not a name');\n"+
		"throws(() => path('/users/1'), 'template tag');\n"+
		"return { externalId: 'x' };", nil)
}

func TestHTTP(t *testing.T) {
	api := &fakeAPI{status: 409, body: `{"error":"name  taken"}`}
	runJS(t, `const { api } = ctx.conn;
	const r = api.post("/users", { json: { a: 1n }, query: { q: ["a b", 2], skip: undefined, none: null }, headers: { "X-A": 1 } });
	eq([r.status, r.ok, r.json.error], [409, false, "name  taken"]);
	eq(api.get("/x", { expect: [200, 409] }).status, 409);
	const e = throws(() => api.get("/x", { expect: 200 }), 'GET /x answered 409, expected 200: {"error":"name taken"}');
	eq([e instanceof HttpError, e instanceof Error, e.name, e.status, e.response.json.error], [true, true, "HttpError", 409, "name  taken"]);
	throws(() => api.get("/x", { expect: [200, 201] }), "expected 200 or 201");
	throws(() => api.get("/x", { expect: "200" }), "expect must be a status code");
	throws(() => api.get("/x", { expect: [] }), "at least one");
	throws(() => api.get("/x", { throwOnError: true }), 'unknown option "throwOnError"');
	throws(() => api.post("/x", { json: {}, body: "" }), "only one of json, form and body");
	throws(() => api.post("/x", { json: { a: new Uint8Array(2) } }), "contains a Uint8Array");
	throws(() => api.post("/x", { form: { a: {} } }), "form.a must be a string, number or boolean");
	throws(() => api.get(7), "path must be a string");
	return { externalId: "x" };`, withConns(api))
	runJS(t, `ctx.conn.api.request("put", "/u", { form: { a: "1 &", b: [2, true] }, query: new URLSearchParams("x=1&x=2") }); return { externalId: "x" };`, withConns(api))
	got := api.last
	if got.Method != "PUT" || got.Path != "/u" || string(got.Body) != "a=1+%26&b=2&b=true" || got.Headers["Content-Type"] != "application/x-www-form-urlencoded" || strings.Join(got.Query["x"], ",") != "1,2" {
		t.Errorf("request = %+v body %s", got, got.Body)
	}
	runJS(t, `ctx.conn.api.post("/u", { json: null, headers: { "content-type": "application/merge-patch+json" } }); return { externalId: "x" };`, withConns(api))
	if got := api.last; string(got.Body) != "null" || len(got.Headers) != 1 {
		t.Errorf("request = %+v body %s", got, got.Body)
	}
}

const requiresSource = `import { defineAdapter } from "bridgerr";
export default defineAdapter({
	requires: {
		connections: { db: ["postgres", "sqlite"], api: "http" },
		settings: {
			table: { type: "string", default: "users", description: "Table that holds the accounts." },
			quota: { type: "number", description: "Bytes per account." },
			beta: { type: "boolean", optional: true },
			roles: { type: "string[]", default: ["user"] },
			map: { type: "object", optional: true },
		},
		keys: ["hmac"],
	},
	register(ctx) {
		ctx.settings.roles.push;
		return { externalId: "x", info: { s: JSON.stringify(ctx.settings), frozen: Object.isFrozen(ctx.settings) && Object.isFrozen(ctx.settings.roles) } };
	},
});`

func TestRequires(t *testing.T) {
	a, err := newRT().ParseAdapter(context.Background(), "a.js", requiresSource)
	if err != nil {
		t.Fatal(err)
	}
	r := a.Requires
	if r == nil || strings.Join(r.Connections["db"], ",") != "postgres,sqlite" || strings.Join(r.Connections["api"], ",") != "http" || strings.Join(r.Keys, ",") != "hmac" {
		t.Fatalf("requires = %+v", r)
	}
	if s := r.Settings["table"]; s.Required() || s.Default != "users" || s.Description == "" {
		t.Errorf("table = %+v", s)
	}
	if !r.Settings["quota"].Required() || r.Settings["beta"].Required() {
		t.Errorf("settings = %+v", r.Settings)
	}

	good := Bindings{
		Path: "services.app", Connections: map[string]string{"db": "sqlite", "api": "http", "extra": "http"},
		Settings: map[string]any{"quota": 5, "beta": false, "map": map[string]any{"a": 1}}, Keys: []string{"hmac", "other"},
	}
	if problems, warnings := a.CheckBindings(good); len(problems)+len(warnings) != 0 {
		t.Errorf("good bindings: %q %q", problems, warnings)
	}
	problems, warnings := a.CheckBindings(Bindings{
		Path: "services.app", Connections: map[string]string{"api": "postgres"},
		Settings: map[string]any{"tabel": "x", "beta": "yes", "roles": []any{"a", 1}, "table": nil},
	})
	want := []string{
		"services.app.connections.api is a connection of type postgres: the adapter needs http",
		"services.app.connections.db is missing: the adapter needs a connection of type postgres or sqlite under that name",
		"services.app.settings.beta must be a boolean, not a string",
		"services.app.settings.quota is missing: the adapter needs a number (Bytes per account)",
		"services.app.settings.roles must be a list of strings, not a list",
		"services.app.keys.hmac is missing: the adapter signs with a key of that name, e.g. keys: { hmac: { file: /path/to/secret } }",
	}
	if got := strings.Join(problems, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("problems:\n%s", got)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "services.app.settings.tabel is not a setting") || !strings.Contains(warnings[0], "table") {
		t.Errorf("warnings = %q", warnings)
	}

	// Defaults fill what the YAML leaves out, and only that.
	out := exec(t, newRT(), HookRegister, requiresSource, func(inv *Invocation) {
		inv.Service.Settings = map[string]any{"quota": 5, "table": nil, "beta": nil}
	})
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if got := string(out.Result); !strings.Contains(got, `{\"quota\":5,\"table\":\"users\",\"roles\":[\"user\"]}`) || !strings.Contains(got, `"frozen":true`) {
		t.Errorf("settings = %s", got)
	}

	// The named-export style, and no declaration at all.
	a, err = newRT().ParseAdapter(context.Background(), "a.js", `export const requires = { keys: ["k"] }; export function register() {}`)
	if err != nil || a.Requires == nil || a.Requires.Keys[0] != "k" {
		t.Errorf("named export: %+v %v", a, err)
	}
	a, err = newRT().ParseAdapter(context.Background(), "a.js", `export function register() {}`)
	if err != nil || a.Requires != nil {
		t.Errorf("no requires: %+v %v", a, err)
	}
	if p, w := a.CheckBindings(Bindings{Settings: map[string]any{"x": 1}}); len(p)+len(w) != 0 {
		t.Errorf("an adapter without requires was checked: %q %q", p, w)
	}
}

func TestMalformedAdapterDefinitions(t *testing.T) {
	for src, want := range map[string]string{
		`requires: []`:                                                                                "requires must be an object",
		`requires: { connection: {} }`:                                                                `requires: unknown key "connection" (known: connections, settings, keys). Did you mean "connections"?`,
		`requires: { connections: { db: "mysql" } }`:                                                  `requires.connections.db must be "postgres"`,
		`requires: { connections: { db: [] } }`:                                                       `requires.connections.db must be "postgres"`,
		`requires: { connections: { "a-b": "http" } }`:                                                "requires.connections.a-b: the name must be an identifier",
		`requires: { settings: { a: "string" } }`:                                                     `requires.settings.a must be an object`,
		`requires: { settings: { a: { type: "int" } } }`:                                              "requires.settings.a.type must be one of string",
		`requires: { settings: { a: { type: "number", default: "5" } } }`:                             "requires.settings.a.default must be a number, not a string",
		`requires: { settings: { a: { type: "number", required: true } } }`:                           `requires.settings.a: unknown key "required"`,
		`requires: { settings: { a: { type: "number", optional: 1 } } }`:                              "requires.settings.a.optional must be true or false",
		`requires: { keys: "hmac" }`:                                                                  "requires.keys must be an array",
		`registr() {}`:                                                                                `the adapter has an unknown key "registr"`,
		`status: true`:                                                                                "export `status` must be a function",
		`requires: { settings: { a: { type: "string", description: [] } } }`:                          "description must be a string",
		`requires: { connections: ["db"] }`:                                                           "requires.connections must be an object",
		`actions: { a: { label: "x", run() {}, inputs: [{ name: "n", label: 1 }]}}`:                   "label must be a non-empty string",
		`actions: { a: { label: "x", run() {}, input: [] } }`:                                         `actions.a: unknown key "input" (known: label, description, confirm, dangerous, inputs, run). Did you mean "inputs"?`,
		`actions: { a: { label: "x", run() {}, inputs: [{ name: "n", label: "N", minlength: 1 }] } }`: `actions.a.inputs[0]: unknown key "minlength"`,
		`actions: { a: { label: "x", run() {}, inputs: [{ id: "n", label: "N" }] } }`:                 `actions.a.inputs[0]: unknown key "id"`,
		`actions: { a: { label: "x", run() {}, inputs: [{ name: "n", label: "N", type: "select", options: [{ value: "a", text: "A" }] }] } }`: `actions.a.inputs[0]: options[]: unknown key "text" (known: value, label)`,
	} {
		_, err := newRT().ParseAdapter(context.Background(), "a.js", `export default { register() {}, `+src+` };`)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", src, err, want)
		}
	}
	for src, want := range map[string]string{
		`export default function register() {}`:                                "must be an adapter object, not a function",
		`export default null; export function register() {}`:                   "must be an adapter object, not null",
		`import "bridgerr"; export default Promise.resolve({ register() {} })`: "must export a register",
	} {
		_, err := newRT().ParseAdapter(context.Background(), "a.js", src)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", src, err, want)
		}
	}
}

func TestFindChangesNothing(t *testing.T) {
	db := &fakeDB{name: "db", kind: "sqlite", rows: []map[string]any{{"id": 5}}}
	src := func(body string) string {
		return "export function register() {} export function find(ctx) { const { db } = ctx.conn; " + body + " }"
	}
	out := exec(t, newRT(), HookFind, src("const r = db.queryOne`SELECT id`; return { externalId: String(r.id) };"), withConns(db))
	if out.Err != nil || string(out.Result) != `{"externalId":"5"}` {
		t.Fatalf("%s %v", out.Result, out.Err)
	}
	for _, body := range []string{"db.exec`DELETE FROM users`;", "db.tx((tx) => tx.exec`DELETE FROM users`);"} {
		out = exec(t, newRT(), HookFind, src(body), withConns(db))
		if out.Err == nil || !strings.Contains(out.Err.Message, "find(ctx) must not change anything") {
			t.Errorf("%s: %v", body, out.Err)
		}
	}
	if len(db.calls) != 1 {
		t.Errorf("find changed something: %q", db.calls)
	}
}

func TestInfoKeepsItsOrder(t *testing.T) {
	keys := []string{"Username", "Email", "Zone", "Admin", "_id", "Quota"}
	var fields []string
	for i, k := range keys {
		fields = append(fields, fmt.Sprintf("%q: %d", k, i))
	}
	out := runJS(t, "return { externalId: 'x', info: {"+strings.Join(fields, ",")+"} };", nil)
	last := -1
	for _, k := range keys {
		at := strings.Index(string(out.Result), `"`+k+`"`)
		if at < last {
			t.Fatalf("info was reordered: %s", out.Result)
		}
		last = at
	}
}
