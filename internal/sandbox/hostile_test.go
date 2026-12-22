package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fastschema/qjs"

	"github.com/zekurio/bridgerr/internal/connector"
)

// A script, or a library bundled into one, may replace any built-in. Host
// calls and the hook's result must not depend on them.
func TestReplacedBuiltinsDoNotReachTheRuntime(t *testing.T) {
	db := &fakeDB{name: "db", kind: "sqlite", rows: []map[string]any{{"id": 1, "data": map[string]any{"$bytes": "AQI="}}}}
	api := &fakeAPI{status: 200, body: `{"a":1}`}
	src := `
	const evil = () => { throw new Error("replaced built-in was called"); };
	JSON.parse = evil; JSON.stringify = evil;
	Object.keys = evil; Object.freeze = evil; Object.defineProperty = evil; Object.hasOwn = evil; Object.isFrozen = evil;
	Array.isArray = evil; ArrayBuffer.isView = evil; Number.isFinite = evil; Number.isInteger = evil;
	for (const name of ["push", "map", "join", "slice", "forEach", "includes", "concat"]) Array.prototype[name] = evil;
	for (const name of ["charCodeAt", "slice", "toLowerCase", "toUpperCase", "includes", "split"]) String.prototype[name] = evil;
	Promise.prototype.then = evil; Date.prototype.toISOString = evil; Function.prototype.call = evil; Function.prototype.apply = evil; Function.prototype.bind = evil;
	Array.prototype[Symbol.iterator] = evil;
	globalThis.encodeURIComponent = evil; globalThis.Promise = null; globalThis.Uint8Array = null; globalThis.Error = null;
	Object.prototype.err = { message: "from the prototype" };
	Object.prototype.ok = "from the prototype";
	Object.prototype.tx = "tx1";
	Object.prototype.cause = "from the prototype";
	export async function register(ctx) {
		const row = ctx.conn.db.queryOne("SELECT ?, ?", ["a", new Date(0)]);
		ctx.log.info("row", { id: row.id });
		const res = ctx.conn.api.get("/x", { query: { a: 1 }, expect: 200 });
		const pw = ctx.crypto.randomPassword();
		ctx.crypto.hmac("sha1", "k", "d", "bytes");
		return { externalId: "x" + row.id, state: { bytes: row.data[1], a: res.json.a, length: pw.length } };
	}`
	mod := func(inv *Invocation) {
		inv.Conns = map[string]connector.Connector{"db": db, "api": api}
		inv.Service.Settings = map[string]any{"a": map[string]any{"b": 1}}
	}
	out := exec(t, newRT(), HookRegister, src, mod)
	if out.Err != nil {
		t.Fatal(out.Err.Detail())
	}
	if got := string(out.Result); got != `{"externalId":"x1","state":{"bytes":2,"a":1,"length":24}}` {
		t.Errorf("result = %s", got)
	}
	wantCalls(t, db, `SELECT ?, ? <- ["a","1970-01-01T00:00:00.000Z"]`)
	if len(out.Logs) != 1 || out.Logs[0].Msg != `row {"id":1}` {
		t.Errorf("logs = %+v", out.Logs)
	}
	// Nor does a replaced call() ever get to see the raw host handler.
	runJS(t, `
	const seen = [], call = Function.prototype.call;
	Function.prototype.call = function (...args) { seen.push(this.name); return call.apply(this, args); };
	ctx.crypto.sha256("x"); ctx.log.info("x");
	Function.prototype.call = call;
	eq(seen, []);
	return { externalId: "x" };`, nil)
	// A failing hook is still described properly.
	out = exec(t, newRT(), HookRegister, strings.Replace(src, "ctx.log.info(", "ctx.nope.x; (", 1), mod)
	if out.Err == nil || out.Err.Kind != KindThrow || !strings.Contains(out.Err.Message, "cannot read property 'x'") {
		t.Errorf("error = %+v", out.Err)
	}
}

func TestHostileResults(t *testing.T) {
	for _, tc := range []struct{ name, body, kind, contains string }{
		{"throwing getter", `return { get externalId() { throw new Error("gotcha"); } };`, KindThrow, "gotcha"},
		{"looping getter", `return { get externalId() { for (;;); } };`, KindTimeout, ""},
		{"looping toJSON", `return { toJSON() { for (;;); } };`, KindTimeout, ""},
		{"looping message", `throw { get message() { for (;;); } };`, KindTimeout, ""},
		{"error whose fields throw", `const e = new Error("x"); for (const k of ["message", "stack", "code", "name", "cause"]) Object.defineProperty(e, k, { get() { throw 1; } }); throw e;`, KindThrow, ""},
		{"proxy", `throw new Proxy(new Error("x"), { get() { throw new Error("trap"); }, getPrototypeOf() { throw new Error("trap"); } });`, KindThrow, ""},
		{"circular", `const a = {}; a.a = a; return a;`, KindThrow, "circular"},
		{"huge", `return { externalId: "x".repeat(2 << 20) };`, KindResult, "register() returned 2 MiB of JSON; the limit is 1 MiB"},
		{"huge error", `throw new Error("x".repeat(4 << 20));`, KindThrow, "xxx"},
		{"bytes", `return { externalId: "x", state: { k: new Uint8Array(3) } };`, KindThrow, "contains a Uint8Array"},
		{"pending promise", `return new Promise(() => {});`, KindResult, "register() returned a promise that never settles"},
		{"rejected promise", `return Promise.reject(new UserError("no"));`, KindUser, "no"},
		{"looping microtasks", `const f = () => Promise.resolve().then(f); return f();`, "", ""},
		{"thenable that lies", `return { then(ok) { ok({ externalId: 1 }); throw new Error("late"); } };`, "", ""},
		{"symbol", `throw Symbol("x");`, KindThrow, ""},
		{"null", `throw null;`, KindThrow, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := newRT()
			exec(t, rt, HookRegister, trivialAdapter, nil) // the first run compiles the engine
			start, timeout := time.Now(), 30*time.Second   // a busy machine is slow
			if tc.kind == KindTimeout || tc.kind == "" {
				timeout = 500 * time.Millisecond
			}
			out := exec(t, rt, HookRegister, "export function register(ctx) { "+tc.body+" }", func(inv *Invocation) { inv.Timeout = timeout })
			if d := time.Since(start); d > timeout+3*time.Second {
				t.Errorf("took %s", d)
			}
			if tc.kind == "" { // only must come back
				return
			}
			if out.Err == nil || out.Err.Kind != tc.kind || !strings.Contains(out.Err.Message, tc.contains) {
				t.Fatalf("error = %+v, result = %.200s", out.Err, out.Result)
			}
			if n := len(out.Err.Detail()); n > 20000 {
				t.Errorf("%d bytes of error text", n)
			}
		})
	}
}

func TestLogFlood(t *testing.T) {
	out := runJS(t, `
	const big = "é".repeat(1 << 20);
	ctx.log.info(big, big, big);
	ctx.log.info({ big });
	for (let i = 0; i < 5000; i++) ctx.log.warn("line", i);
	const loop = {}; loop.loop = loop; ctx.log.info(loop, undefined, () => 1, Symbol("s"), 5n);
	return { externalId: "x" };`, nil)
	if len(out.Logs) != maxLogLines+1 || !strings.Contains(out.Logs[maxLogLines].Msg, "more log lines dropped") {
		t.Fatalf("%d log lines, last %+v", len(out.Logs), out.Logs[len(out.Logs)-1])
	}
	for _, l := range out.Logs {
		if len(l.Msg) > maxLogLen+20 {
			t.Fatalf("a line of %d bytes", len(l.Msg))
		}
	}
	out = runJS(t, `const loop = {}; loop.loop = loop; ctx.log.info(loop, undefined, Symbol("s"), 5n, { n: 5n }); return { externalId: "x" };`, nil)
	if got := out.Logs[0].Msg; got != `[unprintable value] undefined Symbol(s) 5 {"n":"5"}` {
		t.Errorf("log = %s", got)
	}
}

func TestTransactionsEndWithTheirFunction(t *testing.T) {
	db := &fakeDB{name: "db", kind: "sqlite"}
	other := &fakeDB{name: "other", kind: "sqlite"}
	runJS(t, "const { db, other } = ctx.conn; let kept;\n"+
		"eq(db.tx((tx) => { kept = tx; return 5; }), 5);\n"+
		"throws(() => kept.exec`DELETE FROM users`, 'this transaction has already ended');\n"+
		"throws(() => db.tx((tx) => { kept = tx; throw new Error('mine'); }), 'mine');\n"+
		"throws(() => kept.query`SELECT 1`, 'this transaction has already ended');\n"+
		// Outside its transaction a statement would wait for it forever.
		"db.tx((tx) => { throws(() => db.exec`DELETE FROM a`, 'a transaction is open on ctx.conn.db'); throws(() => db.tx(() => {}), 'a transaction is open'); other.exec`SELECT 1`; });\n"+
		"eq('tx' in kept, false);\n"+
		"return { externalId: 'x' };", withConns(db, other))
	wantCalls(t, db)
	wantCalls(t, other, "SELECT 1 <- []")
	if got := strings.Join(db.ended, ","); got != "commit,rollback,commit" {
		t.Errorf("ended = %s", got)
	}
	// One the hook never finishes is rolled back.
	out := exec(t, newRT(), HookRegister, `export function register(ctx) { ctx.conn.db.tx(() => { for (;;); }); }`, func(inv *Invocation) {
		withConns(db)(inv)
		inv.Timeout = 200 * time.Millisecond
	})
	if out.Err == nil || out.Err.Kind != KindTimeout || db.ended[len(db.ended)-1] != "rollback" || len(db.ended) != 4 {
		t.Errorf("error = %v, ended = %v", out.Err, db.ended)
	}
}

// Data must arrive as data, whatever its keys are called.
func TestDataCannotPoseAsSomethingElse(t *testing.T) {
	db := &fakeDB{name: "db", kind: "postgres", rows: []map[string]any{
		{"__proto__": map[string]any{"admin": true}, "id": 1, "constructor": "c", "toString": "t"},
		{"$bytes": "AQI="},
		{"$json": "[1]"},
	}}
	runJS(t, `
	const [a, b, c] = ctx.conn.db.query("SELECT 1");
	eq([a.admin === undefined, Object.hasOwn(a, "__proto__"), Object.getPrototypeOf(a) === Object.prototype, a.constructor, ({}).admin === undefined], [true, true, true, "c", true]);
	eq(b, { $bytes: "AQI=" }); eq(c, { $json: "[1]" });
	eq(ctx.user.claims.avatar, { $bytes: "AQI=" });
	eq([ctx.user.claims.admin === undefined, ctx.settings.admin === undefined], [true, true]);
	return { externalId: "x" };`, func(inv *Invocation) {
		withConns(db)(inv)
		inv.User.Claims = map[string]any{"avatar": map[string]any{"$bytes": "AQI="}, "__proto__": map[string]any{"admin": true}}
		inv.Service.Settings = map[string]any{"__proto__": map[string]any{"admin": true}}
	})
}

// The JavaScript half can be bypassed in principle, so the Go half is tested
// without it.
func TestHostCallsAreCheckedInGo(t *testing.T) {
	newRun := func(ctx context.Context, hook string, conns ...connector.Connector) *run {
		inv := &Invocation{Hook: hook}
		withConns(conns...)(inv)
		return &run{ctx: ctx, inv: inv, txs: map[string]*openTx{}}
	}
	db, other, api := &fakeDB{name: "db", kind: "postgres"}, &fakeDB{name: "other", kind: "postgres"}, &fakeAPI{status: 200}
	ctx := context.Background()
	expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()

	for _, tc := range []struct {
		name     string
		r        *run
		op, body string
		want     string
	}{
		{"after the deadline", newRun(expired, HookRegister, db), "sql.exec", `{"conn":"db","sql":"DELETE FROM users"}`, "deadline exceeded"},
		{"log after the deadline", newRun(expired, HookRegister), "log", `{"msg":"x"}`, "deadline exceeded"},
		{"unbound connection", newRun(ctx, HookRegister, db), "sql.query", `{"conn":"main","sql":"SELECT 1"}`, "not bound to this service"},
		{"wrong type", newRun(ctx, HookRegister, api), "sql.query", `{"conn":"api","sql":"SELECT 1"}`, "not a database"},
		{"wrong type, http", newRun(ctx, HookRegister, db), "http.request", `{"conn":"db","path":"/"}`, "not an HTTP connection"},
		{"options has no host", newRun(ctx, HookOptions, db), "sql.query", `{"conn":"db","sql":"SELECT 1"}`, "not available outside a hook"},
		{"options has no crypto", newRun(ctx, HookOptions), "crypto.randomUUID", `{}`, "not available outside a hook"},
		{"describe has no http", newRun(ctx, HookDescribe, api), "http.request", `{"conn":"api","path":"/"}`, "not available outside a hook"},
		{"forged transaction", newRun(ctx, HookRegister, db), "sql.exec", `{"conn":"db","tx":"tx9","sql":"SELECT 1"}`, "already ended"},
		{"find writes", newRun(ctx, HookFind, db), "sql.exec", `{"conn":"db","sql":"DELETE FROM users"}`, "find(ctx) must not change anything"},
		{"empty statement", newRun(ctx, HookRegister, db), "sql.exec", `{"conn":"db","sql":" "}`, "empty SQL statement"},
		{"not JSON", newRun(ctx, HookRegister, db), "sql.exec", `{"conn":`, "malformed arguments"},
		{"wrong JSON", newRun(ctx, HookRegister, db), "sql.exec", `{"conn":5}`, "malformed arguments"},
		{"unknown operation", newRun(ctx, HookRegister, db), "fs.read", `{}`, "unknown host operation"},
		{"unknown sql operation", newRun(ctx, HookRegister, db), "sql.drop", `{}`, "unknown host operation"},
		{"unbound key", newRun(ctx, HookRegister), "crypto.hmac", `{"hash":"sha256","key":{"$key":"k"},"data":""}`, "not bound to this service"},
		{"too large", newRun(ctx, HookRegister), "log", `{"msg":"` + strings.Repeat("x", maxPayload) + `"}`, "the limit is 8 MiB"},
		{"too many values", newRun(ctx, HookRegister, db), "sql.exec", `{"conn":"db","sql":"x","params":[` + strings.Repeat("0,", maxPayloadValues) + `0]}`, "more than 200000 values"},
	} {
		if _, err := tc.r.dispatch(tc.op, []byte(tc.body)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	if len(db.calls)+api.calls != 0 {
		t.Errorf("a refused call went through: %v", db.calls)
	}

	// A transaction belongs to the connection it was opened on.
	r := newRun(ctx, HookRegister, db, other)
	id, err := r.dispatch("sql.begin", []byte(`{"conn":"db"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.dispatch("sql.exec", []byte(fmt.Sprintf(`{"conn":"other","tx":%q,"sql":"SELECT 1"}`, id))); err == nil {
		t.Error("a transaction was used through another connection")
	}
}

func TestCountValues(t *testing.T) {
	for in, atMost := range map[string]int{
		`{"a":"[[[[,,,,\"[["}`: 1,
		`[1,2,3]`:              3,
		`{"a":[1,{"b":2}]}`:    5,
	} {
		if n := countValues([]byte(in)); n < 1 || n > atMost {
			t.Errorf("%s: %d", in, n)
		}
	}
	var v any
	if json.Unmarshal([]byte(`"\\"`), &v) != nil || countValues([]byte(`["\\",1,2]`)) != 3 {
		t.Error("an escaped backslash hides the end of the string")
	}
}

// A script cannot reach the engine's os module. If one ever does, its sleep
// must not hold the slot past the deadline.
func TestNothingCanSleep(t *testing.T) {
	for _, wait := range []string{`os.sleep(5000)`, `os.setTimeout(() => {}, 5000)`} {
		start := time.Now()
		got := func() (got any) {
			defer func() { got = recover() }()
			vm, err := newVM(t.Context(), 32<<20)
			if err != nil {
				t.Fatal(err)
			}
			defer vm.close()
			_, err = vm.Eval("sleep.js", qjs.Code(wait)) // before the prelude, so os is still there
			return err
		}()
		if d := time.Since(start); d > 2*time.Second || !strings.Contains(fmt.Sprint(got), sleepMessage) {
			t.Errorf("%s: %s, %v", wait, d, got)
		}
	}
}

// How a script learns that there is no more memory depends on who asked for
// it, and it can report something else.
func TestRefusedMemoryIsAMemoryError(t *testing.T) {
	for name, body := range map[string]string{
		"objects":        `const a = []; for (let i = 0; ; i++) a.push({ i, name: "user" + i });`,
		"concatenation":  `let s = "x"; for (;;) s += s + "y";`,
		"map":            `const m = new Map(); for (let i = 0; ; i++) m.set("k" + i, [i]);`,
		"closures":       `const a = []; for (let i = 0; ; i++) a.push(() => i);`,
		"rows":           `const a = []; for (;;) a.push(ctx.conn.db.query("SELECT 1"));`,
		"another error":  `const a = []; try { for (;;) a.push(new Uint8Array(64)); } catch { a.length = 0; throw new Error("no luck"); }`,
		"a UserError":    `const a = []; try { for (;;) a.push(new Uint8Array(64)); } catch { a.length = 0; throw new UserError("no luck"); }`,
		"half a recover": `globalThis.a = []; try { for (;;) a.push(new Uint8Array(64)); } catch {} return { externalId: "x", info: { b: "b".repeat(5000) } };`,
	} {
		rows := make([]map[string]any, 200)
		for i := range rows {
			rows[i] = map[string]any{"id": i, "name": "somebody"}
		}
		for _, limit := range []int64{16, 24} {
			out := exec(t, New(limit<<20, 20*time.Second), HookRegister, `import { UserError } from "bridgerr";
export function register(ctx) { ctx.conn.db.exec("INSERT INTO users VALUES (1)"); `+body+` }`, withConns(&fakeDB{name: "db", kind: "sqlite", rows: rows}))
			if out.Err == nil || out.Err.Kind != KindMemory || !out.Changed {
				t.Errorf("%s with %d MiB: changed %v, %+v", name, limit, out.Changed, out.Err)
			}
		}
	}
}

func TestAnswerThatDoesNotFitIntoMemory(t *testing.T) {
	inv := func(inv *Invocation) {
		inv.Conns = map[string]connector.Connector{"api": &fakeAPI{status: 200, body: strings.Repeat("A", 4<<20)}}
		inv.Timeout = 30 * time.Second
	}
	out := exec(t, newRT(), HookRegister, "export function register(ctx) {\n  const kept = [new Uint8Array(20 << 20)];\n  while (true) kept.push(ctx.conn.api.get(\"/x\").body);\n}", inv)
	if out.Err == nil || out.Err.Kind != KindMemory || out.Err.Frame == nil || out.Err.Frame.Line != 3 || strings.Contains(out.Err.Detail(), "goroutine") {
		t.Errorf("error = %+v\n%s", out.Err, out.Err.Detail())
	}
	// A script that catches it reads what happened, and can go on.
	for _, mib := range []int{20, 26, 29} {
		out = exec(t, newRT(), HookRegister, fmt.Sprintf(`export function register(ctx) {
			let pad = new Uint8Array(%d << 20), said = "fits";
			try { ctx.conn.api.get("/x"); } catch (e) { said = e.message; }
			pad = null;
			return { said, after: ctx.crypto.sha256("x").length };
		}`, mib), inv)
		if s := string(out.Result); out.Err != nil || !strings.Contains(s, `"after":64`) || !strings.Contains(s, `"said":"out of memory`) || strings.Contains(s, "goroutine") {
			t.Errorf("with %d MiB in use: %s %v", mib, s, out.Err)
		}
	}
}
