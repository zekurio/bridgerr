package sandbox

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
)

func newRT() *Runtime { return New(32<<20, 5*time.Second) }

func exec(t *testing.T, rt *Runtime, hook, src string, mod func(*Invocation)) *Outcome {
	t.Helper()
	inv := &Invocation{ScriptName: "test.js", Source: src, Hook: hook, User: UserData{Sub: "u1", Username: "ada", Email: "ada@example.com", Name: "Ada", Groups: []string{"users"}, Active: true}}
	if mod != nil {
		mod(inv)
	}
	return rt.Run(context.Background(), inv)
}

func TestOptionsDefaultAndCustom(t *testing.T) {
	rt := newRT()
	out := exec(t, rt, HookOptions, `export function register() {}`, nil)
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if got := string(out.Result); got != `{"username":"ada","email":"ada@example.com","name":"Ada"}` {
		t.Fatalf("default options = %s", got)
	}
	out = exec(t, rt, HookOptions, `export const options = (u) => ({ name: u.username, admin: u.groups.includes("admins") }); export function register() {}`, nil)
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if got := string(out.Result); got != `{"name":"ada","admin":false}` {
		t.Fatalf("options = %s", got)
	}
}

func TestHookResultAndContext(t *testing.T) {
	rt := newRT()
	src := `
	export async function register(ctx) {
		ctx.log.info("hello", { a: 1 }, ctx.user.username);
		console.warn("careful");
		const pw = ctx.crypto.randomPassword({ length: 20 });
		ctx.log.info("generated " + pw);
		const hash = ctx.crypto.bcryptHash(pw, 4);
		if (!ctx.crypto.bcryptVerify(pw, hash)) throw new Error("verify failed");
		const a2 = ctx.crypto.argon2idHash(pw, { memory: 1024, time: 1, threads: 1 });
		if (!ctx.crypto.argon2idVerify(pw, a2) || ctx.crypto.argon2idVerify("x", a2)) throw new Error("argon failed");
		const bytes = ctx.crypto.randomBytes(8);
		return {
			externalId: 42,
			state: { v: 1 },
			info: { Username: ctx.options.username, Frozen: Object.isFrozen(ctx.user) },
			secrets: [{ label: "Password", value: pw }],
			checks: {
				sha: ctx.crypto.sha256("abc"),
				shaBytes: ctx.crypto.sha256(new Uint8Array([97, 98, 99])),
				hmac: ctx.crypto.hmacSha256("key", "The quick brown fox jumps over the lazy dog"),
				hexLen: ctx.crypto.randomHex(16).length,
				b64: /^[A-Za-z0-9_-]{22}$/.test(ctx.crypto.randomBase64Url(16)),
				bytes: bytes instanceof Uint8Array && bytes.length === 8,
				uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(ctx.crypto.randomUUID()),
				event: ctx.event, prev: ctx.prevOptions, link: ctx.link.status, svc: ctx.service.id, setting: ctx.settings.domain, oldSetting: ctx.service.settings,
				noStd: typeof std + typeof os + typeof globalThis.__bridgerr_host,
			},
		};
	}`
	out := exec(t, rt, HookRegister, src, func(inv *Invocation) {
		inv.Options = json.RawMessage(`{"username":"ada"}`)
		inv.Event = "register"
		inv.Service = ServiceData{ID: "svc", Name: "Svc", Settings: map[string]any{"domain": "example.com"}}
	})
	if out.Err != nil {
		t.Fatalf("%v\n%s", out.Err, out.Err.Stack)
	}
	var res struct {
		ExternalID any `json:"externalId"`
		Secrets    []struct{ Label, Value string }
		Info       map[string]any
		Checks     map[string]any
	}
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatal(err)
	}
	c := res.Checks
	if c["sha"] != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || c["shaBytes"] != c["sha"] {
		t.Errorf("sha256 = %v / %v", c["sha"], c["shaBytes"])
	}
	if c["hmac"] != "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8" {
		t.Errorf("hmac = %v", c["hmac"])
	}
	for _, k := range []string{"b64", "bytes", "uuid"} {
		if c[k] != true {
			t.Errorf("check %s = %v", k, c[k])
		}
	}
	if c["hexLen"] != float64(32) || c["event"] != "register" || c["prev"] != nil || c["link"] != "unlinked" || c["svc"] != "svc" || c["setting"] != "example.com" || c["oldSetting"] != nil {
		t.Errorf("checks = %v", c)
	}
	if c["noStd"] != "undefinedundefinedundefined" {
		t.Errorf("ambient globals leaked: %v", c["noStd"])
	}
	if res.Info["Frozen"] != true {
		t.Errorf("ctx.user not frozen")
	}
	if len(res.Secrets) != 1 || len(res.Secrets[0].Value) != 20 {
		t.Fatalf("secrets = %+v", res.Secrets)
	}
	pw := res.Secrets[0].Value
	if len(out.Logs) != 3 || out.Logs[0].Msg != `hello {"a":1} ada` || out.Logs[1].Level != "warn" {
		t.Fatalf("logs = %+v", out.Logs)
	}
	for _, l := range out.Logs {
		if strings.Contains(l.Msg, pw) {
			t.Fatalf("secret leaked into log: %q", l.Msg)
		}
	}
	if out.Logs[2].Msg != "generated [redacted]" {
		t.Errorf("redaction = %q", out.Logs[2].Msg)
	}
}

func TestErrors(t *testing.T) {
	rt := New(16<<20, 700*time.Millisecond)
	cases := []struct {
		name, src, kind, contains string
	}{
		{"throw", `export function register() { throw new Error("boom"); }`, KindThrow, "boom"},
		{"type", `export function register(ctx) { return ctx.nope.x; }`, KindThrow, "TypeError"},
		{"user", `export function register() { throw new UserError("Username is taken"); }`, KindUser, "Username is taken"},
		{"timeout", `export function register() { while (true) {} }`, KindTimeout, "timed out"},
		{"memory", `export function register() { const a = []; while (true) a.push(new Uint8Array(1 << 20)); }`, KindMemory, "memory limit"},
		{"recursion", `export function register() { const f = (n) => f(n + 1) + 1; return f(0); }`, KindCrash, ""},
		{"syntax", `export function register( { `, KindLoad, ""},
		{"toplevel", `nope(); export function register() {}`, KindLoad, "nope"},
		{"fs", `const name = "qjs:" + "std"; export async function register() { const std = await import(name); return std.loadFile("/etc/passwd"); }`, KindCrash, "filesystem"},
		{"import", `import x from "./other.js"; export function register() {}`, KindLoad, `cannot import "./other.js"`},
		{"import-std", `import * as std from "qjs:std"; export function register() {}`, KindLoad, `cannot import "qjs:std"`},
		{"import-name", `import { nope } from "bridgerr"; export function register() {}`, KindLoad, "nope"},
		{"missing", `export function update() {}`, KindThrow, "does not export register"},
		{"string-throw", `export function register() { throw "nope"; }`, KindThrow, "non-Error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := exec(t, rt, HookRegister, tc.src, nil)
			if out.Err == nil {
				t.Fatalf("expected error, got result %s", out.Result)
			}
			if tc.kind != "" && out.Err.Kind != tc.kind {
				t.Fatalf("kind = %s (%s), want %s", out.Err.Kind, out.Err.Error(), tc.kind)
			}
			if tc.contains != "" && !strings.Contains(out.Err.Error(), tc.contains) {
				t.Fatalf("error %q does not contain %q", out.Err.Error(), tc.contains)
			}
			if tc.kind == KindUser && out.Err.UserMessage() != "Username is taken" {
				t.Fatalf("user message = %q", out.Err.UserMessage())
			}
			if tc.kind == KindThrow && out.Err.UserMessage() != "That did not work. Try again, and ask an administrator if it keeps failing." {
				t.Fatalf("non-user error leaked: %q", out.Err.UserMessage())
			}
		})
	}
	// The runtime must be fully usable after failures.
	if out := exec(t, rt, HookRegister, `export const register = () => ({ externalId: "ok" })`, nil); out.Err != nil {
		t.Fatalf("runtime broken after failures: %v", out.Err)
	}
}

// QuickJS brings modules for files, processes and raw bytecode. A name that is
// put together at run time must not find them either.
func TestEngineModulesAreGone(t *testing.T) {
	t.Setenv("BRIDGERR_TEST_SECRET", "hunter2")
	for _, name := range []string{"qjs:std", "qjs:os", "qjs:bjson", "./qjs:bjson", "std", "os", "bjson", `\0\0\0\0\0\0\0`} {
		out := exec(t, newRT(), HookRegister, `
			const name = "`+name+`" + "";
			export async function register() { return { found: Object.keys(await import(name)) }; }`, nil)
		if out.Err == nil || out.Err.Kind != KindCrash || out.Err.Message != filesystemMessage {
			t.Errorf("import(%q): %s %v", name, out.Result, out.Err)
		}
	}
	// This one the library leaves behind. It exports nothing.
	out := exec(t, newRT(), HookRegister, `export async function register() { return Object.keys(await import("<init_" + "global>")); }`, nil)
	if out.Err == nil && string(out.Result) != "[]" {
		t.Errorf("<init_global> exports %s", out.Result)
	}
}

func sqliteConn(t *testing.T) connector.Connector {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := connector.Open(&config.Connection{Name: "db", Type: config.ConnSQLite, Path: path, Timeout: config.Duration(5 * time.Second), BusyTimeout: config.Duration(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestSQLiteConnectionAndTransactions(t *testing.T) {
	db := sqliteConn(t)
	rt := newRT()
	src := `
	export function register(ctx) {
		const db = ctx.conn.db;
		db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE, data BLOB, score REAL, created TEXT)");
		const ins = db.exec("INSERT INTO users (name, data, score, created) VALUES (?, ?, ?, ?)", ["ada", new Uint8Array([1, 2, 255]), 1.5, new Date(0)]);
		let rolledBack = false, code = null;
		try {
			db.tx((tx) => {
				tx.exec("INSERT INTO users (name) VALUES (?)", ["bob"]);
				tx.exec("INSERT INTO users (name) VALUES (?)", ["ada"]); // unique violation
			});
		} catch (e) { rolledBack = true; code = e.code; }
		const committed = db.tx((tx) => { tx.exec("INSERT INTO users (name) VALUES (?)", ["carol"]); return tx.queryOne("SELECT COUNT(*) AS n FROM users").n; });
		const row = db.queryOne("SELECT * FROM users WHERE name = ?", ["ada"]);
		// A transaction left open must be rolled back by the host.
		let arrayErr = null;
		try { db.query("SELECT ?", [[1, 2]]); } catch (e) { arrayErr = e.message; }
		return {
			externalId: String(ins.lastInsertId), rows: ins.rowsAffected, rolledBack, code, committed,
			names: db.query("SELECT name FROM users ORDER BY name").map((r) => r.name),
			data: Array.from(row.data), isBytes: row.data instanceof Uint8Array, score: row.score, created: row.created,
			none: db.queryOne("SELECT 1 WHERE 0"), type: db.type, arrayErr,
		};
	}`
	out := exec(t, rt, HookRegister, src, func(inv *Invocation) { inv.Conns = map[string]connector.Connector{"db": db} })
	if out.Err != nil {
		t.Fatalf("%v\n%s", out.Err, out.Err.Stack)
	}
	var r map[string]any
	_ = json.Unmarshal(out.Result, &r)
	if r["externalId"] != "1" || r["rolledBack"] != true || r["committed"] != float64(2) || r["isBytes"] != true || r["score"] != 1.5 || r["none"] != nil || r["type"] != "sqlite" {
		t.Fatalf("result = %s", out.Result)
	}
	if got := mustJSON(r["names"]); got != `["ada","carol"]` {
		t.Fatalf("names = %s (transaction not rolled back?)", got)
	}
	if got := mustJSON(r["data"]); got != `[1,2,255]` {
		t.Fatalf("blob round trip = %s", got)
	}
	if code, _ := r["code"].(string); !strings.HasPrefix(code, "SQLITE_CONSTRAINT") {
		t.Fatalf("error code = %v", r["code"])
	}
	if msg, _ := r["arrayErr"].(string); !strings.Contains(msg, "arrays cannot be bound") {
		t.Fatalf("array error = %v", r["arrayErr"])
	}

	// A hook that throws mid-transaction (outside tx()) or leaves one open
	// must not leave a lock behind.
	out = exec(t, rt, HookRegister, `export function register(ctx) { ctx.conn.db.tx((tx) => { tx.exec("INSERT INTO users (name) VALUES ('dave')"); while (true) {} }); }`,
		func(inv *Invocation) {
			inv.Conns = map[string]connector.Connector{"db": db}
			inv.Timeout = 300 * time.Millisecond
		})
	if out.Err == nil || out.Err.Kind != KindTimeout {
		t.Fatalf("expected timeout, got %+v", out.Err)
	}
	out = exec(t, rt, HookRegister, `export function register(ctx) { return { externalId: "x", names: ctx.conn.db.query("SELECT name FROM users ORDER BY name").map((r) => r.name) }; }`,
		func(inv *Invocation) { inv.Conns = map[string]connector.Connector{"db": db} })
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if !strings.Contains(string(out.Result), `["ada","carol"]`) {
		t.Fatalf("timed-out transaction was not rolled back: %s", out.Result)
	}
}

func TestConnectionScoping(t *testing.T) {
	db := sqliteConn(t)
	out := exec(t, newRT(), HookRegister, `export function register(ctx) { return { externalId: "x", conns: Object.keys(ctx.conn), other: "other" in ctx.conn }; }`,
		func(inv *Invocation) { inv.Conns = map[string]connector.Connector{"db": db} })
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if string(out.Result) != `{"externalId":"x","conns":["db"],"other":false}` {
		t.Fatalf("result = %s", out.Result)
	}
	// options() is pure: no ctx, no host capabilities.
	out = exec(t, newRT(), HookOptions, `export function options(u) { return { keys: Object.keys(globalThis).filter((k) => k.startsWith("__")) }; } export function register() {}`,
		func(inv *Invocation) { inv.Conns = map[string]connector.Connector{"db": db} })
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if string(out.Result) != `{"keys":[]}` {
		t.Fatalf("options saw host internals: %s", out.Result)
	}
}

func TestDescribeAndInputValidation(t *testing.T) {
	rt := newRT()
	a, err := rt.ParseAdapter(context.Background(), "/x/demo.js", `
		export function options(u) { return { u: u.username }; }
		export function register(ctx) { return { externalId: "1" }; }
		export function suspend(ctx) {}
		export const actions = {
			reset_password: {
				label: "Reset password", description: "Sets a new password", confirm: "Really?", dangerous: true,
				inputs: [
					{ name: "length", label: "Length", type: "number", min: 8, max: 64, default: 24 },
					{ name: "kind", label: "Kind", type: "select", options: ["a", { value: "b", label: "Bee" }], required: true },
					{ name: "note", label: "Note", maxLength: 5, pattern: "[a-z]+" },
					{ name: "agree", label: "Agree", type: "checkbox" },
				],
				run(ctx) { return { message: "len=" + ctx.input.length + " kind=" + ctx.input.kind + " note=" + ctx.input.note + " agree=" + ctx.input.agree }; },
			},
		};`)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(a.Hooks, ","); got != "options,register,suspend" {
		t.Fatalf("hooks = %s", got)
	}
	def := a.Action("reset_password")
	if def == nil || def.Label != "Reset password" || !def.Dangerous || def.Confirm == nil || len(def.Inputs) != 4 {
		t.Fatalf("action = %+v", def)
	}
	if def.Inputs[1].Options[1].Label != "Bee" || def.Inputs[1].Options[0].Label != "a" {
		t.Fatalf("options = %+v", def.Inputs[1].Options)
	}
	clean, err := def.ValidateInput(map[string]any{"kind": "b", "note": " abc "})
	if err != nil {
		t.Fatal(err)
	}
	if clean["length"] != float64(24) || clean["kind"] != "b" || clean["note"] != "abc" || clean["agree"] != false {
		t.Fatalf("clean = %#v", clean)
	}
	for name, in := range map[string]map[string]any{
		"required": {},
		"select":   {"kind": "z"},
		"range":    {"kind": "a", "length": float64(4)},
		"pattern":  {"kind": "a", "note": "ABC"},
		"length":   {"kind": "a", "note": "abcdefg"},
		"unknown":  {"kind": "a", "extra": 1},
	} {
		if _, err := def.ValidateInput(in); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
	out := rt.Run(context.Background(), &Invocation{ScriptName: a.Name, Source: a.Source, Hook: HookAction, Action: "reset_password", Input: clean})
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if string(out.Result) != `{"message":"len=24 kind=b note=abc agree=false"}` {
		t.Fatalf("action result = %s", out.Result)
	}

	bad := map[string]string{
		"no register":   `export function update() {}`,
		"bad action":    `export function register() {} export const actions = { "Bad Id": { label: "x", run() {} } }`,
		"no run":        `export function register() {} export const actions = { a: { label: "x" } }`,
		"no label":      `export function register() {} export const actions = { a: { run() {} } }`,
		"bad input":     `export function register() {} export const actions = { a: { label: "x", run() {}, inputs: [{ name: "1x", label: "y" }] } }`,
		"select no opt": `export function register() {} export const actions = { a: { label: "x", run() {}, inputs: [{ name: "s", label: "y", type: "select" }] } }`,
		"hook not fn":   `export const register = 1;`,
		"syntax":        `export function register( {`,
	}
	for name, src := range bad {
		if _, err := rt.ParseAdapter(context.Background(), "bad.js", src); err == nil {
			t.Errorf("%s: expected load error", name)
		}
	}
	// default-export style is accepted too
	if a, err := rt.ParseAdapter(context.Background(), "d.js", `export default { register(ctx) { return { externalId: "1" }; }, delete(ctx) {} }`); err != nil || !a.Has("delete") {
		t.Fatalf("default export: %v %+v", err, a)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestKeysAreUsableButNotReadable(t *testing.T) {
	rt := newRT()
	const material = "s3cr3t-signing-material"
	mac := hmac.New(sha256.New, []byte(material))
	mac.Write([]byte("payload"))
	want := hex.EncodeToString(mac.Sum(nil))

	src := `
	export function register(ctx) {
		const k = ctx.keys.signing;
		const seen = [];
		for (const p of Object.getOwnPropertyNames(k)) seen.push(p + "=" + String(k[p]));
		for (const p of Object.getOwnPropertyNames(Object.getPrototypeOf(k))) seen.push(p);
		ctx.log.info("key is", k, ctx.keys);
		let forged = "accepted";
		try { ctx.crypto.hmacSha256({ $key: "signing" }, "payload"); } catch (e) { forged = e.message; }
		let other = "accepted";
		try { ctx.crypto.hmacSha256(Object.create(Object.getPrototypeOf(k), { $key: { value: "other" } }), "payload"); } catch (e) { other = e.message; }
		return {
			externalId: "x",
			info: {
				sig: ctx.crypto.hmacSha256(k, "payload"),
				plain: ctx.crypto.hmacSha256("` + material + `", "payload"),
				names: Object.keys(ctx.keys).join(","),
				frozen: Object.isFrozen(ctx.keys) && Object.isFrozen(k),
				seen: seen.join(" "),
				forged, other,
			},
		};
	}`
	out := exec(t, rt, HookRegister, src, func(inv *Invocation) {
		inv.Keys = map[string][]byte{"signing": []byte(material)}
	})
	if out.Err != nil {
		t.Fatalf("hook failed: %v", out.Err)
	}
	var res struct {
		Info map[string]any `json:"info"`
	}
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.Info["sig"] != want || res.Info["plain"] != want {
		t.Errorf("signature = %v / %v, want %s", res.Info["sig"], res.Info["plain"], want)
	}
	if res.Info["names"] != "signing" || res.Info["frozen"] != true || len(out.Logs) != 1 || out.Logs[0].Msg != `key is "[key signing]" {"signing":"[key signing]"}` {
		t.Errorf("handle: %v, log: %v", res.Info, out.Logs)
	}
	if res.Info["forged"] == "accepted" {
		t.Error("a plain object was accepted as a key handle")
	}
	if s, _ := res.Info["other"].(string); !strings.Contains(s, "not bound to this service") {
		t.Errorf("unbound key name: %v", res.Info["other"])
	}
	// Nothing the script could inspect or log holds the key material. (The
	// script source in this test contains it, but the outcome must not.)
	all := fmt.Sprintf("%v %v", res.Info["seen"], out.Logs)
	if strings.Contains(all, material) {
		t.Errorf("key material reached the script: %s", all)
	}

	// Without the binding there is no handle.
	out = exec(t, rt, HookRegister, `export function register(ctx) { return { externalId: "x", info: { n: Object.keys(ctx.keys).length } }; }`, nil)
	if out.Err != nil || !strings.Contains(string(out.Result), `"n":0`) {
		t.Errorf("no keys: %s %v", out.Result, out.Err)
	}
}
