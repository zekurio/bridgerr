package sandbox

import (
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/connector"
)

// A key handle that ends up in a request or a statement would send its name
// where the app expects a secret.
func TestKeysWorkOnlyInHMAC(t *testing.T) {
	uses := map[string]string{
		"json":            `ctx.conn.api.post("/users", { json: { password: ctx.keys.signing } })`,
		"form":            `ctx.conn.api.post("/users", { form: { password: ctx.keys.signing } })`,
		"query":           `ctx.conn.api.get("/users", { query: { token: ctx.keys.signing } })`,
		"header":          `ctx.conn.api.get("/users", { headers: { "X-Token": ctx.keys.signing } })`,
		"JSON.stringify":  `ctx.conn.api.post("/users", { body: JSON.stringify({ password: ctx.keys.signing }) })`,
		"template string": "ctx.conn.api.get(`/users?token=${ctx.keys.signing}`)",
		"concatenation":   `ctx.conn.api.get("/users?token=" + ctx.keys.signing)`,
		"path":            "path`/users/${ctx.keys.signing}`",
		"SQL template":    "ctx.conn.db.query`SELECT ${ctx.keys.signing}`",
		"SQL array":       `ctx.conn.db.query("SELECT ?", [[ctx.keys.signing]])`,
		"SQL JSON":        "ctx.conn.db.query`SELECT ${{ password: ctx.keys.signing }}`",
		"bcrypt":          `ctx.crypto.bcryptHash(ctx.keys.signing)`,
		"signed data":     `ctx.crypto.hmacSha256("key", ctx.keys.signing)`,
		"return value":    `ctx.keys.signing`,
	}
	for name, use := range uses {
		t.Run(name, func(t *testing.T) {
			src := "import { path } from \"bridgerr\";\nexport function register(ctx) {\n  return " + use + ";\n}"
			out := exec(t, newRT(), HookRegister, src, func(inv *Invocation) {
				inv.Keys = map[string][]byte{"signing": []byte("material")}
				inv.Conns = map[string]connector.Connector{
					"api": connector.NewMockHTTP("api", nil, nil), "db": connector.NewMockSQL("db", "sqlite", nil, nil),
				}
			})
			if out.Err == nil || !strings.Contains(out.Err.Message, "ctx.keys.signing, which works only as the key of ctx.crypto.hmacSha256() and hmac()") {
				t.Errorf("got %v, result %s", out.Err, out.Result)
			}
		})
	}
}

func TestWrongNamesListTheRightOnes(t *testing.T) {
	cases := map[string]string{
		"ctx.conn.database.query`SELECT 1`":               `ctx.conn has no "database". It has: api, db`,
		"ctx.conn.db.run`SELECT 1`":                       `ctx.conn.db has no "run". It has: query, queryOne, exec, type, tx`,
		"ctx.conn.db.tx((tx) => tx.get`SELECT 1`)":        `the transaction of ctx.conn.db has no "get". It has: query, queryOne, exec`,
		`ctx.conn.api.fetch("/users")`:                    `ctx.conn.api has no "fetch". It has: type, request, get, post, put, patch, delete`,
		`"mail" in ctx.conn ? ctx.conn.mail : ctx.nope.x`: "cannot read property 'x' of undefined",
	}
	for use, want := range cases {
		src := "export function register(ctx) {\n  return " + use + ";\n}"
		out := exec(t, newRT(), HookRegister, src, func(inv *Invocation) {
			inv.Conns = map[string]connector.Connector{
				"api": connector.NewMockHTTP("api", nil, nil), "db": connector.NewMockSQL("db", "sqlite", nil, nil),
			}
		})
		if out.Err == nil || out.Err.Message != want {
			t.Errorf("%s\n got %v\nwant %s", use, out.Err, want)
		} else if out.Err.Frame == nil || out.Err.Frame.Line != 2 {
			t.Errorf("%s: frame = %+v", use, out.Err.Frame)
		}
	}
	out := exec(t, newRT(), HookRegister, "export function register(ctx) { return ctx.conn.db.query`SELECT 1`; }", nil)
	if out.Err == nil || out.Err.Message != `ctx.conn has no "db". The service has no connections` {
		t.Errorf("without connections: %v", out.Err)
	}
	// Logging and awaiting look for names of their own.
	out = exec(t, newRT(), HookRegister, `export async function register(ctx) { ctx.log.info(ctx.conn); await ctx.conn; await ctx.conn.db; return { externalId: "1" }; }`,
		func(inv *Invocation) {
			inv.Conns = map[string]connector.Connector{"db": connector.NewMockSQL("db", "sqlite", nil, nil)}
		})
	if out.Err != nil || out.Logs[0].Msg != `{"db":{"type":"sqlite"}}` {
		t.Errorf("logs %v, error %v", out.Logs, out.Err)
	}
}
