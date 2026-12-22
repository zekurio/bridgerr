package sandbox

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
)

// echoApp is an API that repeats what it was sent, as many do in errors and
// debug pages.
func echoApp(t *testing.T, conn string) connector.Connector {
	t.Helper()
	logins := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(r.URL.Path, "/lost/") {
			w.WriteHeader(503)
			return
		}
		switch r.URL.Path {
		case "/login":
			logins++
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("SESSION-COOKIE-%d-0123456789", logins)})
			_, _ = fmt.Fprintf(w, `{"token":"LOGIN-TOKEN-%d-0123456789"}`, logins)
		case "/expired":
			w.WriteHeader(401)
		case "/dump":
			dump, _ := httputil.DumpRequest(r, false)
			w.WriteHeader(500)
			_, _ = w.Write(dump)
		default:
			w.WriteHeader(422)
			_, _ = fmt.Fprintf(w, `{"error":"%s","request":%s}`, strings.Repeat("m", 250), body)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Connection{Name: "api", Type: config.ConnHTTP, Timeout: config.Duration(5 * time.Second), MaxResponseSize: 1 << 20}
	if err := yaml.Unmarshal([]byte(conn), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.BaseURL = srv.URL
	c, err := connector.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// leak returns a piece of the secret that text shows, in the form the secret
// has or as a JSON string has it.
func leak(text, secret string) string {
	quoted, _ := encodeJSON(secret)
	for _, s := range []string{secret, strings.Trim(string(quoted), `"`)} {
		for i := 0; i+6 <= len(s); i++ {
			if piece := s[i : i+6]; strings.Contains(text, piece) {
				return piece
			}
		}
	}
	return ""
}

func TestSecretsStayOutOfLogsAndErrors(t *testing.T) {
	const token = `{ bearer_token: CONNECTION-TOKEN-0123456789 }`
	for name, tc := range map[string]struct {
		conn, body string
		// secret is known here, unless the script passes it to keep().
		secret string
	}{
		"logged":                        {body: `const pw = keep(ctx.crypto.randomPassword()); ctx.log.info("pw", pw); throw new Error("pw " + pw);`},
		"JSON in a log":                 {body: `const pw = keep(ctx.crypto.randomPassword({ charset: 'abcdef"\\<&' })); ctx.log.info({ password: pw });`},
		"returned, JSON in a log":       {body: `const pw = keep('app"made\\this<one>'); ctx.log.info({ password: pw }); return { externalId: 1, secrets: [{ label: "p", value: pw }] };`},
		"returned, cut by the limit":    {body: `const pw = keep("made-by-the-app-0123456789"); ctx.log.info("x".repeat(1985) + pw); return { externalId: 1, secrets: [{ label: "p", value: pw }] };`},
		"cut by the limit of a line":    {body: `const pw = keep(ctx.crypto.randomPassword()); ctx.log.info("x".repeat(1985) + pw);`},
		"cut by the limit of an error":  {body: `const pw = keep(ctx.crypto.randomPassword()); throw new Error("x".repeat(3985) + pw);`},
		"in the path":                   {body: "const pw = keep(ctx.crypto.randomPassword({ charset: 'ab&? +é' })); ctx.conn.api.post(path`/setpw/${pw}`, { expect: 200 });"},
		"in the path of a lost call":    {body: "const pw = keep(ctx.crypto.randomPassword({ charset: 'ab&? +é' })); try { ctx.conn.api.post(path`/lost/${pw}`); } catch {}"},
		"in a form":                     {body: `const pw = keep(ctx.crypto.randomPassword({ charset: "ab&?/ +!'()*~" })); ctx.log.info(new URLSearchParams({ pw }).toString(), encodeURIComponent(pw));`},
		"echoed, cut by the excerpt":    {body: `const pw = keep(ctx.crypto.randomPassword()); ctx.conn.api.post("/echo", { json: { password: pw }, expect: 200 });`},
		"code and name":                 {body: `const pw = keep(ctx.crypto.randomPassword()); throw Object.assign(new Error("x"), { code: pw, name: "N" + pw });`},
		"in a cause":                    {body: `const pw = keep(ctx.crypto.randomPassword()); throw new Error("x", { cause: Object.assign(new Error(pw), { code: pw }) });`},
		"typed, echoed":                 {body: `ctx.conn.api.post("/echo", { json: { password: ctx.input.password }, expect: 200 });`, secret: `typed "pw" & more`},
		"typed, logged":                 {body: `ctx.log.info(ctx.input);`, secret: `typed "pw" & more`},
		"the connection's token":        {conn: token, body: `ctx.conn.api.get("/dump", { expect: 200 });`, secret: "CONNECTION-TOKEN-0123456789"},
		"the token, passed on":          {conn: token, body: `ctx.log.info(ctx.conn.api.get("/dump").body);`, secret: "CONNECTION-TOKEN-0123456789"},
		"basic auth":                    {conn: `{ basic_auth: { username: admin, password: hunter2-and-more } }`, body: `ctx.conn.api.get("/dump", { expect: 200 });`, secret: "YWRtaW46aHVudGVyMi1hbmQtbW9yZQ=="},
		"a header that is a credential": {conn: `{ headers: { X-Api-Key: { value: HEADER-KEY-0123456789 } } }`, body: `ctx.conn.api.get("/dump", { expect: 200 });`, secret: "HEADER-KEY-0123456789"},
		"a login's token":               {conn: `{ login: { path: /login, json: { a: b }, token: token } }`, body: `ctx.conn.api.get("/dump", { expect: 200 });`, secret: "LOGIN-TOKEN-1-0123456789"},
		"a login's second token":        {conn: `{ login: { path: /login, json: { a: b }, token: token } }`, body: `ctx.conn.api.get("/expired"); ctx.conn.api.get("/dump", { expect: 200 });`, secret: "LOGIN-TOKEN-2-0123456789"},
		"a login's cookie":              {conn: `{ login: { path: /login, json: { a: b }, cookies: true } }`, body: `ctx.conn.api.get("/dump", { expect: 200 });`, secret: "SESSION-COOKIE-1-0123456789"},
	} {
		t.Run(name, func(t *testing.T) {
			db := &fakeDB{name: "db", kind: "sqlite"}
			if tc.conn == "" {
				tc.conn = "{}"
			}
			api := echoApp(t, tc.conn)
			src := `import { path } from "bridgerr"; export const actions = { a: { label: "A", run(ctx) {
				const keep = (v) => { ctx.conn.db.exec("keep", [v]); return v; };
				` + tc.body + ` } } };`
			out := exec(t, newRT(), HookAction, src, func(inv *Invocation) {
				withConns(db, api)(inv)
				inv.Action = "a"
				if tc.secret != "" && tc.conn == "{}" {
					inv.Input, inv.Secrets = map[string]any{"password": tc.secret}, []string{tc.secret}
				}
			})
			if tc.secret == "" {
				var kept []string
				if len(db.calls) != 1 || json.Unmarshal([]byte(strings.TrimPrefix(db.calls[0], "keep <- ")), &kept) != nil {
					t.Fatalf("calls %q, error %v", db.calls, out.Err)
				}
				tc.secret = kept[0]
			}
			text := out.Lost + "\n"
			for _, l := range out.Logs {
				text += l.Msg + "\n"
			}
			for e := out.Err; e != nil; e = e.Cause {
				text += e.Detail() + "\n" + e.Name + "\n" + e.Code + "\n" + e.Stack + "\n"
			}
			if !strings.Contains(text, "[redacted]") {
				t.Errorf("nothing was removed from %q", text)
			}
			if piece := leak(text, tc.secret); piece != "" {
				t.Errorf("%q of the secret %q is in %q", piece, tc.secret, text)
			}
			if escaped := strings.NewReplacer("&", "%26", "/", "%2F", "?", "%3F", " ", "%20", "+", "%2B", "é", "%C3%A9").Replace(tc.secret); leak(text, escaped) != "" {
				t.Errorf("the encoded secret %q is in %q", escaped, text)
			}
		})
	}
}

// Each language writes JSON, URLs and HTML in its own way.
func TestSecretInEverySpelling(t *testing.T) {
	const secret = "p/w:ü&<\"x\\y\" 1+2'😀\n"
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b[1 : len(b)-1]) }
	plain, _ := encodeJSON(secret)
	json := string(plain[1 : len(plain)-1])
	ascii := strings.NewReplacer("ü", `\u00fc`, "😀", `\ud83d\ude00`).Replace(json)
	percent := "p%2Fw%3A%C3%BC%26%3C%22x%5Cy%22%201%2B2'%F0%9F%98%80%0A"
	var r redactor
	r.add(secret)
	for name, text := range map[string]string{
		"as it is":                  secret,
		"JSON":                      json,
		"JSON from Go":              quote(secret),
		"JSON from PHP":             strings.NewReplacer("/", `\/`, `\u`, `\u`).Replace(ascii),
		"JSON from Python":          ascii,
		"JSON with capitals":        strings.NewReplacer("ü", `\u00FC`, "😀", `\uD83D\uDE00`, "/", `\/`).Replace(json),
		"JSON inside JSON":          quote(json),
		"JSON from PHP inside JSON": quote(strings.ReplaceAll(ascii, "/", `\/`)),
		"URL":                       percent,
		"URL, lower case":           strings.ToLower(percent),
		"URL, few escapes":          "p/w:%C3%BC&%3C%22x%5Cy%22%201+2'%F0%9F%98%80%0A",
		"form":                      strings.ReplaceAll(percent, "%20", "+"),
		"HTML":                      "p/w:ü&amp;&lt;&quot;x\\y&quot; 1+2&#039;😀\n",
		"HTML, numbers":             "p/w:&uuml;&#38;&#x3C;&#34;x\\y&#34; 1+2&apos;&#128512;\n",
	} {
		for _, around := range [][2]string{{"", ""}, {"a", "b"}, {`{"a\\":"%zz &x \q`, `\"}%`}} {
			if got, want := r.clean(around[0]+text+around[1]), around[0]+"[redacted]"+around[1]; got != want {
				t.Errorf("%s: %q, want %q", name, got, want)
			}
		}
	}
}

func TestOverlappingSecrets(t *testing.T) {
	var r redactor
	for _, v := range []string{"abcdef", "cdefgh", "cdef", "1234"} {
		r.add(v)
	}
	if got := r.clean("x abcdefghi cdef 12341234 y"); got != "x [redacted]i [redacted] [redacted][redacted] y" {
		t.Errorf("got %q", got)
	}
}

// Removing a value of two or three characters would leave holes in every
// other word and tell more than it hides.
func TestShortValuesStayReadable(t *testing.T) {
	out := exec(t, newRT(), HookRegister, `export function register(ctx) {
		ctx.log.info("a cat sat on a mat with 1234 rats");
		return { externalId: 1, secrets: [{ label: "a", value: "a" }, { label: "b", value: "sat" }, { label: "PIN", value: "1234" }] };
	}`, nil)
	if out.Err != nil || out.Logs[0].Msg != "a cat sat on a mat with [redacted] rats" {
		t.Errorf("%v, log %q", out.Err, out.Logs)
	}
}

// What bridgerr does after a hook has to end soon after the hook: it still
// holds a slot.
func TestWorkAfterTheHookIsBounded(t *testing.T) {
	rt := New(32<<20, time.Second)
	exec(t, rt, HookRegister, trivialAdapter, nil) // the first run compiles the engine
	pad := "\n/*\n" + strings.Repeat(".a", 32<<10) + "\n*/"
	long := `"cannot read property '" + "a.".repeat(4950) + "x' of undefined"`
	for name, src := range map[string]string{
		"a long name in a message":  `const m = ` + long + `; export function register() { throw new TypeError(m); }` + pad,
		"the same in every cause":   `const mk = (d) => new TypeError(` + long + `, d ? { cause: mk(d - 1) } : undefined); export function register() { throw mk(5); }` + pad,
		"a long name while loading": `const m = ` + strings.Replace(long, "4950", "100000", 1) + `; throw new TypeError(m); export function register() {}` + pad,
		"40000 secrets": `export function register(ctx) {
			for (let i = 0; i < 200; i++) ctx.log.info("a".repeat(2000));
			const secrets = []; for (let i = 0; i < 40000; i++) secrets.push({ value: "aaaaa" + i.toString(36) });
			return { externalId: 1, secrets }; }`,
		"generated secrets": `export function register(ctx) {
			try { for (;;) ctx.crypto.randomPassword({ charset: "a&", length: 256 }); } catch {}
			for (let i = 0; i < 300; i++) ctx.log.info("a&\\\\%+".repeat(3000)); return { externalId: 1 }; }`,
		"unknown keys": `export function register(ctx) { const r = {}; for (let i = 0; i < 90000; i++) r["k" + i] = 1; return r; }`,
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			out := rt.Run(t.Context(), &Invocation{ScriptName: "a.js", Source: src, Hook: HookRegister})
			if took := time.Since(start); took > 4*time.Second {
				t.Errorf("took %s, error = %.200v", took.Round(time.Millisecond), out.Err)
			}
		})
	}
}

// With that many secrets nothing in the log can be trusted to be clean. The
// engine refuses them, but it still wants to know the account.
func TestTooManySecretsHideTheLog(t *testing.T) {
	out := exec(t, newRT(), HookRegister, `export function register(ctx) {
		const secrets = []; for (let i = 0; i < 11; i++) secrets.push({ label: "a", value: "secret-" + i });
		ctx.log.info("the last is", secrets[10].value);
		return { externalId: 7, secrets }; }`, nil)
	if out.Err != nil || !strings.Contains(string(out.Result), `"externalId":7`) {
		t.Fatalf("%v %s", out.Err, out.Result)
	}
	if len(out.Logs) != 1 || strings.Contains(out.Logs[0].Msg, "secret-") || !strings.Contains(out.Logs[0].Msg, "11 secrets") {
		t.Errorf("logs = %q", out.Logs)
	}
}
