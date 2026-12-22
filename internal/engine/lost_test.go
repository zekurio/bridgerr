package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
)

// withAPI gives the service of a fixture a second connection, ctx.conn.api.
func (f *fixture) withAPI(url string) {
	f.t.Helper()
	api, err := connector.Open(&config.Connection{
		Name: "api", Type: config.ConnHTTP, BaseURL: url, Timeout: config.Duration(500 * time.Millisecond), MaxResponseSize: 1000,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { api.Close() })
	f.e.Service("demo").Conns["api"] = api
}

// registerWith is an adapter whose register(ctx) has this body.
func registerWith(body string) string {
	return `
import { UserError } from "bridgerr";
export function options(u) { return { username: u.username }; }
export function register(ctx) {
  const { db, api } = ctx.conn;
  const insert = () => db.exec("INSERT INTO accounts (name) VALUES (?)", [ctx.options.username + "-" + db.queryOne("SELECT count(*) AS n FROM accounts").n]);
  ` + body + `
}
export function suspend() {}
export function resume() {}
`
}

// sweeps runs three sweeps, a day apart.
func (f *fixture) sweeps() {
	for range 3 {
		f.e.ReconcileAll(f.ctx, System)
		f.later(24 * time.Hour)
	}
}

// Each of these apps makes the account and then fails to say so. A retry would
// make another one.
func TestRegisterWhoseAnswerIsLost(t *testing.T) {
	const post = `return { externalId: api.post("/users?key=k", { json: ctx.options, expect: 201 }).json.id };`
	for name, tc := range map[string]struct {
		script string
		answer func(w http.ResponseWriter)
		want   string // in the link's error
	}{
		"timeout": {post, func(http.ResponseWriter) { time.Sleep(time.Second) }, "POST /users got no usable answer (request timed out)"},
		"closed": {post, func(w http.ResponseWriter) {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		}, "POST /users got no usable answer (post request failed: EOF)"},
		"half a body": {post, func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(201)
			fmt.Fprint(w, `{"id":`)
		}, "POST /users got no usable answer (unexpected EOF)"},
		"a huge body": {post, func(w http.ResponseWriter) {
			w.WriteHeader(201)
			fmt.Fprint(w, strings.Repeat("x", 2000))
		}, "POST /users got no usable answer (response body exceeds"},
		"502": {post, func(w http.ResponseWriter) { w.WriteHeader(502) }, "POST /users answered 502"},
		"503": {post, func(w http.ResponseWriter) { w.WriteHeader(503) }, "POST /users answered 503"},
		"504": {post, func(w http.ResponseWriter) { w.WriteHeader(504) }, "POST /users answered 504"},
		"not JSON": {post, func(w http.ResponseWriter) {
			w.WriteHeader(201)
			fmt.Fprint(w, "<html>")
		}, "TypeError"},
		"not JSON, parsed by the script": {`return { externalId: JSON.parse(api.post("/users").body).id };`, func(w http.ResponseWriter) {
			w.WriteHeader(201)
			fmt.Fprint(w, "<html>")
		}, "SyntaxError"},
		"the script hides it":      {`try { api.post("/users", { expect: 201 }); } catch { throw new Error("no luck"); }`, func(w http.ResponseWriter) { w.WriteHeader(502) }, "no luck. POST /users answered 502"},
		"the script did not check": {`api.post("/users"); throw new UserError("Try again later.");`, func(w http.ResponseWriter) { w.WriteHeader(502) }, "Try again later. POST /users answered 502"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var created atomic.Int32
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				created.Add(1)
				tc.answer(w)
			}))
			t.Cleanup(app.Close)
			f := newFixture(t, auto, registerWith(tc.script))
			f.withAPI(app.URL)
			f.user("u1", "ada", "a@example.com", "users")
			f.sweeps()
			if n := created.Load(); n != 1 {
				t.Errorf("%d accounts in the app", n)
			}
			f.wantUnfinished(0)
			if l := f.link("u1"); !strings.Contains(l.LastError, tc.want) {
				t.Errorf("the admin reads %q, want %q in it", l.LastError, tc.want)
			}
		})
	}
}

// None of these can have made an account, so bridgerr tries again by itself.
func TestRegisterThatChangedNothingIsRetried(t *testing.T) {
	var hits atomic.Int32
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}
	}
	for name, tc := range map[string]struct {
		script string
		app    http.HandlerFunc // nil: nobody listens
	}{
		"nobody listens":       {`api.post("/users");`, nil},
		"refused":              {`api.post("/users", { expect: 201 });`, answer(409, "taken")},
		"refused, not checked": {`return { externalId: api.post("/users").json.id };`, answer(500, "oops")},
		"a lookup failed":      {`api.get("/users", { expect: 200 });`, answer(503, "")},
		"a lookup hangs":       {`api.get("/users");`, func(_ http.ResponseWriter, r *http.Request) { hits.Add(1); time.Sleep(time.Second) }},
		"a bug before it":      {`db.queryOne("SELECT 1 AS x"); undefined.x;`, answer(200, "")},
		"an endless lookup":    {`db.queryOne("SELECT 1 AS x"); for (;;);`, answer(200, "")},
		"rolled back":          {`db.tx((tx) => { tx.exec("INSERT INTO accounts (name) VALUES ('x')"); undefined.x; });`, answer(200, "")},
		"a bad statement":      {`try { db.exec("INSERT INTO nowhere VALUES (1)"); } catch {} undefined.x;`, answer(200, "")},
		"cleaned up":           {`insert(); db.exec("DELETE FROM accounts"); throw new Error("no luck");`, answer(200, "")},
	} {
		t.Run(name, func(t *testing.T) {
			url := "http://127.0.0.1:1"
			if tc.app != nil {
				app := httptest.NewServer(tc.app)
				t.Cleanup(app.Close)
				url = app.URL
			}
			f := newFixture(t, func(sc *config.Service) { auto(sc); sc.Timeout = config.Duration(800 * time.Millisecond) }, registerWith(tc.script))
			f.withAPI(url)
			f.user("u1", "ada", "a@example.com", "users")
			f.e.ReconcileAll(f.ctx, System)
			if l := f.link("u1"); l == nil || l.ErrorKind != ErrKindRegister || strings.Contains(l.LastError, "may already have") {
				t.Fatalf("link: %+v", l)
			}
		})
	}
}

// The account exists, and then the hook breaks in a way that is no clean-up.
func TestRegisterThatBreaksAfterTheAccount(t *testing.T) {
	for name, body := range map[string]string{
		"out of memory":           `insert(); const index = new Map(); for (let i = 0; ; i++) index.set("k" + i, [i]);`,
		"out of memory, rethrown": `insert(); try { let s = "x"; for (;;) s += s; } catch { throw new Error("no luck"); }`,
		"a bug":                   `insert(); undefined.x;`,
		"a bug after tx(fn)":      `db.tx((tx) => tx.exec("INSERT INTO accounts (name) VALUES (hex(randomblob(8)))")); undefined.x;`,
		"a bug after RETURNING":   `db.query("INSERT INTO accounts (name) VALUES (hex(randomblob(8))) RETURNING name"); undefined.x;`,
		"endless loop":            `insert(); for (;;);`,
		"endless recursion":       `insert(); const f = () => f() + 1; f();`,
		"nothing returned":        `insert();`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, auto, registerWith(body))
			f.withAPI("http://127.0.0.1:1")
			f.user("u1", "ada", "a@example.com", "users")
			f.sweeps()
			f.wantUnfinished(1)
		})
	}
}

// A script that finds the account after the lost answer has done its job.
func TestRegisterFindsTheAccountAfterALostAnswer(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) }))
	t.Cleanup(app.Close)
	f := newFixture(t, auto, registerWith(`insert(); api.post("/users"); return { externalId: "ada-0" };`))
	f.withAPI(app.URL)
	f.user("u1", "ada", "a@example.com", "users")
	f.sweeps()
	if l := f.link("u1"); l.ExternalID != "ada-0" || l.LastError != "" || f.accounts() != 1 {
		t.Fatalf("link: %+v", l)
	}
}
