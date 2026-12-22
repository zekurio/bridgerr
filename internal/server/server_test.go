package server

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"

	"github.com/zekurio/bridgerr/internal/config"
)

// ---------------------------------------------------------------------------
// a minimal OpenID provider
// ---------------------------------------------------------------------------

type fakeIdP struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu sync.Mutex
	// next is who "signs in" on the next authorization request.
	next   map[string]any
	codes  map[string]idpGrant
	tokens map[string]map[string]any
	// noUserinfo makes /userinfo fail, userinfoSub makes it answer about
	// somebody else.
	noUserinfo  bool
	userinfoSub string
}

type idpGrant struct {
	claims    map[string]any
	nonce     string
	challenge string
	redirect  string
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newFakeIdP(t *testing.T) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{t: t, key: key, codes: map[string]idpGrant{}, tokens: map[string]map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.srv.URL,
			"authorization_endpoint":                p.srv.URL + "/authorize",
			"token_endpoint":                        p.srv.URL + "/token",
			"jwks_uri":                              p.srv.URL + "/jwks",
			"userinfo_endpoint":                     p.srv.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != "bridgerr" || q.Get("response_type") != "code" ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" {
			http.Error(w, "bad authorization request: "+r.URL.RawQuery, http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		code := b64(randBytes(16))
		p.codes[code] = idpGrant{claims: p.next, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
		}
		p.mu.Lock()
		g, found := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if id != "bridgerr" || secret != "idp-client-secret" || !found ||
			b64(sum[:]) != g.challenge || r.Form.Get("redirect_uri") != g.redirect {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{}
		for k, v := range g.claims {
			claims[k] = v
		}
		claims["iss"], claims["aud"], claims["nonce"] = p.srv.URL, "bridgerr", g.nonce
		claims["iat"], claims["exp"] = time.Now().Unix(), time.Now().Add(time.Hour).Unix()
		access := b64(randBytes(16))
		p.mu.Lock()
		p.tokens[access] = g.claims
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": access, "token_type": "Bearer", "expires_in": 3600, "id_token": p.sign(claims),
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		claims, ok := p.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		ok = ok && !p.noUserinfo
		if p.userinfoSub != "" {
			claims = maps.Clone(claims)
			claims["sub"] = p.userinfoSub
		}
		p.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(claims)
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func (p *fakeIdP) sign(claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	signing := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		p.t.Fatal(err)
	}
	return signing + "." + b64(sig)
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

const testAdapter = `
const table = (ctx) => ctx.settings.table;

export function options(user) {
  return { username: user.username.toLowerCase(), email: user.email };
}

export function register(ctx) {
  const password = ctx.crypto.randomPassword({ length: 20 });
  try {
    ctx.conn.db.exec("INSERT INTO " + table(ctx) + " (name, email, password) VALUES (?, ?, ?)",
      [ctx.options.username, ctx.options.email, ctx.crypto.bcryptHash(password, 4)]);
  } catch (e) {
    if (String(e.code).startsWith("SQLITE_CONSTRAINT")) throw new UserError("That username is already taken.");
    throw e;
  }
  ctx.log.info("created " + ctx.options.username);
  return {
    externalId: ctx.options.username,
    info: { Username: ctx.options.username },
    secrets: [{ label: "Password", value: password }],
  };
}

export function update(ctx) {
  ctx.conn.db.exec("UPDATE " + table(ctx) + " SET name = ?, email = ? WHERE name = ?",
    [ctx.options.username, ctx.options.email, ctx.link.externalId]);
  return { externalId: ctx.options.username, info: { Username: ctx.options.username } };
}

export function suspend(ctx) {
  ctx.conn.db.exec("UPDATE " + table(ctx) + " SET disabled = 1 WHERE name = ?", [ctx.link.externalId]);
}

export function resume(ctx) {
  ctx.conn.db.exec("UPDATE " + table(ctx) + " SET disabled = 0 WHERE name = ?", [ctx.link.externalId]);
}

function remove(ctx) {
  ctx.conn.db.exec("DELETE FROM " + table(ctx) + " WHERE name = ?", [ctx.link.externalId]);
}
export { remove as delete };

export function status(ctx) {
  const row = ctx.conn.db.queryOne("SELECT name FROM " + table(ctx) + " WHERE name = ?", [ctx.link.externalId]);
  return { exists: !!row, info: row ? { Username: row.name } : undefined };
}

export function find(ctx) {
  if (ctx.user.username === "boom") throw new Error("no such column: mail");
  const row = ctx.conn.db.queryOne("SELECT name FROM " + table(ctx) + " WHERE email = ?", [ctx.options.email]);
  return row ? { externalId: row.name, info: { Username: row.name } } : null;
}

export const actions = {
  reset_password: {
    label: "Reset password",
    confirm: "Generate a new password?",
    inputs: [{ name: "length", label: "Length", type: "number", min: 12, max: 64, default: 20 }],
    run(ctx) {
      const password = ctx.crypto.randomPassword({ length: ctx.input.length || 20 });
      ctx.conn.db.exec("UPDATE " + table(ctx) + " SET password = ? WHERE name = ?",
        [ctx.crypto.bcryptHash(password, 4), ctx.link.externalId]);
      return { message: "Password reset.", secrets: [{ label: "Password", value: password }] };
    },
  },
};
`

const scimToken = "scim-token-0123456789abcdef0123456789"

type fixture struct {
	t      *testing.T
	dir    string
	idp    *fakeIdP
	srv    *Server
	base   string
	app    *sql.DB
	dbPath string
}

// newFixture starts bridgerr with two services. prepare may change the
// configuration directory first, e.g. to add a service that does not load.
func newFixture(t *testing.T, prepare ...func(dir string)) *fixture {
	t.Helper()
	dir := t.TempDir()
	idp := newFakeIdP(t)

	appPath := filepath.Join(dir, "app.db")
	app, err := sql.Open("sqlite", "file:"+appPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	for _, table := range []string{"accounts", "wiki_users"} {
		if _, err := app.Exec(`CREATE TABLE ` + table + ` (name TEXT PRIMARY KEY, email TEXT, password TEXT, disabled INTEGER NOT NULL DEFAULT 0)`); err != nil {
			t.Fatal(err)
		}
	}

	ts := httptest.NewUnstartedServer(nil)
	base := "http://" + ts.Listener.Addr().String()

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "scripts"), 0o755))
	must(os.MkdirAll(filepath.Join(dir, "services.d"), 0o755))
	must(os.WriteFile(filepath.Join(dir, "scripts", "app.js"), []byte(testAdapter), 0o644))
	must(os.WriteFile(filepath.Join(dir, "scim-token"), []byte(scimToken+"\n"), 0o600))
	must(os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(fmt.Sprintf(`
server:
  listen: 127.0.0.1:0
  base_url: %s
database:
  path: ./bridgerr.db
oidc:
  issuer: %s
  client_id: bridgerr
  client_secret: { value: idp-client-secret }
  name: Test IdP
scim:
  enabled: true
  token: { file: ./scim-token }
admin_groups: [admins]
connections:
  appdb:
    type: sqlite
    path: ./app.db
services:
  demo:
    name: Demo App
    description: Accounts in a SQLite file
    url: https://demo.example.com
    script: app.js
    connections: { db: appdb }
    access: { groups: [users] }
    provision: manual
    on_revoke: suspend
    settings: { table: accounts }
`, base, idp.srv.URL)), 0o644))
	// A drop-in: one service per file, id from the file name.
	must(os.WriteFile(filepath.Join(dir, "services.d", "wiki.yaml"), []byte(`
name: Wiki
script: app.js
connections: { db: appdb }
access: { groups: [staff] }
provision: auto
on_revoke: delete
delete_after: 0
settings: { table: wiki_users }
`), 0o644))

	for _, fn := range prepare {
		fn(dir)
	}
	cfg, err := config.Load(filepath.Join(dir, "config.yaml"))
	must(err)
	if problems := cfg.Validate(); problems.HasErrors() {
		t.Fatalf("config: %v", problems.Err())
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	srv, err := New(cfg, Options{Version: "test", Log: log, SCIMQuiet: time.Hour})
	must(err)
	for _, svc := range srv.Engine.Services() {
		if svc.LoadErr != nil && len(prepare) == 0 {
			t.Fatalf("service %s: %v", svc.Cfg.ID, svc.LoadErr)
		}
	}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(func() {
		ts.Close()
		srv.Close()
	})
	return &fixture{t: t, dir: dir, idp: idp, srv: srv, base: base, app: app, dbPath: cfg.Database.Path}
}

// browser is one person's browser session.
type browser struct {
	f *fixture
	c *http.Client
}

func (f *fixture) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{f: f, c: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

// login walks the whole authorization code flow as the given person.
func (b *browser) login(claims map[string]any) {
	b.f.t.Helper()
	b.f.idp.mu.Lock()
	b.f.idp.next = claims
	b.f.idp.mu.Unlock()
	res, err := b.c.Get(b.f.base + "/auth/login")
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	if res.StatusCode != 200 || res.Request.URL.Path != "/" || res.Request.URL.RawQuery != "" {
		b.f.t.Fatalf("login ended at %s with %d", res.Request.URL, res.StatusCode)
	}
}

type reply struct {
	status int
	header http.Header
	raw    []byte
	body   map[string]any
}

// get walks into nested maps and arrays: r.get("service", "can", "sync").
func (r reply) get(path ...any) any {
	var cur any = r.body
	for _, p := range path {
		switch key := p.(type) {
		case string:
			m, _ := cur.(map[string]any)
			cur = m[key]
		case int:
			a, _ := cur.([]any)
			if key >= len(a) {
				return nil
			}
			cur = a[key]
		}
	}
	return cur
}

func (r reply) list(path ...any) []any {
	a, _ := r.get(path...).([]any)
	return a
}

func (b *browser) do(method, path string, body any, csrf bool) reply {
	b.f.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, b.f.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf {
		req.Header.Set("X-Requested-With", "bridgerr")
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := reply{status: res.StatusCode, header: res.Header, raw: raw}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (b *browser) get(path string) reply            { return b.do("GET", path, nil, false) }
func (b *browser) post(path string, body any) reply { return b.do("POST", path, body, true) }

func (b *browser) want(r reply, status int) reply {
	b.f.t.Helper()
	if r.status != status {
		b.f.t.Fatalf("status %d, want %d: %s", r.status, status, r.raw)
	}
	return r
}

// service returns one card from GET /services, or nil.
func (b *browser) service(id string) map[string]any {
	b.f.t.Helper()
	r := b.want(b.get("/api/v1/services"), 200)
	for _, s := range r.list("services") {
		if m := s.(map[string]any); m["id"] == id {
			return m
		}
	}
	return nil
}

// scim sends a provisioning request and returns the decoded body.
func (f *fixture) scim(method, path string, body any, wantStatus int) map[string]any {
	f.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, f.base+"/scim/v2"+path, rd)
	req.Header.Set("Authorization", "Bearer "+scimToken)
	req.Header.Set("Accept", "application/scim+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != wantStatus {
		f.t.Fatalf("SCIM %s %s: status %d, want %d: %s", method, path, res.StatusCode, wantStatus, raw)
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func scimUser(sub, username string, active bool) map[string]any {
	return map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"externalId": sub, "userName": username, "active": active,
		"name":        map[string]any{"givenName": strings.ToUpper(username[:1]) + username[1:], "familyName": "Example"},
		"displayName": strings.ToUpper(username[:1]) + username[1:] + " Example",
		"emails":      []map[string]any{{"value": username + "@example.com", "type": "work", "primary": true}},
	}
}

func scimGroup(id, name string, members ...string) map[string]any {
	ms := []map[string]any{}
	for _, m := range members {
		ms = append(ms, map[string]any{"value": m})
	}
	return map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"externalId": id, "displayName": name, "members": ms,
	}
}

type appRow struct {
	email, password string
	disabled        bool
}

func (f *fixture) appRow(table, name string) *appRow {
	f.t.Helper()
	var r appRow
	err := f.app.QueryRow(`SELECT email, password, disabled FROM `+table+` WHERE name = ?`, name).Scan(&r.email, &r.password, &r.disabled)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return &r
}

func claimsOf(sub, username string, groups ...string) map[string]any {
	return map[string]any{
		"sub": sub, "preferred_username": username, "email": username + "@example.com",
		"name": username + " full", "display_name": strings.ToUpper(username[:1]) + username[1:] + " Example",
		"given_name": strings.ToUpper(username[:1]) + username[1:], "family_name": "Example",
		"groups": groups,
	}
}

// ---------------------------------------------------------------------------
// the walk-through
// ---------------------------------------------------------------------------

func TestEndToEnd(t *testing.T) {
	f := newFixture(t)
	t.Log("bridgerr at", f.base)

	// ---- nobody is signed in -------------------------------------------------
	anon := f.browser()
	if r := anon.get("/api/v1/me"); r.status != 401 || r.get("error", "code") != "unauthenticated" {
		t.Fatalf("anonymous /me: %d %s", r.status, r.raw)
	}
	if r := anon.get("/healthz"); r.status != 200 || strings.TrimSpace(string(r.raw)) != "ok" {
		t.Fatalf("healthz: %d %q", r.status, r.raw)
	}
	if r := anon.get("/api/nope"); r.status != 404 || r.get("error", "code") != "not_found" {
		t.Fatalf("unknown API route: %d %s", r.status, r.raw)
	}
	if r := anon.get("/admin/audit"); r.status != 200 || !strings.Contains(r.header.Get("Content-Type"), "text/html") {
		t.Fatalf("client-side route must serve the app shell: %d %s", r.status, r.header.Get("Content-Type"))
	}

	// ---- alice signs in: OIDC claims decide her groups -------------------------
	alice := f.browser()
	alice.login(claimsOf("alice-sub", "Alice", "users", "admins"))
	me := alice.want(alice.get("/api/v1/me"), 200)
	if me.get("user", "username") != "Alice" || me.get("is_admin") != true || me.get("idp_name") != "Test IdP" ||
		me.get("user", "name") != "Alice Example" || me.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("me: %s", me.raw)
	}
	for _, c := range alice.c.Jar.Cookies(mustURL(f.base)) {
		if c.Name == "bridgerr_session" && len(c.Value) < 32 {
			t.Fatalf("weak session token %q", c.Value)
		}
	}

	// Only services her groups allow are listed.
	if alice.service("wiki") != nil {
		t.Fatal("wiki must be hidden from someone outside its groups")
	}
	demo := alice.service("demo")
	if demo == nil || demo["status"] != "unlinked" || demo["has_access"] != true ||
		demo["can"].(map[string]any)["activate"] != true || len(demo["actions"].([]any)) != 0 {
		t.Fatalf("demo before activation: %v", demo)
	}

	// CSRF: a state-changing request without the header is refused.
	if r := alice.do("POST", "/api/v1/services/demo/activate", nil, false); r.status != 403 {
		t.Fatalf("activate without CSRF header: %d %s", r.status, r.raw)
	}
	if f.appRow("accounts", "alice") != nil {
		t.Fatal("refused request still created the account")
	}

	// ---- activate: register() runs, the secret is shown once -------------------
	act := alice.want(alice.post("/api/v1/services/demo/activate", nil), 200)
	password, _ := act.get("secrets", 0, "value").(string)
	if len(password) != 20 || act.get("secrets", 0, "label") != "Password" ||
		act.get("service", "status") != "active" || act.get("service", "external_id") != "alice" ||
		act.get("service", "info", 0, "value") != "alice" || act.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("activate: %s", act.raw)
	}
	row := f.appRow("accounts", "alice")
	if row == nil || row.email != "Alice@example.com" || bcrypt.CompareHashAndPassword([]byte(row.password), []byte(password)) != nil {
		t.Fatalf("app account after register: %+v", row)
	}
	alice.want(alice.post("/api/v1/services/demo/activate", nil), 409)

	// ---- custom action with validated input --------------------------------------
	bad := alice.want(alice.post("/api/v1/services/demo/actions/reset_password", map[string]any{"input": map[string]any{"length": 3}}), 400)
	if bad.get("error", "code") != "invalid_input" || !strings.Contains(fmt.Sprint(bad.get("error", "message")), "ength") {
		t.Fatalf("invalid input: %s", bad.raw)
	}
	alice.want(alice.post("/api/v1/services/demo/actions/nope", nil), 404)
	reset := alice.want(alice.post("/api/v1/services/demo/actions/reset_password", map[string]any{"input": map[string]any{"length": 32}}), 200)
	password2, _ := reset.get("secrets", 0, "value").(string)
	if len(password2) != 32 || reset.get("message") != "Password reset." {
		t.Fatalf("reset: %s", reset.raw)
	}
	if row = f.appRow("accounts", "alice"); bcrypt.CompareHashAndPassword([]byte(row.password), []byte(password2)) != nil {
		t.Fatal("reset_password did not change the app password")
	}
	if s := alice.want(alice.post("/api/v1/services/demo/sync", nil), 200); s.get("service", "status") != "active" || s.get("service", "last_synced_at") == nil {
		t.Fatalf("sync: %s", s.raw)
	}

	// ---- dave: auto-provisioned during login, secret waits for his first page ----
	dave := f.browser()
	dave.login(claimsOf("dave-sub", "dave", "staff"))
	if f.appRow("wiki_users", "dave") == nil {
		t.Fatal("login did not auto-provision the wiki account")
	}
	pending := dave.want(dave.post("/api/v1/pending-secrets", nil), 200)
	davePassword, _ := pending.get("items", 0, "secrets", 0, "value").(string)
	if pending.get("items", 0, "service_id") != "wiki" || pending.get("items", 0, "service_name") != "Wiki" || len(davePassword) != 20 {
		t.Fatalf("pending secrets: %s", pending.raw)
	}
	dave.want(dave.post("/api/v1/pending-secrets/confirm", map[string]any{"ids": []any{pending.get("items", 0, "secrets_id")}}), 204)
	if again := dave.post("/api/v1/pending-secrets", nil); len(again.list("items")) != 0 {
		t.Fatalf("confirmed secrets were delivered again: %s", again.raw)
	}
	// A non-admin is kept out of the admin API.
	if r := dave.get("/api/v1/admin/overview"); r.status != 403 || r.get("error", "code") != "forbidden" {
		t.Fatalf("non-admin on admin API: %d %s", r.status, r.raw)
	}
	// ...and out of services he has no access to, even by direct request.
	dave.want(dave.post("/api/v1/services/demo/activate", nil), 404)

	// ---- SCIM: authentication ----------------------------------------------------
	req, _ := http.NewRequest("GET", f.base+"/scim/v2/Users", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 401 {
		t.Fatalf("SCIM with a wrong token: %v %v", res, err)
	}

	// The IdP sees the people who signed in, keyed by their sub, and adopts them.
	listed := f.scim("GET", "/Users?startIndex=1&count=1000", nil, 200)
	if listed["totalResults"] != float64(2) {
		t.Fatalf("SCIM user list: %v", listed)
	}
	f.scim("PUT", "/Users/alice-sub", scimUser("alice-sub", "Alice", true), 200)
	f.scim("PUT", "/Users/dave-sub", scimUser("dave-sub", "dave", true), 200)
	bob := f.scim("POST", "/Users", scimUser("bob-sub", "bob", true), 201)
	if bob["id"] != "bob-sub" || bob["externalId"] != "bob-sub" {
		t.Fatalf("SCIM id must be the externalId: %v", bob)
	}
	// What the IdP pushed is echoed back exactly, so it sees no drift.
	echo := f.scim("GET", "/Users/alice-sub", nil, 200)
	if echo["userName"] != "Alice" || echo["displayName"] != "Alice Example" || echo["active"] != true {
		t.Fatalf("SCIM echo: %v", echo)
	}
	f.srv.Queue.Flush()
	if alice.service("demo")["status"] != "active" {
		t.Fatal("adopting alice over SCIM changed her account")
	}

	// ---- the first SCIM group makes SCIM the source of group memberships --------
	f.scim("POST", "/Groups", scimGroup("g-users", "users", "alice-sub", "bob-sub"), 201)
	f.scim("POST", "/Groups", scimGroup("g-admins", "admins", "alice-sub"), 201)
	f.scim("POST", "/Groups", scimGroup("g-staff", "staff", "bob-sub", "dave-sub"), 201)
	// Nothing was reconciled between those requests: a half-applied sync must
	// not suspend anybody.
	if r := f.appRow("accounts", "alice"); r.disabled {
		t.Fatal("account suspended in the middle of an IdP sync")
	}
	f.srv.Queue.Flush()
	if me := alice.get("/api/v1/me"); me.get("is_admin") != true || fmt.Sprint(me.get("user", "groups")) != "[admins users]" {
		t.Fatalf("alice after group sync: %s", me.raw)
	}
	// bob was pushed, never signed in, and is in staff: wiki is provisioned for him.
	if f.appRow("wiki_users", "bob") == nil {
		t.Fatal("SCIM push did not auto-provision bob's wiki account")
	}
	if f.appRow("accounts", "bob") != nil {
		t.Fatal("a manual service must not be provisioned automatically")
	}

	// A login whose claims disagree does not override the IdP's pushed groups.
	alice.login(claimsOf("alice-sub", "Alice", "users"))
	if me := alice.get("/api/v1/me"); me.get("is_admin") != true {
		t.Fatalf("OIDC claims overrode SCIM memberships: %s", me.raw)
	}

	// ---- deactivation revokes per policy -------------------------------------------
	f.scim("PUT", "/Users/bob-sub", scimUser("bob-sub", "bob", false), 200)
	f.srv.Queue.Flush()
	if f.appRow("wiki_users", "bob") != nil {
		t.Fatal("on_revoke: delete did not remove the deactivated user's account")
	}
	f.scim("PUT", "/Users/bob-sub", scimUser("bob-sub", "bob", true), 200)
	f.srv.Queue.Flush()
	if f.appRow("wiki_users", "bob") == nil {
		t.Fatal("reactivated user was not provisioned again")
	}

	// ---- losing a group suspends, getting it back resumes ----------------------------
	f.scim("PUT", "/Groups/g-users", scimGroup("g-users", "users", "bob-sub"), 200)
	f.srv.Queue.Flush()
	if r := f.appRow("accounts", "alice"); r == nil || !r.disabled {
		t.Fatalf("on_revoke: suspend did not disable the account: %+v", r)
	}
	demo = alice.service("demo")
	if demo == nil || demo["status"] != "suspended" || demo["has_access"] != false || demo["status_message"] == nil ||
		demo["can"].(map[string]any)["activate"] != false {
		t.Fatalf("suspended card: %v", demo)
	}
	alice.want(alice.post("/api/v1/services/demo/actions/reset_password", nil), 403)
	f.scim("PUT", "/Groups/g-users", scimGroup("g-users", "users", "bob-sub", "alice-sub"), 200)
	f.srv.Queue.Flush()
	if r := f.appRow("accounts", "alice"); r.disabled || alice.service("demo")["status"] != "active" {
		t.Fatal("regaining access did not resume the account")
	}

	// ---- a rename at the IdP reaches the app through update() ------------------------
	f.scim("PUT", "/Users/alice-sub", scimUser("alice-sub", "alicia", true), 200)
	f.srv.Queue.Flush()
	if f.appRow("accounts", "alice") != nil || f.appRow("accounts", "alicia") == nil {
		t.Fatal("rename did not reach the app")
	}
	if alice.service("demo")["external_id"] != "alicia" {
		t.Fatal("link did not follow the rename")
	}
	// A second live user may not take a name that is in use.
	f.scim("POST", "/Users", scimUser("mallory-sub", "ALICIA", true), 409)

	// ---- admin panel -------------------------------------------------------------------
	ov := alice.want(alice.get("/api/v1/admin/overview"), 200)
	if ov.get("users", "total") != float64(3) || ov.get("links", "active") != float64(3) || ov.get("attention") != float64(0) ||
		ov.get("scim_enabled") != true || ov.get("last_scim_push_at") == nil || ov.get("services") != float64(2) {
		t.Fatalf("overview: %s", ov.raw)
	}
	users := alice.want(alice.get("/api/v1/admin/users?q=BOB"), 200)
	if len(users.list("users")) != 1 || users.get("users", 0, "source") != "scim" ||
		fmt.Sprint(users.get("users", 0, "eligible_services")) != "[demo wiki]" || len(users.list("users", 0, "links")) != 1 {
		t.Fatalf("admin users: %s", users.raw)
	}
	svcs := alice.want(alice.get("/api/v1/admin/services"), 200)
	if svcs.get("services", 1, "id") != "wiki" || svcs.get("services", 1, "on_revoke") != "delete" ||
		svcs.get("services", 0, "load_error") != nil || svcs.get("services", 0, "actions", 0, "id") != "reset_password" ||
		!strings.Contains(fmt.Sprint(svcs.get("services", 0, "hooks")), "delete") || svcs.get("services", 0, "counts", "active") != float64(1) {
		t.Fatalf("admin services: %s", svcs.raw)
	}
	conns := alice.want(alice.get("/api/v1/admin/connections"), 200)
	if conns.get("connections", 0, "name") != "appdb" || conns.get("connections", 0, "type") != "sqlite" ||
		fmt.Sprint(conns.get("connections", 0, "services")) != "[demo wiki]" {
		t.Fatalf("connections: %s", conns.raw)
	}
	if strings.Contains(string(conns.raw), "password") {
		t.Fatalf("connection listing leaks: %s", conns.raw)
	}
	if chk := alice.want(alice.post("/api/v1/admin/connections/appdb/check", nil), 200); chk.get("ok") != true {
		t.Fatalf("connection check: %s", chk.raw)
	}

	// Manual adopt: carol already has an app account. Linking it must not
	// run register() and must verify the account exists.
	if _, err := f.app.Exec(`INSERT INTO accounts (name, email, password) VALUES ('carol', 'old@example.com', 'keep-me')`); err != nil {
		t.Fatal(err)
	}
	f.scim("POST", "/Users", scimUser("carol-sub", "carol", true), 201)
	f.scim("PUT", "/Groups/g-users", scimGroup("g-users", "users", "bob-sub", "alice-sub", "carol-sub"), 200)
	f.srv.Queue.Flush()
	missing := alice.want(alice.post("/api/v1/admin/links/carol-sub/demo/adopt", map[string]any{"external_id": "nobody"}), 422)
	if missing.get("error", "code") != "hook_failed" || missing.get("error", "audit_id") == nil {
		t.Fatalf("adopting a missing account: %s", missing.raw)
	}
	adopted := alice.want(alice.post("/api/v1/admin/links/carol-sub/demo/adopt", map[string]any{"external_id": "carol"}), 200)
	if adopted.get("link", "status") != "active" || adopted.get("link", "external_id") != "carol" || adopted.get("link", "username") != "carol" {
		t.Fatalf("adopt: %s", adopted.raw)
	}
	if r := f.appRow("accounts", "carol"); r == nil || r.password != "keep-me" {
		t.Fatalf("adopt touched the existing account: %+v", r)
	}
	alice.want(alice.post("/api/v1/admin/links/carol-sub/demo/adopt", map[string]any{"external_id": "carol"}), 409)
	// The same app account cannot be handed to a second identity.
	alice.want(alice.post("/api/v1/admin/links/bob-sub/demo/adopt", map[string]any{"external_id": "carol"}), 409)

	// Admin hold: suspended by hand, and not resumed by the next reconciliation.
	held := alice.want(alice.post("/api/v1/admin/links/carol-sub/demo/suspend", nil), 200)
	if held.get("link", "status") != "suspended" || held.get("link", "held") != true || !f.appRow("accounts", "carol").disabled {
		t.Fatalf("admin suspend: %s", held.raw)
	}
	alice.want(alice.post("/api/v1/admin/users/carol-sub/reconcile", nil), 200)
	if !f.appRow("accounts", "carol").disabled {
		t.Fatal("an admin hold was lifted by reconciliation")
	}
	if resumed := alice.want(alice.post("/api/v1/admin/links/carol-sub/demo/resume", nil), 200); resumed.get("link", "status") != "active" || f.appRow("accounts", "carol").disabled {
		t.Fatalf("admin resume: %s", resumed.raw)
	}

	// The account vanishes from the app: Sync notices, the admin sees why.
	if _, err := f.app.Exec(`DELETE FROM accounts WHERE name = 'carol'`); err != nil {
		t.Fatal(err)
	}
	gone := alice.want(alice.post("/api/v1/admin/links/carol-sub/demo/retry", nil), 422)
	if gone.get("link", "status") != "error" || !strings.Contains(fmt.Sprint(gone.get("link", "last_error")), "no longer exists") {
		t.Fatalf("retry on a vanished account: %s", gone.raw)
	}
	attention := alice.want(alice.get("/api/v1/admin/links?status=out_of_sync,error"), 200)
	if len(attention.list("links")) != 1 || attention.get("links", 0, "user_sub") != "carol-sub" {
		t.Fatalf("attention filter: %s", attention.raw)
	}
	if u := alice.want(alice.get("/api/v1/admin/users?filter=attention"), 200); len(u.list("users")) != 1 {
		t.Fatalf("attention user filter: %s", u.raw)
	}
	if un := alice.want(alice.post("/api/v1/admin/links/carol-sub/demo/unlink", nil), 200); un.get("link") != nil {
		t.Fatalf("unlink: %s", un.raw)
	}
	alice.want(alice.post("/api/v1/admin/links/carol-sub/demo/bogus", nil), 404)

	// ---- deletion at the IdP ---------------------------------------------------------
	f.scim("DELETE", "/Users/bob-sub", nil, 204)
	f.srv.Queue.Flush()
	if f.appRow("wiki_users", "bob") != nil {
		t.Fatal("deleted user's account survived on_revoke: delete")
	}
	f.scim("GET", "/Users/bob-sub", nil, 404)
	alice.want(alice.get("/api/v1/admin/users/bob-sub"), 404) // no links left: the record is gone
	f.scim("DELETE", "/Users/bob-sub", nil, 404)

	// A deleted person's session dies with them.
	f.scim("DELETE", "/Users/dave-sub", nil, 204)
	if r := dave.get("/api/v1/me"); r.status != 401 {
		t.Fatalf("session of a deleted user still works: %d", r.status)
	}

	// ---- audit log ----------------------------------------------------------------------
	page := alice.want(alice.get("/api/v1/admin/audit?limit=5"), 200)
	if len(page.list("entries")) != 5 || page.get("next_before") == nil {
		t.Fatalf("audit page: %s", page.raw)
	}
	events := map[string]bool{}
	var all []byte
	before := ""
	for {
		p := alice.want(alice.get("/api/v1/admin/audit?limit=200"+before), 200)
		all = append(all, p.raw...)
		for _, e := range p.list("entries") {
			events[e.(map[string]any)["event"].(string)] = true
		}
		if p.get("next_before") == nil {
			break
		}
		before = fmt.Sprintf("&before=%v", p.get("next_before"))
	}
	for _, want := range []string{"login", "register", "update", "suspend", "resume", "delete", "status", "adopt", "unlink",
		"action:reset_password", "scim.user.create", "scim.user.update", "scim.user.delete", "scim.group.create", "scim.group.update", "connection.check"} {
		if !events[want] {
			t.Errorf("audit log has no %q event (has %v)", want, events)
		}
	}
	regs := alice.want(alice.get("/api/v1/admin/audit?event=register&user=dave-sub"), 200)
	if len(regs.list("entries")) != 1 || regs.get("entries", 0, "actor_type") != "user" || regs.get("entries", 0, "logs", 0, "msg") != "created dave" {
		t.Fatalf("audit filter: %s", regs.raw)
	}

	// ---- one-time secrets are nowhere on disk or in the audit log ---------------------
	for _, secret := range []string{password, password2, davePassword} {
		if bytes.Contains(all, []byte(secret)) {
			t.Fatal("a one-time secret is in the audit log")
		}
		for _, suffix := range []string{"", "-wal"} {
			data, err := os.ReadFile(f.dbPath + suffix)
			if err == nil && bytes.Contains(data, []byte(secret)) {
				t.Fatalf("a one-time secret was written to %s", filepath.Base(f.dbPath+suffix))
			}
		}
	}
	// The SCIM token and client secret are not in the database either.
	for _, suffix := range []string{"", "-wal"} {
		data, _ := os.ReadFile(f.dbPath + suffix)
		if bytes.Contains(data, []byte(scimToken)) || bytes.Contains(data, []byte("idp-client-secret")) {
			t.Fatal("a configuration secret was written to the database")
		}
	}

	// ---- the user deletes their own account, then signs out ----------------------------
	del := alice.want(alice.post("/api/v1/services/demo/delete", nil), 200)
	if del.get("service", "status") != "unlinked" || f.appRow("accounts", "alicia") != nil {
		t.Fatalf("delete account: %s", del.raw)
	}
	if r := alice.do("POST", "/auth/logout", nil, false); r.status != 403 {
		t.Fatalf("logout without CSRF header: %d", r.status)
	}
	alice.want(alice.do("POST", "/auth/logout", nil, true), 204)
	alice.want(alice.get("/api/v1/me"), 401)
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// TestLoginRejectsForgedCallbacks covers the parts of the code flow an
// attacker controls.
func TestLoginRejectsForgedCallbacks(t *testing.T) {
	f := newFixture(t)
	b := f.browser()

	// A callback nobody started.
	res, err := b.c.Get(f.base + "/auth/callback?code=x&state=y")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if !strings.Contains(res.Request.URL.RawQuery, "login_error=") {
		t.Fatalf("forged callback ended at %s", res.Request.URL)
	}
	if r := b.get("/api/v1/me"); r.status != 401 {
		t.Fatalf("forged callback created a session: %d", r.status)
	}

	// A state started in another browser (login CSRF).
	victim, attacker := f.browser(), f.browser()
	attacker.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	f.idp.mu.Lock()
	f.idp.next = claimsOf("attacker-sub", "attacker", "users")
	f.idp.mu.Unlock()
	start, err := attacker.c.Get(f.base + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	start.Body.Close()
	authz, err := attacker.c.Get(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	authz.Body.Close()
	callback := authz.Header.Get("Location") // carries the attacker's code and state
	if !strings.Contains(callback, "/auth/callback?code=") {
		t.Fatalf("unexpected authorization response: %q", callback)
	}
	res, err = victim.c.Get(callback)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if r := victim.get("/api/v1/me"); r.status != 401 {
		t.Fatalf("victim was signed in as the attacker: %s", r.raw)
	}

	// return_to cannot leave the origin.
	for _, evil := range []string{"https://evil.example/", "//evil.example/", `/\evil.example`} {
		c := f.browser()
		f.idp.mu.Lock()
		f.idp.next = claimsOf("eve-sub", "eve", "users")
		f.idp.mu.Unlock()
		res, err := c.c.Get(f.base + "/auth/login?return_to=" + url.QueryEscape(evil))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.Request.URL.Host != mustURL(f.base).Host || res.Request.URL.Path != "/" {
			t.Fatalf("return_to=%q ended at %s", evil, res.Request.URL)
		}
	}
	// ...but a local path is honoured.
	c := f.browser()
	res, err = c.c.Get(f.base + "/auth/login?return_to=" + url.QueryEscape("/admin/audit?x=1"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Request.URL.Path != "/admin/audit" || res.Request.URL.RawQuery != "x=1" {
		t.Fatalf("return_to ended at %s", res.Request.URL)
	}
}
