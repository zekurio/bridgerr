package devmode

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// output collects what the playground prints while it runs.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

type dev struct {
	t      *testing.T
	origin string
	out    *output
	log    *output
	stop   func()
}

// start runs `bridgerr dev` on a free port and waits until it is up.
func start(t *testing.T, o Options) *dev {
	t.Helper()
	d := &dev{t: t, out: &output{}, log: &output{}}
	o.Listen, o.Out = "127.0.0.1:0", d.out
	o.Log = slog.New(slog.NewTextHandler(d.log, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, o) }()
	d.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("Run did not return")
		}
	})
	t.Cleanup(d.stop)
	at := regexp.MustCompile(`running at (http://\S+)`)
	for range 600 {
		if m := at.FindStringSubmatch(d.out.String()); m != nil {
			d.origin = m[1]
			return d
		}
		select {
		case err := <-done:
			t.Fatalf("Run returned early: %v\n%s", err, d.log)
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("not up after 30s\n%s", d.log)
	return nil
}

type visitor struct {
	d *dev
	c *http.Client
}

func (d *dev) visitor() *visitor {
	jar, _ := cookiejar.New(nil)
	return &visitor{d, &http.Client{Jar: jar, Timeout: 20 * time.Second}}
}

// as signs in through the real flow: /auth/login, the built-in provider and
// the callback.
func (d *dev) as(persona string) *visitor {
	d.t.Helper()
	v := d.visitor()
	res, err := v.c.Get(d.origin + loginPath + persona)
	if err != nil {
		d.t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.Request.URL.Path != "/" || res.Request.URL.RawQuery != "" {
		d.t.Fatalf("signing in as %s ended at %s with %d", persona, res.Request.URL, res.StatusCode)
	}
	return v
}

func (v *visitor) call(method, path string, body, into any) int {
	v.d.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, v.d.origin+"/api/v1"+path, bytes.NewReader(raw))
	req.Header.Set("X-Requested-With", "bridgerr")
	res, err := v.c.Do(req)
	if err != nil {
		v.d.t.Fatal(err)
	}
	defer res.Body.Close()
	if into != nil {
		if err := json.NewDecoder(res.Body).Decode(into); err != nil {
			v.d.t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	return res.StatusCode
}

type service struct {
	ID         string
	Status     string
	Available  bool
	HasAccess  bool    `json:"has_access"`
	Message    *string `json:"status_message"`
	NeedsAdmin bool    `json:"needs_admin"`
	Actions    []struct {
		ID        string
		Dangerous bool
		Inputs    []struct{ Type string }
	}
}

func (v *visitor) services() map[string]service {
	v.d.t.Helper()
	var r struct{ Services []service }
	if code := v.call("GET", "/services", nil, &r); code != 200 {
		v.d.t.Fatalf("services: %d", code)
	}
	out := map[string]service{}
	for _, s := range r.Services {
		out[s.ID] = s
	}
	return out
}

type apiError struct {
	Error struct{ Code, Message string }
}

func TestDemo(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	d := start(t, Options{})
	juno, milo, tess, ivo := d.as("juno"), d.as("milo"), d.as("tess"), d.as("ivo")

	t.Run("personas", func(t *testing.T) {
		var me struct {
			IsAdmin bool `json:"is_admin"`
		}
		if juno.call("GET", "/me", nil, &me); !me.IsAdmin {
			t.Error("juno should be an administrator")
		}
		if milo.call("GET", "/me", nil, &me); me.IsAdmin {
			t.Error("milo should not be an administrator")
		}
		if s := d.as("wren").services(); len(s) != 0 {
			t.Errorf("wren sees %v, should see nothing", s)
		}
	})

	t.Run("states", func(t *testing.T) {
		m, s := milo.services(), tess.services()
		for name, c := range map[string]struct {
			got    service
			status string
			access bool
		}{
			"unlinked":    {m["pagemoth"], "unlinked", true},
			"active":      {m["lanternbox"], "active", true},
			"lost access": {m["oxbow"], "suspended", false},
			"out of sync": {m["thistlenote"], "out_of_sync", true},
			"held":        {s["lanternbox"], "suspended", true},
			"only a hold": {s["burrowfile"], "unlinked", true},
			"error":       {s["gullwire"], "error", true},
			"unfinished":  {s["pagemoth"], "error", true},
		} {
			if c.got.Status != c.status || c.got.HasAccess != c.access {
				t.Errorf("%s: %+v", name, c.got)
			}
			if c.status != "unlinked" && c.status != "active" && c.got.Message == nil {
				t.Errorf("%s: nothing explains the state", name)
			}
		}
		if s["burrowfile"].Message == nil || m["pagemoth"].Message != nil {
			t.Error("a hold without an account has to be explained")
		}
		if s["marlpit"].Available || !s["oxbow"].Available {
			t.Errorf("only marlpit should fail to load: %+v", s)
		}
		for name, c := range map[string]struct {
			got        service
			needsAdmin bool
			says       string
		}{
			"the app is down":          {m["gullwire"], false, "Try again"},
			"the script's own words":   {m["kettlewick"], true, `There is already a cook called "milo"`},
			"the account is gone":      {s["kettlewick"], true, "could not be found"},
			"changed by hand only":     {m["thistlenote"], true, "An administrator needs to apply the change"},
			"held":                     {s["lanternbox"], true, "Suspended by an administrator"},
			"an unfinished setup":      {s["pagemoth"], true, "may already have one"},
			"only a hold":              {s["burrowfile"], true, "put this on hold"},
			"suspended without access": {m["oxbow"], false, "You no longer have access"},
		} {
			if msg := c.got.Message; c.got.NeedsAdmin != c.needsAdmin || msg == nil || !strings.Contains(*msg, c.says) {
				t.Errorf("%s: %+v", name, c.got)
			}
		}
	})

	t.Run("history", func(t *testing.T) {
		seen := map[string]bool{}
		for _, h := range []struct {
			who     *visitor
			service string
		}{{milo, "lanternbox"}, {milo, "burrowfile"}, {milo, "oxbow"}, {tess, "lanternbox"}, {tess, "gullwire"}} {
			var r struct{ Entries []struct{ Event, By string } }
			h.who.call("GET", "/services/"+h.service+"/history?limit=100", nil, &r)
			for _, e := range r.Entries {
				seen[e.Event+" "+e.By] = true
			}
		}
		for _, want := range []string{"register you", "register sign_in", "suspend sign_in", "suspend admin", "update identity", "update system"} {
			if !seen[want] {
				t.Errorf("no %q in %v", want, seen)
			}
		}
	})

	t.Run("actions", func(t *testing.T) {
		types, dangerous := map[string]bool{}, false
		for _, a := range milo.services()["lanternbox"].Actions {
			dangerous = dangerous || a.Dangerous
			for _, i := range a.Inputs {
				types[i.Type] = true
			}
		}
		for _, want := range []string{"text", "password", "email", "number", "textarea", "select", "checkbox"} {
			if !types[want] {
				t.Errorf("no action has a %s input", want)
			}
		}
		if !dangerous {
			t.Error("no dangerous action")
		}
		var e apiError
		in := map[string]any{"input": map[string]any{"password": "milo-is-the-best"}}
		if code := milo.call("POST", "/services/lanternbox/actions/set_password", in, &e); code != 422 || !strings.Contains(e.Error.Message, "must not contain your login") {
			t.Errorf("UserError: %d %+v", code, e)
		}
		for id, input := range map[string]map[string]any{
			"add_device": {"name": "Tablet", "system": "Linux"}, "reset_password": nil, "empty_trash": nil,
		} {
			if code := milo.call("POST", "/services/burrowfile/actions/"+id, map[string]any{"input": input}, nil); code != 200 {
				t.Errorf("burrowfile %s: %d", id, code)
			}
		}
	})

	t.Run("secrets after the first sign-in", func(t *testing.T) {
		var p struct {
			Items []struct {
				ServiceID string `json:"service_id"`
				Secrets   []struct{ Description *string }
			}
		}
		ivo.call("POST", "/pending-secrets", nil, &p)
		if len(p.Items) != 1 || p.Items[0].ServiceID != "burrowfile" || len(p.Items[0].Secrets) != 2 || p.Items[0].Secrets[0].Description == nil {
			t.Errorf("pending: %+v", p)
		}
	})

	t.Run("admin", func(t *testing.T) {
		var users struct {
			Users []struct{ Sub, Username string }
		}
		juno.call("GET", "/admin/users", nil, &users)
		if len(users.Users) < 12 {
			t.Errorf("only %d users", len(users.Users))
		}
		sub := map[string]string{}
		for _, u := range users.Users {
			sub[u.Username] = u.Sub
		}
		var c struct {
			Candidate *struct {
				ExternalID string `json:"external_id"`
			}
			TakenBy *struct{ Username string } `json:"taken_by"`
		}
		if juno.call("GET", "/admin/links/"+sub["theo"]+"/lanternbox/candidate", nil, &c); c.Candidate == nil || c.TakenBy != nil {
			t.Errorf("theo's old account was not found: %+v", c)
		}
		if juno.call("GET", "/admin/links/"+sub["kit"]+"/lanternbox/candidate", nil, &c); c.TakenBy == nil || c.TakenBy.Username != "otis" {
			t.Errorf("kit's account should be linked to otis: %+v", c)
		}
		checks := map[string]bool{}
		for _, name := range []string{"lanternbox_db", "burrowfile_api", "gullwire_api"} {
			var r struct{ OK bool }
			juno.call("POST", "/admin/connections/"+name+"/check", nil, &r)
			checks[name] = r.OK
		}
		if fmt.Sprint(checks) != "map[burrowfile_api:true gullwire_api:false lanternbox_db:true]" {
			t.Errorf("connection checks: %v", checks)
		}
		seen, oldest := map[string]bool{}, time.Now()
		before := ""
		for {
			var a struct {
				Entries []struct {
					TS        time.Time
					ActorType string `json:"actor_type"`
					Outcome   string
				}
				NextBefore *int64 `json:"next_before"`
			}
			juno.call("GET", "/admin/audit?limit=200"+before, nil, &a)
			for _, e := range a.Entries {
				seen[e.ActorType], seen[e.Outcome] = true, true
				if e.TS.Before(oldest) {
					oldest = e.TS
				}
			}
			if a.NextBefore == nil {
				break
			}
			before = fmt.Sprintf("&before=%d", *a.NextBefore)
		}
		for _, want := range []string{"user", "admin", "scim", "system", "ok", "error", "skipped"} {
			if !seen[want] {
				t.Errorf("the audit log has no %q entry", want)
			}
		}
		if time.Since(oldest) < 21*24*time.Hour {
			t.Errorf("the audit log only goes back to %s", oldest)
		}
	})

	t.Run("a fixed script is picked up", func(t *testing.T) {
		scripts := regexp.MustCompile(`Edit (\S+) and`).FindStringSubmatch(d.out.String())
		if scripts == nil {
			t.Fatalf("the output does not say where the scripts are:\n%s", d.out)
		}
		path := filepath.Join(scripts[1], "marlpit.js")
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		save := func(s string) {
			if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		wait := func(what string, ok func() bool) {
			t.Helper()
			for range 100 {
				if ok() {
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Fatalf("%s\n%s", what, d.log)
		}
		fixed := strings.Replace(string(src), "register(ctx {", "register(ctx) {", 1)
		save(fixed)
		wait("the service did not come back", func() bool { return tess.services()["marlpit"].Available })
		// A new mistake must not take it down again.
		save(string(src))
		wait("the problem was not logged", func() bool { return strings.Contains(d.log.String(), "script not reloaded") })
		if !tess.services()["marlpit"].Available {
			t.Error("a typo took a working service down")
		}
	})

	t.Run("somebody else", func(t *testing.T) {
		v := d.visitor()
		res, err := v.c.Get(d.origin + "/auth/login")
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(res.Body)
		res.Body.Close()
		q := res.Request.URL.Query()
		if !strings.HasPrefix(res.Request.URL.Path, idpPath) || !strings.Contains(string(page), "Somebody else") {
			t.Fatalf("sign-in page: %s\n%s", res.Request.URL, page)
		}
		q.Set("custom_username", "sam")
		q.Set("custom_name", "Sam Example")
		q.Set("custom_email", "sam@bridgerr.example")
		q.Set("custom_sub", "dev-custom")
		q.Add("custom_group", "makers")
		if res, err = v.c.Get(d.origin + idpPath + "/authorize?" + q.Encode()); err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if _, ok := v.services()["oxbow"]; !ok {
			t.Errorf("sam is in makers but sees %v (ended at %s)", v.services(), res.Request.URL)
		}

	})

	t.Run("cancelling", func(t *testing.T) {
		v := d.visitor()
		res, err := v.c.Get(d.origin + "/auth/login")
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(res.Body)
		res.Body.Close()
		cancel := regexp.MustCompile(`href="([^"]+)">Cancel`).FindSubmatch(page)
		if cancel == nil {
			t.Fatal("no way to cancel")
		}
		if res, err = v.c.Get(html.UnescapeString(string(cancel[1]))); err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if !strings.Contains(res.Request.URL.RawQuery, "login_error=") {
			t.Errorf("cancelling ended at %s", res.Request.URL)
		}
	})

	t.Run("other host names are refused", func(t *testing.T) {
		for host, want := range map[string]int{"evil.example": 403, "127.0.0.1.evil.example": 403, "localhost:1234": 200, "[::1]": 200} {
			req, _ := http.NewRequest("GET", d.origin+"/api/v1/hello", nil)
			req.Host = host
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != want {
				t.Errorf("Host %s: %d, want %d", host, res.StatusCode, want)
			}
		}
	})

	d.stop()
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("left behind after stopping: %v", left)
	}
}

const realConfig = `
server: { base_url: https://accounts.example.com }
database: { path: ./real.db }
oidc:
  issuer: https://id.example.com
  client_id: bridgerr
  client_secret: { env: BRIDGERR_TEST_UNSET }
  name: Real IdP
admin_groups: [admins]
connections:
  appdb: { type: sqlite, path: ./app.db }
services:
  app:
    script: app.js
    connections: { db: appdb }
    access: { groups: [users] }
`

const realScript = `
export function options(user) { return { name: user.username }; }
export function register(ctx) {
  ctx.conn.db.exec("INSERT INTO accounts (name) VALUES (?)", [ctx.options.name]);
  return { externalId: ctx.options.name };
}
export function suspend() {}
export function resume() {}
`

func writeReal(t *testing.T) (dir, cfg string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg = filepath.Join(dir, "config.yaml")
	for path, body := range map[string]string{cfg: realConfig, filepath.Join(dir, "scripts", "app.js"): realScript} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, cfg
}

// The author's own services, without their identity provider, database file,
// secrets or apps.
func TestConfigWithMocks(t *testing.T) {
	dir, cfg := writeReal(t)
	d := start(t, Options{Config: cfg, Mock: true})
	uma := d.as("uma")
	if s := uma.services()["app"]; !s.Available || s.Status != "unlinked" {
		t.Fatalf("app: %+v\n%s", s, d.log)
	}
	if code := uma.call("POST", "/services/app/activate", nil, nil); code != 200 {
		t.Fatalf("activate: %d\n%s", code, d.log)
	}
	if s := d.as("nils").services(); len(s) != 0 {
		t.Errorf("nils is in no group but sees %v", s)
	}
	if code := d.as("ada").call("GET", "/admin/overview", nil, nil); code != 200 {
		t.Errorf("ada is not an administrator: %d", code)
	}
	d.stop()
	for _, name := range []string{"real.db", "app.db"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s was opened: %v", name, err)
		}
	}
}

// "SCIM is disabled (scim.enabled: false)" is wrong for whoever enabled it.
func TestSaysThatSCIMIsIgnored(t *testing.T) {
	_, cfg := writeReal(t)
	for enabled, want := range map[bool]string{true: ignoresSCIM, false: "SCIM is disabled (scim.enabled: false)"} {
		body := realConfig
		if enabled {
			body += "scim: { enabled: true, token: { env: BRIDGERR_TEST_UNSET } }\n"
		}
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		d := start(t, Options{Config: cfg, Mock: true})
		res, err := http.Get(d.origin + "/scim/v2/Users")
		if err != nil {
			t.Fatal(err)
		}
		var e struct{ Status, Detail string }
		err = json.NewDecoder(res.Body).Decode(&e)
		res.Body.Close()
		if err != nil || res.StatusCode != 404 || e.Status != "404" || e.Detail != want {
			t.Errorf("scim.enabled: %v answers %d %+v, %v", enabled, res.StatusCode, e, err)
		}
		if logged := strings.Contains(d.log.String(), ignoresSCIM); logged != enabled {
			t.Errorf("scim.enabled: %v, logged: %v", enabled, logged)
		}
		d.stop()
	}
}

func TestDatabaseIsKeptWhenAsked(t *testing.T) {
	dir, cfg := writeReal(t)
	db := filepath.Join(dir, "play.db")
	for i, want := range []string{"unlinked", "active"} {
		d := start(t, Options{Config: cfg, Mock: true, Database: db})
		uma := d.as("uma")
		if s := uma.services()["app"]; s.Status != want {
			t.Fatalf("run %d: %+v", i, s)
		}
		uma.call("POST", "/services/app/activate", nil, nil)
		d.stop()
	}
}

func TestRefusesToBeReachable(t *testing.T) {
	for _, addr := range []string{":0", "0.0.0.0:0", "[::]:0", "192.0.2.1:0", "example.com:0", "8787"} {
		if ln, _, err := listen(addr); err == nil {
			ln.Close()
			t.Errorf("--listen %s was accepted", addr)
		}
	}
	for _, u := range []string{"https://accounts.example.com", "http://192.0.2.1:5173", "http://localhost.evil.example", "localhost:5173", "http://localhost:5173/app", ""} {
		if _, err := checkBaseURL(u); err == nil {
			t.Errorf("--base-url %q was accepted", u)
		}
	}
	for _, o := range []Options{{Mock: true}, {Database: "x.db"}} {
		o.Listen = "127.0.0.1:0"
		if err := Run(t.Context(), o); err == nil || !strings.Contains(err.Error(), "--config") {
			t.Errorf("%+v: %v", o, err)
		}
	}
}

// Everybody who can reach a playground is an administrator. The packages
// behind `bridgerr serve` must therefore not know it exists.
func TestOnlyTheDevCommandImportsThis(t *testing.T) {
	root := filepath.Join("..", "..")
	var importers []string
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() && slices.Contains([]string{"web", "node_modules", ".git"}, e.Name()) {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, i := range f.Imports {
			if strings.HasSuffix(strings.Trim(i.Path.Value, `"`), "/internal/devmode") {
				rel, _ := filepath.Rel(root, path)
				importers = append(importers, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(importers) != 1 || importers[0] != "cmd/bridgerr/dev.go" {
		t.Fatalf("imported by %v, want only cmd/bridgerr/dev.go", importers)
	}
}
