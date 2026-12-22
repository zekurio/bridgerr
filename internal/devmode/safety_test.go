package devmode

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/server"
)

// A web page the developer has open could sign them in with a link or a
// hidden frame, and signing in runs hooks.
func TestAnotherWebsiteCannotSignIn(t *testing.T) {
	_, cfg := writeReal(t)
	d := start(t, Options{Config: cfg, Mock: true})
	get := func(v *visitor, path, site string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", d.origin+path, nil)
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site) // Go repeats it after a redirect, like a browser
		}
		res, err := v.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res, string(body)
	}
	for site, status := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 200, "none": 200, "": 200} {
		v := d.visitor()
		signedIn := map[int]int{200: 200, 403: 401}[status]
		if res, body := get(v, loginPath+"uma", site); res.StatusCode != status || status == 403 && !strings.Contains(body, "Another website") {
			t.Errorf("Sec-Fetch-Site %q: %d %s", site, res.StatusCode, body)
		}
		if code := v.call("GET", "/me", nil, nil); code != signedIn {
			t.Errorf("Sec-Fetch-Site %q: signed in: %d", site, code)
		}

		// With --base-url bridgerr itself is another site, so asking works.
		v = d.visitor()
		page, body := get(v, "/auth/login", site)
		if page.StatusCode != 200 || !strings.Contains(body, "Who are you today?") {
			t.Fatalf("Sec-Fetch-Site %q: the sign-in page answers %d", site, page.StatusCode)
		}
		for _, choice := range []string{"&persona=uma", "&custom_username=sam"} {
			v := d.visitor()
			page, _ := get(v, "/auth/login", site)
			if res, _ := get(v, page.Request.URL.RequestURI()+choice, site); res.StatusCode != status {
				t.Errorf("Sec-Fetch-Site %q with %s: %d", site, choice, res.StatusCode)
			}
			if code := v.call("GET", "/me", nil, nil); code != signedIn {
				t.Errorf("Sec-Fetch-Site %q with %s: signed in: %d", site, choice, code)
			}
		}
	}
}

// With --base-url the page of bridgerr is at another port, or even at another
// site: localhost and 127.0.0.1 are two.
func TestOwnPageElsewhereMaySignIn(t *testing.T) {
	const origin, base = "http://127.0.0.1:8787", "http://localhost:5173"
	p, err := newIDP(origin, base, demoPersonas(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"same-site", "cross-site"} {
		for from, status := range map[string]int{
			base + "/": 303, base + "/admin/people": 303,
			"": 403, "http://localhost:5174/": 403, "https://evil.example/" + base: 403, "http://localhost:5173.evil.example/": 403,
		} {
			r := httptest.NewRequest("GET", origin+loginPath+"juno", nil)
			r.Header.Set("Sec-Fetch-Site", site)
			r.Header.Set("Referer", from)
			w := httptest.NewRecorder()
			p.handler().ServeHTTP(w, r)
			if w.Code != status {
				t.Errorf("%s from %q: %d, want %d", site, from, w.Code, status)
			}
			if to := w.Header().Get("Location"); status == 303 && to != base+"/auth/login" {
				t.Errorf("goes on at %s", to)
			}
		}
	}
}

// Another local server can set cookies for this one.
func TestPlantedPersonaCookie(t *testing.T) {
	_, cfg := writeReal(t)
	d := start(t, Options{Config: cfg, Mock: true})
	v := d.visitor()
	at, _ := url.Parse(d.origin + idpPath + "/authorize")
	v.c.Jar.SetCookies(at, []*http.Cookie{{Name: personaCookie, Value: "uma", Path: idpPath}})
	res, err := v.c.Get(d.origin + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if code := v.call("GET", "/me", nil, nil); code != 401 || res.Request.URL.Path != idpPath+"/authorize" {
		t.Fatalf("signed in: %d, ended at %s", code, res.Request.URL)
	}
}

// A choice of /dev/login is for the sign-in that follows, not for a later one.
func TestPersonaCookieWorksOnce(t *testing.T) {
	p, err := newIDP("http://127.0.0.1:1", "http://127.0.0.1:1", []Persona{person("uma", "Uma", "")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, cookies ...*http.Cookie) *http.Response {
		r := httptest.NewRequest("GET", "http://127.0.0.1:1"+path, nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		p.handler().ServeHTTP(w, r)
		return w.Result()
	}
	picked := get(loginPath + "uma").Cookies()
	if len(picked) != 1 {
		t.Fatalf("cookies: %v", picked)
	}
	authorize := idpPath + "/authorize?" + url.Values{
		"client_id": {p.clientID}, "redirect_uri": {p.redirectURI}, "response_type": {"code"}, "state": {"s"},
		"code_challenge": {"c"}, "code_challenge_method": {"S256"},
	}.Encode()
	if res := get(authorize, picked[0]); !strings.Contains(res.Header.Get("Location"), "code=") {
		t.Fatalf("first use: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res := get(authorize, picked[0]); res.StatusCode != 200 {
		t.Fatalf("second use: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestSaysWhatIsReal(t *testing.T) {
	dir, cfg := writeReal(t)
	app, play := filepath.Join(dir, "app.db"), filepath.Join(dir, "play.db")
	for _, c := range []struct {
		o          Options
		says, not_ []string
	}{
		{Options{Config: cfg}, []string{"connections are REAL", "appdb  " + app, "in the apps stays"}, []string{"stand-ins", "Everything is gone"}},
		{Options{Config: cfg, Database: play}, []string{"connections are REAL", "in the apps stays", play}, []string{"Everything is gone"}},
		{Options{Config: cfg, Database: play, Mock: true}, []string{"stand-ins", "Only " + play + " stays"}, []string{"REAL"}},
		{Options{Config: cfg, Mock: true}, []string{"stand-ins", "Everything is gone"}, []string{"REAL"}},
	} {
		d := start(t, c.o)
		d.stop()
		for _, s := range c.says {
			if !strings.Contains(d.out.String(), s) {
				t.Errorf("mock %v, database %q: %q is missing in\n%s", c.o.Mock, c.o.Database, s, d.out)
			}
		}
		for _, s := range c.not_ {
			if strings.Contains(d.out.String(), s) {
				t.Errorf("mock %v, database %q: unexpected %q in\n%s", c.o.Mock, c.o.Database, s, d.out)
			}
		}
	}
}

// The groups of the personas would suspend everybody in a real database.
func TestRefusesADatabaseOfSomebodyElse(t *testing.T) {
	dir, path := writeReal(t)
	db := filepath.Join(dir, "play.db")
	try := func(file string) error {
		return Run(t.Context(), Options{Config: path, Mock: true, Listen: "127.0.0.1:0", Database: file})
	}

	// Made here, then used by the real thing.
	start(t, Options{Config: path, Mock: true, Database: db}).stop()
	start(t, Options{Config: path, Mock: true, Database: db}).stop()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database.Path, cfg.Server.Listen = db, "127.0.0.1:0"
	srv, err := server.New(cfg, server.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := srv.Run(ctx); err != nil {
		t.Fatal(err)
	}

	foreign := filepath.Join(dir, "foreign.db")
	c, err := sql.Open("sqlite", foreign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(`CREATE TABLE users (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	c.Close()

	for _, file := range []string{db, foreign} {
		before, _ := os.ReadFile(file)
		if err := try(file); err == nil || !strings.Contains(err.Error(), "serve` has used this file") {
			t.Errorf("%s: %v", file, err)
		}
		if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
			t.Errorf("%s was changed", file)
		}
	}
	if err := try(path); err == nil || !strings.Contains(err.Error(), "not a database") {
		t.Errorf("a text file: %v", err)
	}
}
