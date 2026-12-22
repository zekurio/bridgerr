package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/store"
)

// A link on any website could empty the queue when this was a GET.
func TestPendingSecretsTakeAPost(t *testing.T) {
	f := newFixture(t)
	dave := f.browser()
	dave.login(claimsOf("dave-sub", "dave", "staff")) // wiki is provisioned at sign-in
	dave.want(dave.get("/api/v1/pending-secrets"), 405)
	dave.want(dave.do("POST", "/api/v1/pending-secrets", nil, false), 403)
	r := dave.want(dave.post("/api/v1/pending-secrets", nil), 200)
	if v, _ := r.get("items", 0, "secrets", 0, "value").(string); v == "" {
		t.Fatalf("the secret is gone: %s", r.raw)
	}
}

func TestLogoutChecksTheOrigin(t *testing.T) {
	f := newFixture(t)
	eve := f.browser()
	eve.login(claimsOf("eve-sub", "eve", "users"))
	for _, tt := range []struct {
		origin string
		status int
	}{{"https://evil.example", 403}, {"null", 403}, {f.base, 204}} {
		eve.want(eve.get("/api/v1/me"), 200)
		req, _ := http.NewRequest("POST", f.base+"/auth/logout", nil)
		req.Header.Set("X-Requested-With", "bridgerr")
		req.Header.Set("Origin", tt.origin)
		res, err := eve.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tt.status {
			t.Errorf("Origin %s: %d, want %d", tt.origin, res.StatusCode, tt.status)
		}
	}
	eve.want(eve.get("/api/v1/me"), 401)
}

// Without the prefix another host under the same domain can plant a session
// or a sign-in of its own.
func TestCookiesOverHTTPS(t *testing.T) {
	f := newFixture(t)
	f.browser().login(claimsOf("eve-sub", "eve", "users"))
	f.srv.Config.Server.BaseURL = "https://accounts.example.com"
	call := func(path string, cookie *http.Cookie) *http.Response {
		req := httptest.NewRequest("GET", path, nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		f.srv.Handler().ServeHTTP(w, req)
		return w.Result()
	}
	c := call("/auth/login", nil).Cookies()
	if len(c) != 1 || !strings.HasPrefix(c[0].Name, "__Host-bridgerr_login_") || !c[0].Secure || !c[0].HttpOnly || c[0].Path != "/" || c[0].Domain != "" {
		t.Errorf("login cookie: %v", c)
	}

	sum := sha256.Sum256([]byte("token"))
	if err := f.srv.Store.CreateSession(t.Context(), hex.EncodeToString(sum[:]), "eve-sub", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for name, status := range map[string]int{"bridgerr_session": 401, "__Host-bridgerr_session": 200} {
		if res := call("/api/v1/me", &http.Cookie{Name: name, Value: "token"}); res.StatusCode != status {
			t.Errorf("a session in %s: %d, want %d", name, res.StatusCode, status)
		}
	}
}

func TestUnfinishedSetupWaitsForAnAdmin(t *testing.T) {
	f := newFixture(t)
	root, ada := f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	ada.login(claimsOf("ada-sub", "ada", "users"))
	if err := f.srv.Store.BeginRegistration(t.Context(), "ada-sub", "demo"); err != nil {
		t.Fatal(err)
	}
	r := ada.want(ada.post("/api/v1/services/demo/activate", nil), 409)
	card, _ := r.get("service").(map[string]any)
	if msg := fmt.Sprint(card["status_message"]); card["needs_admin"] != true || card["can"].(map[string]any)["activate"] != false ||
		strings.Contains(strings.ToLower(msg), "try again") {
		t.Errorf("card: %v", card)
	}
	ada.want(ada.post("/api/v1/services/demo/delete", nil), 409)
	ada.want(ada.post("/api/v1/services/demo/sync", nil), 409)

	checked := root.want(root.post("/api/v1/admin/users/ada-sub/reconcile", nil), 200)
	if msg := fmt.Sprint(checked.get("links", 0, "message")); checked.get("links", 0, "error_kind") != "unfinished" || !strings.Contains(msg, "Left alone") {
		t.Errorf("check everything: %s", checked.raw)
	}
	if f.appRow("accounts", "ada") != nil {
		t.Fatal("check everything ran the setup again")
	}
	if u := root.want(root.get("/api/v1/admin/users/ada-sub"), 200); u.get("links", 0, "message") != nil {
		t.Errorf("a message without a check: %s", u.raw)
	}
	root.want(root.post("/api/v1/admin/links/ada-sub/demo/retry", nil), 200)
	if f.appRow("accounts", "ada") == nil {
		t.Fatal("an explicit retry did nothing")
	}
}

// What a batch did not get to used to wait for the next sweep.
func TestAPushThatRunsOutOfTimeGoesOn(t *testing.T) {
	f := newFixture(t, func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "scripts", "app.js"), []byte(slowSuspend), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "services.d", "wiki.yaml")); err != nil {
			t.Fatal(err)
		}
	})
	subs := []string{"a", "b", "c"}
	for _, sub := range subs {
		f.browser().login(claimsOf(sub, "user-"+sub, "users"))
		if _, err := f.srv.Engine.Activate(t.Context(), engine.System, sub, "demo"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.srv.Store.MutateUser(t.Context(), sub, func(u *store.User, _ bool) error { u.ClaimGroups = nil; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	f.srv.Close()
	next, err := New(f.srv.Config, Options{Log: f.srv.log, SCIMQuiet: 10 * time.Millisecond, BatchTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	next.Queue.Add(subs...)
	for range 100 {
		off, err := next.Store.ListLinks(t.Context(), store.LinkFilter{Statuses: []string{store.StatusSuspended}})
		if err != nil {
			t.Fatal(err)
		}
		if len(off) == len(subs) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("some accounts were never reached")
}
