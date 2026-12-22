package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/store"
)

// holdCallback walks to the IdP and back, but does not deliver the callback.
func (b *browser) holdCallback(claims map[string]any) string {
	b.f.t.Helper()
	return b.holdCallbackFor(claims, "/")
}

func (b *browser) holdCallbackFor(claims map[string]any, returnTo string) string {
	b.f.t.Helper()
	b.f.idp.mu.Lock()
	b.f.idp.next = claims
	b.f.idp.mu.Unlock()
	var callback string
	b.c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Path == "/auth/callback" {
			callback = r.URL.RequestURI()
			return http.ErrUseLastResponse
		}
		return nil
	}
	defer func() { b.c.CheckRedirect = nil }()
	res, err := b.c.Get(b.f.base + "/auth/login?return_to=" + url.QueryEscape(returnTo))
	if err != nil {
		b.f.t.Fatal(err)
	}
	res.Body.Close()
	if callback == "" {
		b.f.t.Fatalf("the sign-in ended at %s", res.Request.URL)
	}
	return callback
}

// deliver opens a callback and returns the code of a refused sign-in.
func (b *browser) deliver(callback string) string {
	b.f.t.Helper()
	res, err := b.c.Get(b.f.base + callback)
	if err != nil {
		b.f.t.Fatal(err)
	}
	res.Body.Close()
	return res.Request.URL.Query().Get("login_error")
}

// refusals lists the messages of audit entries with outcome "error".
func (f *fixture) refusals(event string) []string {
	f.t.Helper()
	entries, err := f.srv.Store.ListAudit(f.t.Context(), store.AuditFilter{Event: event, Outcome: "error", Limit: 100})
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Message)
	}
	return out
}

func (f *fixture) user(sub string) *store.User {
	f.t.Helper()
	u, err := f.srv.Store.GetUser(f.t.Context(), sub)
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

// scimEve pushes eve with access to demo, signs her in and sets up her account.
func scimEve(t *testing.T) (*fixture, *browser) {
	f := newFixture(t)
	f.scim("POST", "/Users", scimUser("eve-sub", "eve", true), 201)
	f.scim("POST", "/Groups", scimGroup("g", "users", "eve-sub"), 201)
	eve := f.browser()
	eve.login(claimsOf("eve-sub", "eve", "users"))
	eve.want(eve.post("/api/v1/services/demo/activate", nil), 200)
	return f, eve
}

func patchActive(active bool) map[string]any {
	return map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": active}},
	}
}

func TestSignInBegunBeforeADeactivation(t *testing.T) {
	f, eve := scimEve(t)
	late := f.browser()
	callback := late.holdCallback(claimsOf("eve-sub", "eve", "users"))

	f.scim("PUT", "/Users/eve-sub", scimUser("eve-sub", "eve", false), 200)
	f.srv.Queue.Flush()
	eve.want(eve.get("/api/v1/me"), 401)

	if code := late.deliver(callback); code != "deactivated" {
		t.Errorf("login_error = %q", code)
	}
	late.want(late.get("/api/v1/me"), 401)
	if f.user("eve-sub").Active || !f.appRow("accounts", "eve").disabled {
		t.Error("the sign-in brought a deactivated person back")
	}
	if got := f.refusals("login"); len(got) != 1 || !strings.Contains(got[0], "deactivated") {
		t.Errorf("audit log: %q", got)
	}

	f.scim("PATCH", "/Users/eve-sub", patchActive(true), 200)
	f.srv.Queue.Flush()
	f.browser().login(claimsOf("eve-sub", "eve", "users"))
	if f.appRow("accounts", "eve").disabled {
		t.Error("the account stays off after the person was activated again")
	}
}

func TestSignInBegunBeforeADeletion(t *testing.T) {
	for name, flush := range map[string]bool{"tombstone left": false, "record gone": true} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.scim("POST", "/Users", scimUser("eve-sub", "eve", true), 201)
			late := f.browser()
			callback := late.holdCallback(claimsOf("eve-sub", "eve", "users"))
			f.scim("DELETE", "/Users/eve-sub", nil, 204)
			if flush {
				f.srv.Queue.Flush()
				if got := f.users(); got != "" {
					t.Fatalf("users: %s", got)
				}
			}
			if code := late.deliver(callback); code != "deactivated" {
				t.Errorf("login_error = %q", code)
			}
			late.want(late.get("/api/v1/me"), 401)
			if flush && f.users() != "" {
				t.Errorf("the sign-in recreated %s", f.users())
			}

			// The IdP let them in after the deletion, so it knows them again.
			f.browser().login(claimsOf("eve-sub", "eve", "users"))
			if u := f.user("eve-sub"); !u.Usable() {
				t.Errorf("after a new sign-in: %+v", u)
			}
		})
	}
}

// Without SCIM nobody would ever correct what an old push said.
func TestSignInAfterSCIMWasTurnedOff(t *testing.T) {
	f := newFixture(t)
	f.scim("POST", "/Users", scimUser("eve-sub", "eve", false), 201)
	if code := f.browser().tryLogin(claimsOf("eve-sub", "eve", "users")); code != "deactivated" {
		t.Fatalf("login_error = %q", code)
	}
	f.srv.Config.SCIM.Enabled = false
	f.browser().login(claimsOf("eve-sub", "eve", "users"))
}

// The record and what SCIM last said can differ, for example in a database
// from before sign-ins were refused. The next push has to put that right even
// when it repeats the last one.
func TestRepeatedDeactivationIsCarriedOut(t *testing.T) {
	for _, method := range []string{"PUT", "PATCH"} {
		t.Run(method, func(t *testing.T) {
			f, _ := scimEve(t)
			f.scim("PUT", "/Users/eve-sub", scimUser("eve-sub", "eve", false), 200)
			f.srv.Queue.Flush()
			if _, _, err := f.srv.Store.MutateUser(t.Context(), "eve-sub", func(u *store.User, _ bool) error {
				u.Active = true
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			f.srv.Sweep(t.Context())
			if f.appRow("accounts", "eve").disabled {
				t.Fatal("the test needs a usable account")
			}
			if err := f.srv.Store.CreateSession(t.Context(), "left-over", "eve-sub", time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}

			body := patchActive(false)
			if method == "PUT" {
				body = scimUser("eve-sub", "eve", false)
			}
			f.scim(method, "/Users/eve-sub", body, 200)
			f.srv.Queue.Flush()
			if f.user("eve-sub").Active || !f.appRow("accounts", "eve").disabled {
				t.Error("the account stayed on")
			}
			if _, err := f.srv.Store.SessionUser(t.Context(), "left-over"); err == nil {
				t.Error("the session stayed")
			}
		})
	}
}

func TestDeactivationWinsOverATakenUsername(t *testing.T) {
	f, eve := scimEve(t)
	f.scim("POST", "/Users", scimUser("bob-sub", "bob", true), 201)
	f.scim("PUT", "/Users/eve-sub", scimUser("eve-sub", "bob", false), 409)
	f.srv.Queue.Flush()
	eve.want(eve.get("/api/v1/me"), 401)
	if u := f.user("eve-sub"); u.Active || u.Username != "eve" || !f.appRow("accounts", "eve").disabled {
		t.Errorf("after the push: %+v", u)
	}
	// The IdP has to see what is still different, or it never tries again.
	if got := f.scim("GET", "/Users/eve-sub", nil, 200); got["userName"] != "eve" || got["active"] != false {
		t.Errorf("SCIM says %v", got)
	}
	if got := f.refusals("scim.user.update"); len(got) != 1 || !strings.Contains(got[0], "bob") {
		t.Errorf("audit log: %q", got)
	}

	// Somebody who stays active keeps everything, and an admin can see why.
	f.scim("PUT", "/Users/bob-sub", scimUser("bob-sub", "eve", true), 409)
	if u := f.user("bob-sub"); u.Username != "bob" || !u.Active {
		t.Errorf("bob: %+v", u)
	}
	if got := f.refusals("scim.user.update"); len(got) != 2 {
		t.Errorf("audit log: %q", got)
	}
	f.scim("POST", "/Users", scimUser("eve2-sub", "eve", true), 409)
	if got := f.refusals("scim.user.create"); len(got) != 1 {
		t.Errorf("audit log: %q", got)
	}
}

// The name SCIM knows was given to somebody else while eve went by another.
func TestDeactivationAfterARenameAtSignIn(t *testing.T) {
	f, eve := scimEve(t)
	eve.login(claimsOf("eve-sub", "eve2", "users"))
	f.scim("POST", "/Users", scimUser("mal-sub", "eve", true), 201)
	f.scim("PATCH", "/Users/eve-sub", patchActive(false), 409)
	f.srv.Queue.Flush()
	eve.want(eve.get("/api/v1/me"), 401)
	if u := f.user("eve-sub"); u.Active || u.Username != "eve2" {
		t.Errorf("eve: %+v", u)
	}
}

func TestRemovalWinsOverARefusedGroupPush(t *testing.T) {
	for name, tt := range map[string]struct {
		push   map[string]any
		status int
	}{
		"taken name":     {scimGroup("g", "staff", "bob-sub"), 409},
		"unknown member": {scimGroup("g", "users", "bob-sub", "nobody"), 400},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := scimEve(t)
			f.scim("POST", "/Users", scimUser("bob-sub", "bob", true), 201)
			f.scim("POST", "/Groups", scimGroup("g2", "staff"), 201)
			f.scim("PUT", "/Groups/g", tt.push, tt.status)
			f.srv.Queue.Flush()
			if g := f.user("eve-sub").Groups; len(g) != 0 || !f.appRow("accounts", "eve").disabled {
				t.Errorf("eve keeps the groups %q", g)
			}
			if g := f.user("bob-sub").Groups; len(g) != 0 {
				t.Errorf("a refused push gave bob %q", g)
			}
			if got := f.refusals("scim.group.update"); len(got) != 1 {
				t.Errorf("audit log: %q", got)
			}
		})
	}
}

func TestSignInKeepsNoStateOnTheServer(t *testing.T) {
	f := newFixture(t)
	// More than the 10,000 that used to lock everybody else out.
	for range 10_050 {
		req, _ := http.NewRequest("GET", "/auth/login", nil)
		w := &discard{header: http.Header{}}
		f.srv.Handler().ServeHTTP(w, req)
		if to := w.header.Get("Location"); !strings.Contains(to, "/authorize?") {
			t.Fatalf("a sign-in went to %q", to)
		}
	}
	f.browser().login(claimsOf("eve-sub", "eve", "users"))
}

type discard struct{ header http.Header }

func (d *discard) Header() http.Header         { return d.header }
func (d *discard) Write(b []byte) (int, error) { return len(b), nil }
func (d *discard) WriteHeader(int)             {}

func TestReturnTo(t *testing.T) {
	f := newFixture(t)
	long := "/?q=" + strings.Repeat("&", 2044)
	for to, want := range map[string]string{
		"/admin/audit?q=a&b=\"<ü>\"": "/admin/audit?q=a&b=\"<ü>\"",
		long:                         long,
		long + "x":                   "/",
	} {
		b := f.browser()
		b.f.idp.next = claimsOf("eve-sub", "eve", "users")
		var landed string
		b.c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
			if via[len(via)-1].URL.Path == "/auth/callback" {
				landed = r.Response.Header.Get("Location")
				return http.ErrUseLastResponse
			}
			return nil
		}
		res, err := b.c.Get(f.base + "/auth/login?return_to=" + url.QueryEscape(to))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got, _ := url.PathUnescape(landed); got != want {
			t.Errorf("return_to of %d bytes led to %.80q", len(to), landed)
		}
	}
}

func TestLoginCookieCannotBeForged(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	callback := b.holdCallback(claimsOf("eve-sub", "eve", "users"))
	var sealed *http.Cookie
	for _, c := range b.c.Jar.Cookies(mustURL(f.base + "/auth/callback")) {
		if strings.Contains(c.Name, "login") {
			sealed = c
		}
	}
	if sealed == nil {
		t.Fatal("no login cookie")
	}
	state := mustURL(callback).Query().Get("state")
	if strings.Contains(sealed.Value, state) {
		t.Error("the cookie shows the state")
	}
	try := func(value string) string {
		req, _ := http.NewRequest("GET", f.base+callback, nil)
		req.AddCookie(&http.Cookie{Name: sealed.Name, Value: value})
		res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return mustURL(res.Header.Get("Location")).Query().Get("login_error")
	}
	flipped := []byte(sealed.Value)
	flipped[len(flipped)/2] ^= 1
	for _, v := range []string{"", state, "x", string(flipped), sealed.Value[:20]} {
		if code := try(v); code != "expired" {
			t.Errorf("cookie %.20q: login_error = %q", v, code)
		}
	}
	other := f.browser()
	other.holdCallback(claimsOf("mallory-sub", "mallory", "users"))
	for _, c := range other.c.Jar.Cookies(mustURL(f.base + "/auth/callback")) {
		if code := try(c.Value); code != "expired" {
			t.Errorf("the cookie of another sign-in: login_error = %q", code)
		}
	}
	// Browsers drop the cookie by then, other clients may not.
	f.srv.Store.SetClock(func() time.Time { return time.Now().Add(11 * time.Minute) })
	if code := try(sealed.Value); code != "expired" {
		t.Errorf("after 11 minutes: login_error = %q", code)
	}
	f.srv.Store.SetClock(time.Now)
	if code := try(sealed.Value); code != "" {
		t.Errorf("the real cookie: login_error = %q", code)
	}
}

func TestLargeHeadersAreRefused(t *testing.T) {
	f := newFixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.srv.Serve(ctx, ln, f.srv.Handler()) }()
	for size, want := range map[int]int{100: 200, 200_000: http.StatusRequestHeaderFieldsTooLarge} {
		res, err := http.Get("http://" + ln.Addr().String() + "/healthz?" + strings.Repeat("a", size))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%d bytes: status %d, want %d", size, res.StatusCode, want)
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestSignInWithoutAGroupsClaim(t *testing.T) {
	f := newFixture(t)
	eve := f.browser()
	eve.login(claimsOf("eve-sub", "eve", "users", "admins"))
	c := claimsOf("eve-sub", "eve")
	delete(c, "groups")
	again := f.browser()
	again.login(c)
	again.want(again.get("/api/v1/admin/overview"), 403)
	if g := f.user("eve-sub").Groups; len(g) != 0 {
		t.Errorf("groups: %q", g)
	}
}

func TestSignInWhenUserinfoFails(t *testing.T) {
	f := newFixture(t)
	eve := f.browser()
	eve.login(claimsOf("eve-sub", "eve", "users", "admins"))
	for name, broken := range map[string]func(){
		"no answer":              func() { f.idp.noUserinfo = true },
		"an answer about others": func() { f.idp.noUserinfo, f.idp.userinfoSub = false, "root-sub" },
	} {
		f.idp.mu.Lock()
		broken()
		f.idp.mu.Unlock()
		again := f.browser()
		if code := again.tryLogin(claimsOf("eve-sub", "eve", "users")); code != "provider_unavailable" {
			t.Errorf("%s: login_error = %q", name, code)
		}
		again.want(again.get("/api/v1/me"), 401)
	}
	if g := f.user("eve-sub").Groups; len(g) != 2 {
		t.Errorf("a refused sign-in changed the groups to %q", g)
	}
}

func TestOnlyTheSameSpellingTakesOverAName(t *testing.T) {
	for name, tt := range map[string]struct {
		claims map[string]any
		code   string
	}{
		"same spelling":    {claimsOf("new-sub", "root"), ""},
		"capitals":         {claimsOf("new-sub", "Root"), "username_taken"},
		"full-width":       {claimsOf("new-sub", "ＲＯＯＴ"), "username_taken"},
		"fallback claim":   {map[string]any{"sub": "new-sub", "nickname": "root"}, "username_taken"},
		"fallback, unused": {map[string]any{"sub": "new-sub", "nickname": "ruth"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			root := f.browser()
			root.login(claimsOf("root-sub", "root", "admins"))
			if code := f.browser().tryLogin(tt.claims); code != tt.code {
				t.Fatalf("login_error = %q, want %q", code, tt.code)
			}
			if tt.code != "" {
				root.want(root.get("/api/v1/me"), 200)
				f.browser().login(claimsOf("root-sub", "root", "admins"))
			}
		})
	}
}

func TestEmailAsAUsername(t *testing.T) {
	f := newFixture(t)
	for i, tt := range []struct {
		verified any
		want     string
	}{{true, "boss0@corp.example"}, {"true", "boss1@corp.example"}, {false, "sub2"}, {nil, "sub3"}} {
		sub := fmt.Sprintf("sub%d", i)
		c := map[string]any{"sub": sub, "email": fmt.Sprintf("boss%d@corp.example", i), "groups": []string{"users"}}
		if tt.verified != nil {
			c["email_verified"] = tt.verified
		}
		f.browser().login(c)
		if got := f.user(sub).Username; got != tt.want {
			t.Errorf("email_verified %v: username %q, want %q", tt.verified, got, tt.want)
		}
	}
}

func TestInvisibleCharactersInUsernames(t *testing.T) {
	f, _ := scimEve(t)
	for i, name := range []string{"EVE", "eve\u200b", "\ufeffeve", "e\u00adve", "ev\u2060e", "eve \u200b", "eve\ufe0f", "e\u3164ve", "eve\u2800", "\u2800eve", "eve\U0001d159", "e\U00016fe4ve", "eve\U00013441"} {
		if code := f.browser().tryLogin(claimsOf(fmt.Sprintf("n%d", i), name, "users")); code != "username_taken" {
			t.Errorf("%q: login_error = %q", name, code)
		}
		f.scim("POST", "/Users", scimUser(fmt.Sprintf("n%d", i), name, true), 409)
	}
	for i, name := range []string{"eve\x00", "mal\x1b[2J", "m\u0085al", "\u200b", "\u2800", "m\u2028al", "m\u2029al"} {
		if code := f.browser().tryLogin(claimsOf(fmt.Sprintf("c%d", i), name, "users")); code != "username_invalid" {
			t.Errorf("%q: login_error = %q", name, code)
		}
		f.scim("POST", "/Users", scimUser(fmt.Sprintf("c%d", i), name, true), 400)
	}
}

// What the provider says about the address reaches admins and scripts.
func TestVerifiedEmailIsKept(t *testing.T) {
	f := newFixture(t)
	root := f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	want := func(when string, verified bool) {
		t.Helper()
		r := root.want(root.get("/api/v1/admin/users/eve-sub"), 200)
		if r.get("email_verified") != verified || f.user("eve-sub").EmailVerified != verified {
			t.Errorf("%s: %s", when, r.raw)
		}
	}
	signIn := func(verified any) {
		t.Helper()
		c := claimsOf("eve-sub", "eve", "users")
		delete(c, "email_verified")
		if verified != nil {
			c["email_verified"] = verified
		}
		f.browser().login(c)
	}
	signIn(nil)
	want("no claim", false)
	signIn(true)
	want("verified", true)
	signIn(false)
	want("not verified", false)
	f.scim("POST", "/Users", scimUser("bob-sub", "bob", true), 201)
	if !f.user("bob-sub").EmailVerified {
		t.Error("a push counts as verified")
	}
	f.scim("PUT", "/Users/eve-sub", scimUser("eve-sub", "eve", true), 200)
	other := scimUser("eve-sub", "eve", true)
	other["emails"] = []map[string]any{{"value": "new@example.com", "primary": true}}
	f.scim("PUT", "/Users/eve-sub", other, 200)
	want("another address was pushed", true)
}
