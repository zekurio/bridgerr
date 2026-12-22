package server

import (
	"io"
	"net/url"
	"strings"
	"testing"
)

// tryLogin signs in like login and returns the code of a refusal.
func (b *browser) tryLogin(claims map[string]any) string {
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
	q, _ := url.ParseQuery(res.Request.URL.RawQuery)
	return q.Get("login_error")
}

func (f *fixture) users() string {
	f.t.Helper()
	users, err := f.srv.Store.ListUsers(f.t.Context(), true)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, u := range users {
		out = append(out, u.Sub+"="+u.Username)
	}
	return strings.Join(out, " ")
}

func TestSignInWithATakenUsername(t *testing.T) {
	f := newFixture(t)
	root, zoe, other := f.browser(), f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	zoe.login(claimsOf("zoe-sub", "zoë", "users"))
	zoe.want(zoe.post("/api/v1/services/demo/activate", nil), 200)

	// Capitals and a decomposed diaeresis: still the same name.
	twin := claimsOf("twin-sub", "ZOE\u0308", "users")
	if code := other.tryLogin(twin); code != "username_taken" {
		t.Fatalf("login_error = %q", code)
	}
	other.want(other.get("/api/v1/me"), 401)
	if got := f.users(); got != "root-sub=root zoe-sub=zoë" {
		t.Fatalf("users: %s", got)
	}
	zoe.want(zoe.get("/api/v1/me"), 200)
	e := root.want(root.get("/api/v1/admin/audit?event=login&outcome=error"), 200)
	if len(e.list("entries")) != 1 || !strings.Contains(e.get("entries", 0, "message").(string), "zoe-sub") {
		t.Fatalf("an admin cannot tell who holds the name: %s", e.raw)
	}

	// Somebody known by another name is refused as well, and keeps it.
	bob := f.browser()
	bob.login(claimsOf("bob-sub", "bob", "users"))
	if msg := f.browser().tryLogin(claimsOf("bob-sub", "Zoë", "users")); msg == "" {
		t.Fatal("a rename took a name that is in use")
	}
	if got := f.users(); !strings.Contains(got, "bob-sub=bob") {
		t.Fatalf("users: %s", got)
	}

	// The way out: the old record gives up its account, then it no longer
	// stands in the way of the same spelling. The newcomer does not inherit
	// anything.
	root.want(root.post("/api/v1/admin/links/zoe-sub/demo/unlink", nil), 200)
	if code := other.tryLogin(twin); code != "username_taken" {
		t.Fatalf("a variant took the name: %q", code)
	}
	other.login(claimsOf("twin-sub", "zoë", "users"))
	other.login(twin) // from here on it is a change of their own name
	zoe.want(zoe.get("/api/v1/me"), 401)
	if s := other.service("demo"); s == nil || s["status"] != "unlinked" {
		t.Fatalf("the newcomer's card: %v", s)
	}
}

func TestSCIMUsernamesAreFolded(t *testing.T) {
	f := newFixture(t)
	f.scim("POST", "/Users", scimUser("a-sub", "Ångström", true), 201)
	f.scim("POST", "/Users", scimUser("b-sub", "ÅNGSTRÖM", true), 409)
	f.scim("POST", "/Users", scimUser("b-sub", "bert", true), 201)
	f.scim("PUT", "/Users/b-sub", scimUser("b-sub", "a\u030angstro\u0308m", true), 409)
	f.scim("PUT", "/Users/a-sub", scimUser("a-sub", "ångström", true), 200)
}

// docs/scim-and-groups.md says how to get out of this.
func TestSCIMUsernameSwap(t *testing.T) {
	f := newFixture(t)
	f.scim("POST", "/Users", scimUser("a-sub", "ada", true), 201)
	f.scim("POST", "/Users", scimUser("b-sub", "bob", true), 201)
	for range 2 {
		f.scim("PUT", "/Users/a-sub", scimUser("a-sub", "bob", true), 409)
		f.scim("PUT", "/Users/b-sub", scimUser("b-sub", "ada", true), 409)
	}
	f.scim("PUT", "/Users/a-sub", scimUser("a-sub", "third", true), 200)
	f.scim("PUT", "/Users/b-sub", scimUser("b-sub", "ada", true), 200)
	f.scim("PUT", "/Users/a-sub", scimUser("a-sub", "bob", true), 200)
}
