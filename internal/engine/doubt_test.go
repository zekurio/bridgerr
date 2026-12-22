package engine

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/store"
)

// A failed attempt, then an admin's retry: the person has to get the password
// that only this run knows.
func TestSecretsOfAnAdminRetryWaitForTheOwner(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.app.Exec(`INSERT INTO accounts (name) VALUES ('ada')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: "ada"}, "u1", "demo"); opCode(err) != CodeHookFailed {
		t.Fatalf("register should fail: %v", err)
	}
	if _, err := f.app.Exec(`DELETE FROM accounts`); err != nil {
		t.Fatal(err)
	}
	res, err := f.e.Sync(f.ctx, f.admin, "u1", "demo", false)
	if err != nil || !res.Link.Linked() {
		t.Fatalf("retry: %+v %v", res, err)
	}
	if len(res.Secrets) != 0 {
		t.Fatal("the admin was handed the password")
	}
	// The owner may come back days later, not within minutes.
	f.later(3 * 24 * time.Hour)
	items := f.e.PendingSecrets("u1")
	if len(items) != 1 || items[0].ServiceID != "demo" || len(items[0].Secrets) != 1 {
		t.Fatalf("the password is lost: %+v", items)
	}
	for _, a := range f.audit() {
		if strings.Contains(string(mustJSON(a)), items[0].Secrets[0].Value) {
			t.Fatal("the password is in the audit log")
		}
	}
}

// A password for an account that is gone would only confuse its owner.
func TestWaitingSecretsGoWithTheAccount(t *testing.T) {
	f := newFixture(t, auto, "")
	f.user("u1", "ada", "ada@example.com", "users")
	if err := f.e.ReconcileUser(f.ctx, f.admin, "u1", Mode{Force: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Delete(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if items := f.e.PendingSecrets("u1"); len(items) != 0 {
		t.Fatalf("%+v", items)
	}
}

// update() changes the app and then fails. The profile goes back, so the
// options look as if they had been applied all along.
func TestFailedUpdateIsRepeatedWhenTheProfileGoesBack(t *testing.T) {
	stmt := `ctx.conn.db.exec("UPDATE accounts SET email = ? WHERE name = ?", [ctx.options.email, ctx.link.externalId]);`
	f := newFixture(t, nil, edit(t, demoScript, stmt, stmt+`
  if (ctx.options.email === "half@example.com") throw new Error("connection reset");`))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	email := func(s string) {
		f.setUser("u1", func(u *store.User) { u.Email = s })
		f.scim("u1")
	}
	email("half@example.com")
	if l := f.link("u1"); l.ErrorKind != ErrKindUpdate || f.account("ada").Email != "half@example.com" {
		t.Fatalf("update should have failed half way: %+v", l)
	}
	email("ada@example.com")
	if l := f.link("u1"); l.Status != store.StatusActive || f.account("ada").Email != "ada@example.com" {
		t.Fatalf("the link says %s, the app has %s", l.Status, f.account("ada").Email)
	}
	before := len(f.audit())
	f.scim("u1")
	if len(f.audit()) != before {
		t.Fatal("update runs on every trigger")
	}

	// The same with a suspension in between, which clears the error.
	email("half@example.com")
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	f.scim("u1")
	f.setUser("u1", func(u *store.User) { u.Groups = []string{"users"} })
	email("ada@example.com")
	if l := f.link("u1"); l.Status != store.StatusActive || f.account("ada").Email != "ada@example.com" {
		t.Fatalf("after a suspension the link says %s, the app has %s", l.Status, f.account("ada").Email)
	}
}

func TestProcessStopsWhileUpdateRuns(t *testing.T) {
	stmt := `ctx.conn.db.exec("UPDATE accounts SET email = ? WHERE name = ?", [ctx.options.email, ctx.link.externalId]);`
	f := newFixture(t, nil, edit(t, demoScript, stmt, stmt+`
  if (ctx.options.email === "slow@example.com") {`+pause+`}`))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Email = "slow@example.com" })
	done := make(chan struct{})
	go func() { defer close(done); f.scim("u1") }()
	f.eventually("update did not run", func() bool { return f.account("ada").Email == "slow@example.com" })

	// The next process starts after the profile went back.
	f.setUser("u1", func(u *store.User) { u.Email = "ada@example.com" })
	if err := f.second().ReconcileUser(f.ctx, System, "u1", Mode{}); err != nil {
		t.Fatal(err)
	}
	got := f.account("ada").Email
	<-done
	if got != "ada@example.com" {
		t.Fatalf("the app keeps %s from the interrupted update", got)
	}
}

// meet makes a hook wait in the app until another one has got there too, so
// that both have passed every check before either result is stored.
const meet = `
  ctx.conn.db.exec("INSERT INTO accounts (name) VALUES (?)", ["waiting:" + ctx.user.sub]);
  const deadline = Date.now() + 4000;
  while (ctx.conn.db.queryOne("SELECT COUNT(*) AS n FROM accounts WHERE name LIKE 'waiting:%'").n < 2) {
    if (Date.now() > deadline) throw new Error("nobody came");
  }`

// both runs fn for u1 and u2 at the same time.
func (f *fixture) both(fn func(sub string) (*Result, error)) (res [2]*Result, errs [2]error) {
	if _, err := f.app.Exec(`DELETE FROM accounts WHERE name LIKE 'waiting:%'`); err != nil {
		f.t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i, sub := range []string{"u1", "u2"} {
		wg.Go(func() { res[i], errs[i] = fn(sub) })
	}
	wg.Wait()
	return res, errs
}

func TestTwoPeopleRegisterOneAccountAtOnce(t *testing.T) {
	f := newFixture(t, nil, edit(t, sharingScript, `  return { externalId: ctx.options.username, secrets`, meet+`
  return { externalId: ctx.options.username, secrets`))
	f.user("u1", "ada", "ada@example.com", "users")
	f.user("u2", "ADA", "other@example.com", "users")
	res, errs := f.both(func(sub string) (*Result, error) {
		return f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: sub}, sub, "demo")
	})
	won := 0
	if errs[0] != nil {
		won = 1
	}
	lost := 1 - won
	if errs[won] != nil || len(res[won].Secrets) != 1 {
		t.Fatalf("nobody got the account: %v, %v", errs[0], errs[1])
	}
	if opCode(errs[lost]) != CodeHookFailed {
		t.Fatalf("both got the account, or the second saw an internal error: %v", errs[lost])
	}
	if res[lost] != nil && len(res[lost].Secrets) > 0 {
		t.Fatal("the second person was shown a password")
	}
	subs := []string{"u1", "u2"}
	if l := f.link(subs[won]); l.ExternalID != "ada" || l.Status != store.StatusActive {
		t.Fatalf("winner: %+v", l)
	}
	if l := f.link(subs[lost]); l == nil || l.Linked() || l.ErrorKind != ErrKindUnfinished || !strings.Contains(l.LastError, "linked to") {
		t.Fatalf("nothing tells an admin what happened: %+v", l)
	}
	if open, err := f.st.Registrations(f.ctx); err != nil || len(open) != 0 {
		t.Fatalf("registrations still open: %+v %v", open, err)
	}
}

func TestTwoPeopleMoveToOneAccountAtOnce(t *testing.T) {
	script := edit(t, sharingScript, `export function update(ctx) {`, `export function update(ctx) {`+meet)
	script = edit(t, script, `run(ctx) {`, `run(ctx) {`+meet)
	f := newFixture(t, nil, script)
	setup := func() {
		for sub, name := range map[string]string{"u1": "eve", "u2": "bob"} {
			f.user(sub, name, name+"@example.com", "users")
			_, _ = f.e.Unlink(f.ctx, f.admin, sub, "demo")
			if _, err := f.e.Activate(f.ctx, f.admin, sub, "demo"); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(what string, errs [2]error) {
		t.Helper()
		if (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("%s: %v, %v", what, errs[0], errs[1])
		}
		for i, own := range []string{"eve", "bob"} {
			l := f.link([]string{"u1", "u2"}[i])
			if errs[i] == nil && l.ExternalID != "ada" || errs[i] != nil && (l.ExternalID != own || opCode(errs[i]) != CodeHookFailed) {
				t.Fatalf("%s: %s has %q: %v", what, own, l.ExternalID, errs[i])
			}
		}
	}

	setup()
	f.setUser("u1", func(u *store.User) { u.Username = "ada" })
	f.setUser("u2", func(u *store.User) { u.Username = "ADA" })
	_, errs := f.both(func(sub string) (*Result, error) { return f.e.Reconcile(f.ctx, SCIM, sub, "demo", Mode{}) })
	check("update", errs)

	setup()
	_, errs = f.both(func(sub string) (*Result, error) {
		return f.e.RunAction(f.ctx, f.admin, sub, "demo", "claim", map[string]any{"id": "ada"})
	})
	check("action", errs)
}

// Adapters may put the password into the message as well. Its owner reads it,
// an admin must not.
func TestAdminDoesNotReadThePasswordInTheMessage(t *testing.T) {
	f := newFixture(t, auto, edit(t, demoScript, `    state: { v: 1 },`, `    state: { v: 1 }, message: "Your password is " + pw,`))
	f.user("u1", "ada", "ada@example.com", "users")
	res, err := f.e.Sync(f.ctx, f.admin, "u1", "demo", false)
	if err != nil || res.Waiting != 1 || res.Message != "" {
		t.Fatalf("%q waiting=%d %v", res.Message, res.Waiting, err)
	}
}
