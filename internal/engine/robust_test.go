package engine

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/store"
)

// These tests cover what happens when things go wrong around a hook: the
// process stops, the result is unusable, two triggers overlap, or two people
// end up with one account.

func auto(sc *config.Service) { sc.Provision = config.ProvisionAuto }

func edit(t *testing.T, script, old, new string) string {
	t.Helper()
	if !strings.Contains(script, old) {
		t.Fatalf("the demo script has no %q", old)
	}
	return strings.Replace(script, old, new, 1)
}

// pause keeps a hook busy. Hooks cannot sleep.
const pause = `const until = Date.now() + 400; while (Date.now() < until);`

func (f *fixture) eventually(what string, ok func() bool) {
	f.t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.t.Fatal(what)
}

func (f *fixture) accounts() int {
	f.t.Helper()
	var n int
	if err := f.app.QueryRow(`SELECT COUNT(*) FROM accounts`).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// later moves the clock, so that a retry is due.
func (f *fixture) later(d time.Duration) {
	at := f.st.Now().Add(d)
	f.st.SetClock(func() time.Time { return at })
}

func TestCallerLeavesWhileRegisterRuns(t *testing.T) {
	f := newFixture(t, nil, edit(t, demoScript, `  return {
    externalId: ctx.options.username,`, pause+`
  return {
    externalId: ctx.options.username,`))
	f.user("u1", "ada", "ada@example.com", "users")
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = f.e.Activate(ctx, f.admin, "u1", "demo")
	}()
	f.eventually("register did not create the account", func() bool { return f.account("ada") != nil })
	cancel()
	<-done
	if l := f.link("u1"); !l.Linked() || l.Status != store.StatusActive {
		t.Fatalf("the account exists in the app, but the link is %+v", l)
	}
}

const countingScript = `
export function options(u) { return { username: u.username }; }
export function register(ctx) {
  ctx.conn.db.exec("INSERT INTO accounts (name, email) VALUES (lower(hex(randomblob(8))), ?)", [ctx.options.username]);
  RETURN
}
export function suspend() {}
export function resume() {}
`

// Without a usable result nobody knows which account register created. Trying
// again by itself would create another one with every sweep.
func TestUnclearRegisterIsNotRepeated(t *testing.T) {
	for name, ret := range map[string]string{
		"no externalId": `return {};`,
		"crash":         `const f = () => f() + 1; f();`,
		"timeout":       `for (;;);`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, func(sc *config.Service) {
				auto(sc)
				sc.Timeout = config.Duration(time.Second)
			}, strings.Replace(countingScript, "RETURN", ret, 1))
			f.user("u1", "ada", "ada@example.com", "users")
			f.login("u1")
			if f.accounts() != 1 {
				t.Fatalf("%d accounts after the first attempt", f.accounts())
			}
			f.later(time.Hour)
			f.e.ReconcileAll(f.ctx, System)
			if n := f.accounts(); n != 1 {
				t.Fatalf("the sweep created another account: %d", n)
			}
			l := f.link("u1")
			if l == nil || l.Status != store.StatusError || !strings.Contains(l.LastError, "may already have an account") {
				t.Fatalf("the link does not tell an admin what to check: %+v", l)
			}
		})
	}
}

// When only a detail of the result is wrong, the account is still known.
func TestRegisterResultWithABadDetailKeepsTheAccount(t *testing.T) {
	f := newFixture(t, nil, edit(t, demoScript,
		`info: { Username: ctx.options.username, Email: ctx.options.email },
    state: { v: 1 },`,
		`info: { Username: { nested: true } },
    state: { v: 1 },`))
	f.user("u1", "ada", "ada@example.com", "users")
	res, err := f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: "ada"}, "u1", "demo")
	if err != nil {
		t.Fatalf("the account was created, but activation says: %v", err)
	}
	if res.Link.ExternalID != "ada" || res.Link.State["v"] != 1.0 || len(res.Secrets) != 1 {
		t.Fatalf("usable parts were lost: %+v secrets %d", res.Link, len(res.Secrets))
	}
	if e := f.audit()[0]; !strings.Contains(e.Message, "info.Username") {
		t.Fatalf("the audit log does not mention the bad detail: %q", e.Message)
	}
}

// The same goes for a key that means nothing. Without an account to link, the
// message names the key first: it is most likely the reason.
func TestRegisterResultWithAnUnknownKey(t *testing.T) {
	f := newFixture(t, nil, edit(t, demoScript, `info: { Username: ctx.options.username, Email: ctx.options.email },`, `infos: {},`))
	f.user("u1", "ada", "ada@example.com", "users")
	if res, err := f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: "ada"}, "u1", "demo"); err != nil || res.Link.ExternalID != "ada" || len(res.Secrets) != 1 {
		t.Fatalf("result = %+v, error = %v", res, err)
	}
	if e := f.audit()[0]; !strings.Contains(e.Message, `unknown key "infos"`) {
		t.Fatalf("the audit log does not mention the key: %q", e.Message)
	}

	f = newFixture(t, nil, edit(t, demoScript, `externalId: ctx.options.username,`, `id: ctx.options.username,`))
	f.user("u1", "ada", "ada@example.com", "users")
	_, err := f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: "ada"}, "u1", "demo")
	if want := `register() returned unknown key "id" (known: externalId, state, info, secrets)`; err == nil || !strings.Contains(err.(*OpError).Detail, want) {
		t.Fatalf("error = %#v, want %s", err, want)
	}
	if l := f.link("u1"); l.ErrorKind != ErrKindUnfinished {
		t.Fatalf("link = %+v", l)
	}
}

func TestProcessStopsWhileRegisterRuns(t *testing.T) {
	f := newFixture(t, auto, edit(t, demoScript, `  return {
    externalId: ctx.options.username,`, pause+`
  return {
    externalId: ctx.options.username,`))
	f.user("u1", "ada", "ada@example.com", "users")
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.login("u1")
	}()
	f.eventually("register did not create the account", func() bool { return f.account("ada") != nil })

	// What a new process finds in the database at this point.
	next := New(f.ctx, f.cfg, f.st, f.e.rt, f.e.conns, nil)
	if err := next.RecoverInterrupted(f.ctx); err != nil {
		t.Fatal(err)
	}
	l := f.link("u1")
	<-done
	if l == nil || l.Status != store.StatusError || l.ErrorKind != ErrKindUnfinished || !strings.Contains(l.LastError, "may already have an account") {
		t.Fatalf("after a restart the link is %+v", l)
	}

	// A registration that finished leaves nothing to recover.
	if err := next.RecoverInterrupted(f.ctx); err != nil {
		t.Fatal(err)
	}
	if l := f.link("u1"); l.Status != store.StatusActive {
		t.Fatalf("a finished registration was marked: %+v", l)
	}
}

// waiting starts fn while the lock on u1's link is held, changes the user in
// the meantime, and lets fn continue.
func (f *fixture) waiting(fn, change func()) {
	unlock := f.e.lock("u1", "demo")
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	time.Sleep(100 * time.Millisecond)
	change()
	unlock()
	<-done
}

func TestSweepDoesNotActOnOldGroups(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	f.scim("u1")
	f.setUser("u1", func(u *store.User) { u.Groups = []string{"users"} })
	f.waiting(func() { f.scim("u1") }, func() {
		f.setUser("u1", func(u *store.User) { u.Groups = nil })
	})
	if !f.account("ada").Disabled {
		t.Fatal("a sweep that had read the user earlier turned the account on after access was lost")
	}
}

func TestRestoredUserIsNotCollected(t *testing.T) {
	f := newFixture(t, nil, "")
	now := time.Now()
	f.user("u1", "ada", "ada@example.com", "users")
	f.setUser("u1", func(u *store.User) { u.DeletedAt = &now })
	f.waiting(func() { f.scim("u1") }, func() {
		f.setUser("u1", func(u *store.User) { u.DeletedAt = nil })
	})
	if _, err := f.st.GetUser(f.ctx, "u1"); err != nil {
		t.Fatalf("a user the identity provider restored was removed: %v", err)
	}
}

func TestHoldSurvivesAFailingOptionsHook(t *testing.T) {
	f := newFixture(t, nil, edit(t, demoScript, `export function options(u) {`, `export function options(u) {
  if (u.email === "") throw new Error("no address");`))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Suspend(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Email = "" })
	f.scim("u1")
	f.setUser("u1", func(u *store.User) { u.Email = "ada@example.com" })
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusSuspended || !l.Held {
		t.Fatalf("the hold is gone: %s held=%v, disabled in the app=%v", l.Status, l.Held, f.account("ada").Disabled)
	}
}

func TestSuspendedAccountSurvivesAFailingOptionsHook(t *testing.T) {
	f := newFixture(t, nil, edit(t, demoScript, `export function options(u) {`, `export function options(u) {
  if (u.email === "") throw new Error("no address");`))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	f.scim("u1")
	// Access is back, but the profile is unusable for a while.
	f.setUser("u1", func(u *store.User) { u.Groups, u.Email = []string{"users"}, "" })
	f.scim("u1")
	f.setUser("u1", func(u *store.User) { u.Email = "ada@example.com" })
	f.later(time.Hour)
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusActive || f.account("ada").Disabled {
		t.Fatalf("the link says %s, disabled in the app=%v", l.Status, f.account("ada").Disabled)
	}
}

// halfway makes a hook do its work and then fail.
func halfway(t *testing.T, hook, disabled string) string {
	stmt := `ctx.conn.db.exec("UPDATE accounts SET disabled = ` + disabled + ` WHERE name = ?", [ctx.link.externalId]);`
	return edit(t, demoScript, stmt, stmt+`
  if (ctx.user.email === "half@example.com") throw new Error("`+hook+`: connection reset");`)
}

func TestAccessReturnsAfterAFailedSuspend(t *testing.T) {
	f := newFixture(t, nil, halfway(t, "suspend", "1"))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Groups, u.Email = nil, "half@example.com" })
	f.scim("u1")
	if l := f.link("u1"); l.ErrorKind != ErrKindRevoke {
		t.Fatalf("suspend should have failed: %+v", l)
	}
	f.setUser("u1", func(u *store.User) { u.Groups, u.Email = []string{"users"}, "ada@example.com" })
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusActive || f.account("ada").Disabled {
		t.Fatalf("the link says %s, disabled in the app=%v", l.Status, f.account("ada").Disabled)
	}
}

func TestAccessIsLostAfterAFailedResume(t *testing.T) {
	f := newFixture(t, nil, halfway(t, "resume", "0"))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	groups := func(email string, g ...string) {
		f.setUser("u1", func(u *store.User) { u.Groups, u.Email = g, email })
		f.scim("u1")
	}
	groups("ada@example.com")
	groups("half@example.com", "users")
	if l := f.link("u1"); l.ErrorKind != ErrKindResume || f.account("ada").Disabled {
		t.Fatalf("resume should have failed half way: %+v", l)
	}
	groups("ada@example.com")
	if !f.account("ada").Disabled {
		t.Fatal("the account stays usable although access was lost")
	}
}

func TestRevocationWaitsVisiblyForABrokenAdapter(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	working := f.e.Service("demo")
	f.e.setService(&Service{Cfg: working.Cfg, LoadErr: errors.New("SyntaxError")})
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	before := len(f.audit())
	for range 3 {
		f.scim("u1")
	}
	if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindRevoke || !strings.Contains(l.LastError, "SyntaxError") {
		t.Fatalf("nothing says that access could not be revoked: %+v", l)
	}
	if n := len(f.audit()) - before; n != 1 {
		t.Fatalf("%d audit entries for one problem", n)
	}
	f.e.setService(working)
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusSuspended || !f.account("ada").Disabled {
		t.Fatalf("not revoked once the adapter works again: %+v", l)
	}
}

const sharingScript = `
export function options(u) { return { username: u.username.toLowerCase() }; }
export function register(ctx) {
  const pw = ctx.crypto.randomPassword();
  ctx.conn.db.exec("INSERT OR REPLACE INTO accounts (name, pw) VALUES (?, ?)", [ctx.options.username, pw]);
  return { externalId: ctx.options.username, secrets: [{ label: "Password", value: pw }] };
}
export function update(ctx) { return { externalId: ctx.options.username }; }
export function suspend() {}
export function resume() {}
export const actions = {
  claim: { label: "Claim", inputs: [{ name: "id", label: "Id", type: "text" }], run(ctx) { return { externalId: ctx.input.id }; } },
};
`

// Two people whose usernames an adapter maps to one account must not both
// get it, and the second must not learn its password.
func TestAnAppAccountBelongsToOnePerson(t *testing.T) {
	f := newFixture(t, nil, sharingScript)
	f.user("u1", "ada", "ada@example.com", "users")
	f.user("u2", "ADA", "other@example.com", "users")
	f.user("u3", "eve", "eve@example.com", "users")
	for _, sub := range []string{"u1", "u3"} {
		if _, err := f.e.Activate(f.ctx, f.admin, sub, "demo"); err != nil {
			t.Fatal(err)
		}
	}
	res, err := f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: "ADA"}, "u2", "demo")
	if opCode(err) != CodeHookFailed || f.link("u2").Linked() {
		t.Fatalf("a second person was given the account: %v %+v", err, f.link("u2"))
	}
	if res != nil && len(res.Secrets) > 0 {
		t.Fatal("the second person was shown the password")
	}

	f.setUser("u3", func(u *store.User) { u.Username = "Ada" })
	f.scim("u3")
	if l := f.link("u3"); l.ExternalID != "eve" || l.Status != store.StatusError {
		t.Fatalf("a rename moved the link to somebody else's account: %+v", l)
	}
	f.setUser("u3", func(u *store.User) { u.Username = "eve" })
	f.scim("u3")
	if _, err := f.e.RunAction(f.ctx, f.admin, "u3", "demo", "claim", map[string]any{"id": "ada"}); opCode(err) != CodeHookFailed || f.link("u3").ExternalID != "eve" {
		t.Fatalf("an action moved the link to somebody else's account: %v %+v", err, f.link("u3"))
	}
}

func TestHeldAccountCannotBeReplacedByItsOwner(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	ada := Actor{Type: ActorUser, ID: "ada"}
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Suspend(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Delete(f.ctx, ada, "u1", "demo"); opCode(err) != CodeConflict {
		t.Fatalf("the owner deleted a held account and could now activate a new one: %v", err)
	}
	if _, err := f.e.Delete(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatalf("an admin may delete it: %v", err)
	}
}

func TestRetryRunsAFailedRegistrationAgain(t *testing.T) {
	f := newFixture(t, nil, "") // provision: manual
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
	// By itself nothing registers a manual service again.
	f.later(time.Hour)
	f.scim("u1")
	if f.accounts() != 0 {
		t.Fatal("a sweep registered an account on a manual service")
	}
	res, err := f.e.Sync(f.ctx, f.admin, "u1", "demo", false)
	if err != nil || !res.Link.Linked() || f.account("ada") == nil {
		t.Fatalf("retry did nothing: %+v %v", res, err)
	}
	// Retry on a service the user never activated must not activate it.
	f.user("u2", "bob", "bob@example.com", "users")
	if _, err := f.e.Sync(f.ctx, f.admin, "u2", "demo", false); err != nil || f.link("u2") != nil {
		t.Fatalf("retry activated a service nobody asked for: %v %+v", err, f.link("u2"))
	}
}

// resume() produces a password, then update() fails: the password must reach
// its owner anyway, because it cannot be shown again.
func TestSecretsSurviveALaterFailure(t *testing.T) {
	f := newFixture(t, nil, edit(t, edit(t, demoScript,
		`ctx.conn.db.exec("UPDATE accounts SET disabled = 0 WHERE name = ?", [ctx.link.externalId]);`,
		`return { secrets: [{ label: "Password", value: "fresh-password" }] };`),
		`export function update(ctx) {`, `export function update(ctx) {
  throw new Error("disk full");`))
	f.user("u1", "ada", "ada@example.com", "users")
	ada := Actor{Type: ActorUser, ID: "ada"}
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	f.scim("u1")
	f.setUser("u1", func(u *store.User) { u.Groups, u.Email = []string{"users"}, "new@example.com" })
	if _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); opCode(err) != CodeHookFailed {
		t.Fatalf("update should fail: %v", err)
	}
	items := f.e.PendingSecrets("u1")
	if len(items) != 1 || items[0].Secrets[0].Value != "fresh-password" {
		t.Fatalf("the password is lost: %+v", items)
	}
}

// delete() removed the account and then failed. When access comes back, the
// link must not claim that everything is fine.
func TestAccessReturnsAfterAFailedDelete(t *testing.T) {
	stmt := `ctx.conn.db.exec("DELETE FROM accounts WHERE name = ?", [ctx.link.externalId]);`
	f := newFixture(t, func(sc *config.Service) { sc.OnRevoke = config.OnRevokeDelete },
		edit(t, demoScript, stmt, stmt+` throw new Error("connection reset");`))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	f.scim("u1")
	f.setUser("u1", func(u *store.User) { u.Groups = []string{"users"} })
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindMissing {
		t.Fatalf("the account is gone, but the link says %s (%s)", l.Status, l.ErrorKind)
	}
}

func TestHoldSurvivesAFailedDelete(t *testing.T) {
	f := newFixture(t, func(sc *config.Service) { sc.OnRevoke = config.OnRevokeDelete },
		edit(t, demoScript, `function remove(ctx) {`, `function remove(ctx) { throw new Error("connection reset");`))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Suspend(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	f.scim("u1")
	if l := f.link("u1"); l.ErrorKind != ErrKindDelete {
		t.Fatalf("delete should have failed: %+v", l)
	}
	f.setUser("u1", func(u *store.User) { u.Groups = []string{"users"} })
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusSuspended || !l.Held || l.LastError != "" || !f.account("ada").Disabled {
		t.Fatalf("the hold is gone: %+v", l)
	}
}

// Losing access normally drops the leftovers of a failed registration. This
// one is the only sign of an account that nobody would revoke otherwise.
func TestUnfinishedRegistrationOutlivesAccess(t *testing.T) {
	f := newFixture(t, nil, strings.Replace(countingScript, "RETURN", "return {};", 1))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); opCode(err) != CodeHookFailed {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	f.scim("u1")
	if l := f.link("u1"); l == nil || l.ErrorKind != ErrKindUnfinished {
		t.Fatalf("the trace is gone: %+v", l)
	}
	// The admin found the account.
	var name string
	if err := f.app.QueryRow(`SELECT name FROM accounts`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Adopt(f.ctx, f.admin, "u1", "demo", name, nil); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	if l := f.link("u1"); l.Status != store.StatusSuspended {
		t.Fatalf("adopted without access: %+v", l)
	}
}

func TestReloadKeepsWhatWorks(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	write := func(src string) {
		t.Helper()
		if err := os.WriteFile(f.cfg.Services[0].ScriptPath, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := f.e.Reload(f.ctx, System, "demo"); changed || err != nil || len(f.audit()) != 0 {
		t.Fatalf("an unchanged script: %v %v", changed, err)
	}
	write("export function register(ctx {")
	if changed, err := f.e.Reload(f.ctx, System, "demo"); changed || err == nil {
		t.Fatalf("a broken script was accepted: %v %v", changed, err)
	}
	if e := f.audit()[0]; e.Event != "adapter.reload" || e.Outcome != "error" || !strings.Contains(e.Message, "previous version stays in use") {
		t.Fatalf("audit: %+v", e)
	}
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatalf("a typo took the service down: %v", err)
	}
	write(edit(t, demoScript, `label: "Reset password"`, `label: "New password"`))
	if changed, err := f.e.Reload(f.ctx, System, "demo"); !changed || err != nil {
		t.Fatalf("a good script: %v %v", changed, err)
	}
	if got := f.e.Service("demo").Adapter.Action("reset_password").Label; got != "New password" {
		t.Fatalf("still running the old script: %q", got)
	}
	if _, err := f.e.Reload(f.ctx, System, "nope"); opCode(err) != CodeNotFound {
		t.Fatalf("unknown service: %v", err)
	}
}
