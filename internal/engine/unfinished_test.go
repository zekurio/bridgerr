package engine

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/store"
)

// The app of multiScript takes any name, so every register() makes another
// account. The claims of a person say what goes wrong for them.
const multiScript = `
const busy = (ms) => { const until = Date.now() + ms; while (Date.now() < until); };
export function options(u) { return { username: u.username }; }
export function register(ctx) {
  const name = ctx.options.username + "-" + ctx.conn.db.queryOne("SELECT count(*) AS n FROM accounts").n;
  ctx.conn.db.exec("INSERT INTO accounts (name) VALUES (?)", [name]);
  if (ctx.user.claims.slow) busy(ctx.user.claims.slow);
  return { externalId: name, secrets: [{ label: "Password", value: "hunter2hunter2" }] };
}
export function suspend(ctx) {
  if (ctx.user.claims.hang) for (;;);
  ctx.conn.db.exec("UPDATE accounts SET disabled = 1 WHERE name = ?", [ctx.link.externalId]);
}
export function resume(ctx) { ctx.conn.db.exec("UPDATE accounts SET disabled = 0 WHERE name = ?", [ctx.link.externalId]); }
function remove(ctx) { ctx.conn.db.exec("DELETE FROM accounts WHERE name = ?", [ctx.link.externalId]); }
export { remove as delete };
export const actions = {
  slow: { label: "Slow", run() { busy(400); } },
  reset: { label: "Reset", run(ctx) {
    ctx.conn.db.exec("UPDATE accounts SET pw = 'new'");
    return { message: "Password reset.", state: { n: 1 }, secrets: [{ label: "Password", value: "brandnewpassword" }] };
  } },
  set: { label: "Set", inputs: [{ name: "password", label: "Password", type: "password" }], run(ctx) {
    ctx.log.info("payload", { p: ctx.input.password });
    throw new Error("app: '" + ctx.input.password + "' is too weak");
  } },
};
`

var ada = Actor{Type: ActorUser, ID: "ada"}

func short(sc *config.Service) { sc.Timeout = config.Duration(300 * time.Millisecond) }

// breakLinks makes every write of that kind to the table of links fail, like a
// full disk would, until the returned function is called.
func (f *fixture) breakLinks(op string) (repair func()) {
	f.t.Helper()
	return f.breakWrites(op + ` ON links`)
}

// breakActivation lets a step note that it starts, but not that it worked.
func (f *fixture) breakActivation() (repair func()) {
	f.t.Helper()
	return f.breakWrites(`UPDATE ON links WHEN NEW.status = 'active'`)
}

func (f *fixture) breakWrites(event string) (repair func()) {
	f.t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(filepath.Dir(f.cfg.Connections["appdb"].Path), "bridgerr.db")+"?_pragma=busy_timeout(2000)")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { db.Close() })
	exec := func(q string) {
		f.t.Helper()
		if _, err := db.Exec(q); err != nil {
			f.t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER broken BEFORE ` + event + ` BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	return func() { f.t.Helper(); exec(`DROP TRIGGER broken`) }
}

func (f *fixture) wantUnfinished(accounts int) {
	f.t.Helper()
	if n := f.accounts(); n != accounts {
		f.t.Fatalf("%d accounts in the app, want %d", n, accounts)
	}
	if l := f.link("u1"); l == nil || l.ErrorKind != ErrKindUnfinished || !strings.Contains(l.LastError, "may already have an account") {
		f.t.Fatalf("link: %+v", l)
	}
}

func TestLinkCannotBeStoredAfterRegister(t *testing.T) {
	f := newFixture(t, auto, multiScript)
	f.user("u1", "ada", "a@example.com", "users")
	repair := f.breakLinks("INSERT")
	if _, err := f.e.Reconcile(f.ctx, SCIM, "u1", "demo", Mode{}); opCode(err) != CodeInternal {
		t.Fatalf("reconcile: %v", err)
	}
	// As long as nothing can be stored, nothing may be registered either.
	f.e.ReconcileAll(f.ctx, System)
	if n := f.accounts(); n != 1 {
		t.Fatalf("%d accounts", n)
	}

	// The app has the password. An admin can adopt the account, but not that.
	if items := f.e.PendingSecrets("u1"); len(items) != 1 || items[0].Secrets[0].Value != "hunter2hunter2" {
		t.Fatalf("waiting secrets: %v", items)
	}

	// The note is all there is, so the person cannot be forgotten.
	now := time.Now()
	f.setUser("u1", func(u *store.User) { u.DeletedAt = &now })
	f.e.ReconcileAll(f.ctx, System)
	if _, err := f.st.GetUser(f.ctx, "u1"); err != nil {
		t.Fatalf("the deleted user: %v", err)
	}
	f.setUser("u1", func(u *store.User) { u.DeletedAt = nil })

	repair()
	f.e.ReconcileAll(f.ctx, System)
	f.wantUnfinished(1)
	f.later(24 * time.Hour)
	f.e.ReconcileAll(f.ctx, System)
	f.wantUnfinished(1)
	if open, err := f.st.Registrations(f.ctx); err != nil || len(open) != 0 {
		t.Fatalf("open registrations: %v, %v", open, err)
	}
}

func TestOnlyAnExplicitRetryRepeatsAnUnfinishedSetup(t *testing.T) {
	f := newFixture(t, func(sc *config.Service) { auto(sc); short(sc) }, multiScript)
	f.user("u1", "ada", "a@example.com", "users")
	f.setUser("u1", func(u *store.User) { u.Claims = map[string]any{"slow": 1000} })
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); opCode(err) != CodeHookFailed {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Claims = nil })
	f.wantUnfinished(1)
	f.later(time.Hour)

	for name, run := range map[string]func() error{
		"activate": func() error { _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); return err },
		"sync":     func() error { _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); return err },
		"delete":   func() error { _, err := f.e.Delete(f.ctx, ada, "u1", "demo"); return err },
	} {
		var oe *OpError
		if err := run(); !errors.As(err, &oe) || oe.Code != CodeConflict || !strings.Contains(oe.Message, "administrator") {
			t.Errorf("%s by the owner: %v", name, err)
		}
		f.wantUnfinished(1)
	}

	left, err := f.e.CheckUser(f.ctx, f.admin, "u1")
	if err != nil || !slices.Equal(left, []string{"demo"}) {
		t.Errorf("check everything: left alone %v, %v", left, err)
	}
	f.login("u1")
	f.scim("u1")
	f.e.ReconcileAll(f.ctx, System)
	f.wantUnfinished(1)

	if _, err := f.e.Sync(f.ctx, f.admin, "u1", "demo", false); err != nil {
		t.Fatalf("retry by an admin: %v", err)
	}
	if l := f.link("u1"); l.Status != store.StatusActive || f.accounts() != 2 {
		t.Fatalf("after the retry: %+v, %d accounts", l, f.accounts())
	}
	if left, err := f.e.CheckUser(f.ctx, f.admin, "u1"); err != nil || len(left) != 0 {
		t.Errorf("a healthy account was left alone: %v, %v", left, err)
	}
}

func TestSuspendByAnAdminTimesOut(t *testing.T) {
	f := newFixture(t, short, multiScript)
	f.user("u1", "ada", "a@example.com", "users")
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Claims = map[string]any{"hang": true} })
	var oe *OpError
	if _, err := f.e.Suspend(f.ctx, f.admin, "u1", "demo"); !errors.As(err, &oe) || oe.Code != CodeHookFailed || !strings.Contains(oe.Detail, "hold is in place") {
		t.Fatalf("suspend: %v", err)
	}
	if l := f.link("u1"); !l.Held || l.Status != store.StatusError || l.ErrorKind != ErrKindRevoke || l.LastError == "" {
		t.Fatalf("link: %+v", l)
	}
	if _, err := f.e.RunAction(f.ctx, ada, "u1", "demo", "reset", nil); opCode(err) != CodeConflict {
		t.Errorf("an action on a held account: %v", err)
	}

	f.setUser("u1", func(u *store.User) { u.Claims = nil })
	f.e.ReconcileAll(f.ctx, System)
	if l := f.link("u1"); !l.Held || l.Status != store.StatusSuspended || l.LastError != "" {
		t.Fatalf("the sweep did not finish it: %+v", l)
	}
}

func TestProcessStopsWhileSuspendByAnAdminRuns(t *testing.T) {
	stmt := `ctx.conn.db.exec("UPDATE accounts SET disabled = 1 WHERE name = ?", [ctx.link.externalId]);`
	f := newFixture(t, nil, edit(t, demoScript, stmt, stmt+pause))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = f.e.Suspend(f.ctx, f.admin, "u1", "demo")
	}()
	f.eventually("suspend did not run", func() bool { return f.account("ada").Disabled })
	l := f.link("u1")
	<-done
	if !l.Held || l.ErrorKind != ErrKindRevoke || ActionsAllowed(l) {
		t.Fatalf("what a new process finds: %+v", l)
	}
}

func TestActionResultCannotBeStored(t *testing.T) {
	f := newFixture(t, nil, multiScript)
	f.user("u1", "ada", "a@example.com", "users")
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.breakLinks("UPDATE")
	res, err := f.e.RunAction(f.ctx, ada, "u1", "demo", "reset", nil)
	if err != nil || len(res.Secrets) != 1 || res.Secrets[0].Value != "brandnewpassword" {
		t.Fatalf("the app has a password nobody has seen: %+v, %v", res, err)
	}
	if it := f.e.PendingSecrets("u1"); len(it) != 1 || it[0].ID != res.SecretsID || it[0].Secrets[0].Value != "brandnewpassword" {
		t.Errorf("if the answer gets lost, there is only %+v", it)
	}
	if !strings.Contains(res.Message, "Password reset.") || !strings.Contains(res.Message, "could not save") {
		t.Errorf("message: %q", res.Message)
	}
	if a := f.audit()[0]; a.Event != "action:reset" || a.Outcome != "error" || !strings.Contains(a.Message, "disk is full") {
		t.Errorf("audit log: %+v", a)
	}
}

func TestTypedPasswordStaysOutOfTheAuditLog(t *testing.T) {
	f := newFixture(t, nil, multiScript)
	f.user("u1", "ada", "a@example.com", "users")
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	const typed = "MyRealPassword1"
	_, err := f.e.RunAction(f.ctx, ada, "u1", "demo", "set", map[string]any{"password": typed})
	a := f.audit()[0]
	if a.Event != "action:set" || !strings.Contains(a.Message, "is too weak") || len(a.Logs) == 0 {
		t.Fatalf("audit log: %+v", a)
	}
	if text := fmt.Sprint(a.Message, a.Logs, err.(*OpError).Detail); strings.Contains(text, typed) {
		t.Errorf("the password is in %s", text)
	}
}

// Requests of the owner used to line up in front of an admin.
func TestOwnerDoesNotKeepAnAdminOut(t *testing.T) {
	f := newFixture(t, nil, multiScript)
	f.user("u1", "ada", "a@example.com", "users")
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	unlock := f.e.lock("u1", "demo")
	for name, run := range map[string]func() error{
		"activate": func() error { _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); return err },
		"sync":     func() error { _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); return err },
		"action":   func() error { _, err := f.e.RunAction(f.ctx, ada, "u1", "demo", "reset", nil); return err },
		"delete":   func() error { _, err := f.e.Delete(f.ctx, ada, "u1", "demo"); return err },
	} {
		done := make(chan error, 1)
		go func() { done <- run() }()
		select {
		case err := <-done:
			if opCode(err) != CodeConflict {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waits", name)
		}
	}

	// An admin waits, and so does what follows from a sign-in.
	admin, login := make(chan error, 1), make(chan error, 1)
	go func() { _, err := f.e.Suspend(f.ctx, f.admin, "u1", "demo"); admin <- err }()
	go func() { _, err := f.e.Reconcile(f.ctx, ada, "u1", "demo", Mode{Login: true}); login <- err }()
	time.Sleep(50 * time.Millisecond)
	unlock()
	if err := errors.Join(<-admin, <-login); err != nil {
		t.Fatal(err)
	}
	if l := f.link("u1"); !l.Held || l.Status != store.StatusSuspended {
		t.Fatalf("link: %+v", l)
	}
}

func TestLinksOfARemovedService(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "a@example.com", "users")
	put := func(held bool) {
		t.Helper()
		if err := f.st.PutLink(f.ctx, &store.Link{UserSub: "u1", ServiceID: "old", ExternalID: "7", Status: store.StatusSuspended, Held: held}); err != nil {
			t.Fatal(err)
		}
	}
	old := func() *store.Link {
		t.Helper()
		l, err := f.e.Link(f.ctx, "u1", "old")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	put(true)
	unlock := f.e.lock("u1", "old")
	done := make(chan error, 1)
	go func() { _, err := f.e.Unlink(f.ctx, f.admin, "u1", "old"); done <- err }()
	select {
	case <-done:
		t.Fatal("unlink did not wait for its turn")
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Should the service come back, so does the hold.
	if l := old(); l == nil || !l.Held || l.Linked() {
		t.Fatalf("after unlink: %+v", l)
	}
	if _, err := f.e.Unlink(f.ctx, f.admin, "u1", "old"); opCode(err) != CodeConflict {
		t.Fatalf("unlinking a hold: %v", err)
	}
	if _, err := f.e.Resume(f.ctx, f.admin, "u1", "old"); err != nil || old() != nil {
		t.Fatalf("lifting the hold: %v, %+v", err, old())
	}

	put(false)
	if _, err := f.e.Resume(f.ctx, f.admin, "u1", "old"); opCode(err) != CodeConflict {
		t.Fatalf("resume without a script: %v", err)
	}
	if _, err := f.e.Unlink(f.ctx, f.admin, "u1", "old"); err != nil || old() != nil {
		t.Fatalf("unlink: %v, %+v", err, old())
	}
	if _, err := f.e.Unlink(f.ctx, f.admin, "u1", "old"); opCode(err) != CodeNotFound {
		t.Fatalf("a second unlink: %v", err)
	}
}
