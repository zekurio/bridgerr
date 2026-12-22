package engine

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/store"
)

// What happens when suspend() or delete() is cut off, or fails after it did its
// work, and access comes back afterwards. bridgerr must not call an account
// active that is blocked or gone.

const (
	disableStmt = `ctx.conn.db.exec("UPDATE accounts SET disabled = 1 WHERE name = ?", [ctx.link.externalId]);`
	deleteStmt  = `ctx.conn.db.exec("DELETE FROM accounts WHERE name = ?", [ctx.link.externalId]);`
)

func activeAda(t *testing.T, mutate func(*config.Service), script string) *fixture {
	t.Helper()
	f := newFixture(t, mutate, script)
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) usable() {
	f.t.Helper()
	if l, a := f.link("u1"), f.account("ada"); l.Status != store.StatusActive || l.ResumeDue || a == nil || a.Disabled {
		f.t.Fatalf("the account should work again: link %+v, account %+v", l, a)
	}
}

func (f *fixture) reportedMissing() {
	f.t.Helper()
	if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindMissing {
		f.t.Fatalf("bridgerr should have noticed that the account is gone: %+v", l)
	}
}

func TestStopDuringSuspendThenAccessReturns(t *testing.T) {
	f := activeAda(t, deletingAfter(7*day), edit(t, demoScript, disableStmt, disableStmt+pause))
	done := make(chan struct{})
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	go func() { defer close(done); f.scim("u1") }()
	f.eventually("suspend did not run", func() bool { return f.account("ada").Disabled })
	f.setUser("u1", func(u *store.User) { u.Groups = []string{"users"} })
	if err := f.second().ReconcileUser(f.ctx, System, "u1", Mode{}); err != nil {
		t.Fatal(err)
	}
	l, a := f.link("u1"), f.account("ada")
	<-done
	if l.Status != store.StatusActive || a.Disabled {
		t.Fatalf("link %+v, account %+v", l, a)
	}
}

func TestSuspendNotStoredThenAccessReturns(t *testing.T) {
	for name, policy := range map[string]func(*config.Service){"suspend": nil, "delete": deletingAfter(7 * day)} {
		t.Run(name, func(t *testing.T) {
			f := activeAda(t, policy, "")
			repair := f.breakWrites(`UPDATE ON links WHEN NEW.status = 'suspended'`)
			f.groups()
			repair()
			f.groups("users")
			f.usable()
		})
	}
}

func TestDeleteNotStoredThenAccessReturns(t *testing.T) {
	for _, policy := range []string{config.OnRevokeDelete, config.OnRevokeSuspend} {
		t.Run(policy, func(t *testing.T) {
			f := leavingAda(t, "")
			f.later(7*day + time.Minute)
			repair := f.breakLinks("DELETE")
			f.sweep()
			repair()
			if f.account("ada") != nil {
				t.Fatal("delete() did not run")
			}
			f.e.Service("demo").Cfg.OnRevoke = policy
			f.groups("users")
			f.reportedMissing()
		})
	}
}

func TestDeleteWorkedButFailed(t *testing.T) {
	script := edit(t, demoScript, deleteStmt, deleteStmt+` throw new Error("timeout");`)
	script = edit(t, script, `export function options(u) {`, `export function options(u) {
  if (u.email === "") throw new Error("no address");`)
	setup := func(t *testing.T) *fixture {
		f := leavingAda(t, script)
		f.later(7*day + time.Minute)
		f.sweep()
		if f.account("ada") != nil || f.link("u1").ErrorKind != ErrKindDelete {
			t.Fatalf("%+v", f.link("u1"))
		}
		return f
	}
	t.Run("then on_revoke is suspend", func(t *testing.T) {
		f := setup(t)
		sc := f.e.Service("demo").Cfg
		sc.OnRevoke, sc.DeleteAfter = config.OnRevokeSuspend, nil
		f.groups("users")
		f.reportedMissing()
	})
	t.Run("then options fails once", func(t *testing.T) {
		f := setup(t)
		f.setUser("u1", func(u *store.User) { u.Email = "" })
		f.groups("users")
		f.setUser("u1", func(u *store.User) { u.Email = "ada@example.com" })
		f.later(time.Hour)
		f.sweep()
		f.reportedMissing()
	})
	t.Run("then an admin cleans up", func(t *testing.T) {
		f := setup(t)
		if _, err := f.e.Resolve(f.ctx, f.admin, "u1", "demo"); err != nil {
			t.Fatal(err)
		}
		if l := f.link("u1"); l != nil {
			t.Fatalf("%+v", l)
		}
	})
}

// The account was suspended under the old policy. Now it should be deleted at
// once, and that does not work.
func TestSuspendedThenDeleteAtOnceFails(t *testing.T) {
	broken := edit(t, demoScript, `function remove(ctx) {`, `function remove(ctx) {
  throw new Error("delete: connection refused");`)
	for name, script := range map[string]string{
		"with status()":    broken,
		"without status()": edit(t, broken, `export function status(ctx) {`, `function unused(ctx) {`),
	} {
		t.Run(name, func(t *testing.T) {
			f := activeAda(t, nil, script)
			f.groups()
			deletingAfter(0)(f.e.Service("demo").Cfg)
			f.sweep()
			f.sweep()
			f.groups("users")
			f.usable()
		})
	}
	t.Run("adapter does not load", func(t *testing.T) {
		f := activeAda(t, nil, "")
		f.groups()
		deletingAfter(0)(f.e.Service("demo").Cfg)
		working := f.e.Service("demo")
		f.e.setService(&Service{Cfg: working.Cfg, LoadErr: errors.New("SyntaxError")})
		f.sweep()
		f.e.setService(working)
		f.groups("users")
		f.usable()
	})
}

// "Mark as up to date" after a failed suspend() says that the admin suspended
// the account, also when the day of the deletion has come.
func TestResolveAFailedSuspendKeepsTheLink(t *testing.T) {
	check := func(t *testing.T, f *fixture) {
		t.Helper()
		if _, err := f.e.Resolve(f.ctx, f.admin, "u1", "demo"); err != nil {
			t.Fatal(err)
		}
		if l := f.link("u1"); l == nil || l.Status != store.StatusSuspended {
			t.Fatalf("bridgerr forgot an account that still exists: %+v", l)
		}
	}
	t.Run("on the day", func(t *testing.T) {
		f := activeAda(t, deletingAfter(7*day), moody(t))
		f.setUser("u1", func(u *store.User) { u.Name = "stuck" })
		f.groups()
		f.later(7*day + time.Minute)
		check(t, f)
		f.sweep()
		if f.link("u1") != nil || f.account("ada") != nil {
			t.Fatal("the account should be deleted now")
		}
	})
	t.Run("before the first check under delete", func(t *testing.T) {
		f := activeAda(t, nil, moody(t))
		f.setUser("u1", func(u *store.User) { u.Name = "stuck" })
		f.groups()
		deletingAfter(7 * day)(f.e.Service("demo").Cfg)
		check(t, f)
	})
}

func TestAccessReturnsWhileDeleteWaitsForItsTurn(t *testing.T) {
	f := leavingAda(t, edit(t, demoScript, `    run(ctx) {`, `    run(ctx) {
      const until = Date.now() + 1500; while (Date.now() < until);`))
	f.later(7*day + time.Minute)
	var wg sync.WaitGroup
	for _, sub := range []string{"b1", "b2", "b3", "b4"} { // as many hooks as a service may run at a time
		f.user(sub, sub, sub+"@example.com", "users")
		if _, err := f.e.Activate(f.ctx, f.admin, sub, "demo"); err != nil {
			t.Fatal(err)
		}
		wg.Go(func() { _, _ = f.e.RunAction(f.ctx, f.admin, sub, "demo", "reset_password", map[string]any{}) })
	}
	time.Sleep(400 * time.Millisecond)
	wg.Go(func() { _, _ = f.e.Reconcile(f.ctx, System, "u1", "demo", Mode{}) })
	time.Sleep(300 * time.Millisecond)
	if f.account("ada") == nil {
		t.Fatal("setup: deleted before access came back")
	}
	f.setUser("u1", func(u *store.User) { u.Groups = []string{"users"} })
	wg.Wait()
	if f.account("ada") == nil {
		t.Fatal("deleted although bridgerr knew that access is back")
	}
	f.usable()
}

func TestSeveralTriggersDeleteOnce(t *testing.T) {
	f := leavingAda(t, "")
	f.later(7*day + time.Minute)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { f.e.ReconcileAll(f.ctx, System) })
		wg.Go(func() { _ = f.e.ReconcileUser(f.ctx, SCIM, "u1", Mode{}) })
	}
	wg.Wait()
	n := 0
	for _, a := range f.audit() {
		if a.Event == "delete" && a.Outcome == "ok" {
			n++
		}
	}
	if n != 1 || f.link("u1") != nil {
		t.Fatalf("%d deletions, link %+v", n, f.link("u1"))
	}
}

func TestAdminButtonsDoNotMoveTheDay(t *testing.T) {
	f := leavingAda(t, "")
	at := *f.link("u1").RevokedAt
	f.later(3 * day)
	_, _ = f.e.Sync(f.ctx, f.admin, "u1", "demo", false)
	_, _ = f.e.Resolve(f.ctx, f.admin, "u1", "demo")
	_, _ = f.e.Suspend(f.ctx, f.admin, "u1", "demo")
	_, _ = f.e.Resume(f.ctx, f.admin, "u1", "demo")
	l := f.link("u1")
	if l == nil || l.Held || l.Status != store.StatusSuspended || l.RevokedAt == nil || !l.RevokedAt.Equal(at) || !f.account("ada").Disabled {
		t.Fatalf("%+v", l)
	}
}
