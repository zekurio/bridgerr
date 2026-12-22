package engine

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// With delete_after, on_revoke: delete suspends first. These tests look for
// ways to lose an account too early, and for ways to keep it usable.

const day = 24 * time.Hour

func deletingAfter(d time.Duration) func(*config.Service) {
	return func(sc *config.Service) {
		after := config.Duration(d)
		sc.OnRevoke, sc.DeleteAfter = config.OnRevokeDelete, &after
	}
}

// leavingAda had an account when her access ended.
func leavingAda(t *testing.T, script string) *fixture {
	t.Helper()
	f := newFixture(t, deletingAfter(7*day), script)
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.groups()
	return f
}

func (f *fixture) sweep() { f.t.Helper(); f.e.ReconcileAll(f.ctx, System) }

func TestDeletionWaits(t *testing.T) {
	f := leavingAda(t, "")
	ended := f.st.Now()
	wants := func(when string) {
		t.Helper()
		l := f.link("u1")
		if a := f.account("ada"); a == nil || !a.Disabled || l.Status != store.StatusSuspended {
			t.Fatalf("%s: not suspended: %+v, %+v", when, a, l)
		}
		if at := DeleteAt(f.e.Service("demo"), l); at == nil || at.Sub(ended).Abs() > 7*day+time.Minute || at.Sub(ended) < 7*day-time.Minute {
			t.Fatalf("%s: due at %v, access ended at %v", when, at, ended)
		}
	}
	wants("access ended")
	before := len(f.audit())
	f.later(6 * day)
	f.sweep()
	f.login("u1")
	f.scim("u1")
	wants("six days later")
	if n := len(f.audit()); n != before {
		t.Fatalf("%d new audit entries while nothing happens", n-before)
	}
	if !slices.ContainsFunc(f.audit(), func(e *store.AuditEntry) bool {
		return e.Event == "delete" && e.Outcome == "skipped" && strings.Contains(e.Message, "access revoked; due on ")
	}) {
		t.Fatal("the audit log does not announce the deletion")
	}
	f.later(day + time.Minute)
	f.sweep()
	if f.account("ada") != nil || f.link("u1") != nil {
		t.Fatalf("still there after a week: %+v", f.link("u1"))
	}
}

func TestAccessReturnsBeforeTheDeletion(t *testing.T) {
	f := leavingAda(t, "")
	f.later(6 * day)
	f.groups("users")
	if l := f.link("u1"); l.Status != store.StatusActive || l.RevokedAt != nil || f.account("ada").Disabled {
		t.Fatalf("not resumed: %+v", l)
	}
	// The next time starts from the beginning.
	f.groups()
	f.later(6 * day)
	f.sweep()
	if f.account("ada") == nil {
		t.Fatal("the days of the first time counted")
	}
}

// Access is back, but the app does not let bridgerr resume the account. The
// day it was due must not come any more.
func TestAccessReturnsButResumeFails(t *testing.T) {
	f := leavingAda(t, halfway(t, "resume", "0"))
	f.setUser("u1", func(u *store.User) { u.Email = "half@example.com" })
	f.groups("users")
	f.later(8 * day)
	f.sweep()
	if l := f.link("u1"); f.account("ada") == nil || l.RevokedAt != nil || l.ErrorKind != ErrKindResume {
		t.Fatalf("%+v", l)
	}
}

func TestSuspendFailsBeforeTheDeletion(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		f := newFixture(t, deletingAfter(7*day), moody(t))
		f.user("u1", "ada", "ada@example.com", "users")
		if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
			t.Fatal(err)
		}
		f.setUser("u1", func(u *store.User) { u.Name = "stuck" })
		f.groups()
		if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindRevoke || l.RevokedAt == nil {
			t.Fatalf("suspend should have failed: %+v", l)
		}
		return f
	}
	t.Run("is tried again at once", func(t *testing.T) {
		f := setup(t)
		f.setUser("u1", func(u *store.User) { u.Name = "ada" })
		f.sweep()
		if l := f.link("u1"); !f.account("ada").Disabled || l.Status != store.StatusSuspended || l.RevokedAt == nil {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("the time runs all the same", func(t *testing.T) {
		f := setup(t)
		f.later(7*day + time.Minute)
		f.sweep()
		if f.account("ada") != nil {
			t.Fatal("a usable account outlives its deletion")
		}
	})
	t.Run("access returns", func(t *testing.T) {
		f := setup(t)
		// The hook did its work and failed afterwards.
		if _, err := f.app.Exec(`UPDATE accounts SET disabled = 1`); err != nil {
			t.Fatal(err)
		}
		f.groups("users")
		if l := f.link("u1"); f.account("ada").Disabled || l.Status != store.StatusActive || l.ResumeDue {
			t.Fatalf("not usable: %+v", l)
		}
	})
	t.Run("an admin suspends it by hand", func(t *testing.T) {
		f := setup(t)
		if _, err := f.e.Resolve(f.ctx, f.admin, "u1", "demo"); err != nil {
			t.Fatal(err)
		}
		if l := f.link("u1"); l == nil || l.Status != store.StatusSuspended || l.RevokedAt == nil {
			t.Fatalf("bridgerr forgot an account that still exists: %+v", l)
		}
	})
}

func TestDeleteFailsAfterTheWait(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		f := leavingAda(t, edit(t, demoScript, `function remove(ctx) {`, `function remove(ctx) {
  if (ctx.user.name === "stuck") throw new Error("delete: connection refused");`))
		f.setUser("u1", func(u *store.User) { u.Name = "stuck" })
		f.later(8 * day)
		f.sweep()
		if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindDelete || !strings.Contains(l.LastError, "delete() failed") {
			t.Fatalf("delete should have failed: %+v", l)
		}
		return f
	}
	t.Run("access returns", func(t *testing.T) {
		f := setup(t)
		f.groups("users")
		if l := f.link("u1"); l.Status != store.StatusActive || l.ResumeDue || f.account("ada").Disabled {
			t.Fatalf("called %s, disabled in the app: %v (%+v)", l.Status, f.account("ada").Disabled, l)
		}
	})
	t.Run("it did delete, then access returns", func(t *testing.T) {
		f := setup(t)
		if _, err := f.app.Exec(`DELETE FROM accounts`); err != nil {
			t.Fatal(err)
		}
		f.groups("users")
		if l := f.link("u1"); l.ErrorKind != ErrKindMissing {
			t.Fatalf("the account is gone, but the link says %s (%s)", l.Status, l.ErrorKind)
		}
	})
	t.Run("the wait gets longer", func(t *testing.T) {
		f := setup(t)
		deletingAfter(30 * day)(f.e.Service("demo").Cfg)
		f.setUser("u1", func(u *store.User) { u.Name = "ada" })
		f.sweep()
		if l := f.link("u1"); f.account("ada") == nil || l.Status != store.StatusSuspended {
			t.Fatalf("%+v", l)
		}
	})
	t.Run("an admin deletes it by hand", func(t *testing.T) {
		f := setup(t)
		if _, err := f.e.Resolve(f.ctx, f.admin, "u1", "demo"); err != nil || f.link("u1") != nil {
			t.Fatalf("%v, %+v", err, f.link("u1"))
		}
	})
}

// What somebody does who sees that a renamed group is about to cost everybody
// their account: edit the YAML file and restart.
func TestChangingThePolicyWhileAccountsWait(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*config.Service)
		gone   bool
	}{
		"longer":     {deletingAfter(30 * day), false},
		"suspend":    {func(sc *config.Service) { sc.OnRevoke = config.OnRevokeSuspend }, false},
		"ignore":     {func(sc *config.Service) { sc.OnRevoke = config.OnRevokeIgnore }, false},
		"at once":    {deletingAfter(0), true},
		"no waiting": {deletingAfter(5 * day), true},
	} {
		t.Run(name, func(t *testing.T) {
			f := leavingAda(t, "")
			f.later(6 * day)
			sc := f.e.Service("demo").Cfg
			c.change(sc)
			f.sweep()
			f.later(2 * day)
			f.sweep()
			if gone := f.account("ada") == nil; gone != c.gone {
				t.Fatalf("gone: %v", gone)
			}
			if c.gone {
				return
			}
			if !f.account("ada").Disabled {
				t.Fatal("usable without access")
			}
			// Going back to the old policy must not make up for lost time.
			if sc.OnRevoke != config.OnRevokeDelete {
				deletingAfter(7 * day)(sc)
				f.sweep()
				if f.account("ada") == nil {
					t.Fatal("deleted because of a day that no longer counted")
				}
			}
			f.groups("users")
			if l := f.link("u1"); l.Status != store.StatusActive || f.account("ada").Disabled {
				t.Fatalf("not resumed: %+v", l)
			}
		})
	}
}

// Accounts that on_revoke: suspend closed long ago get the whole time too.
func TestDeletionWaitsForAccountsSuspendedLongAgo(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.groups()
	f.later(90 * day)
	deletingAfter(7 * day)(f.e.Service("demo").Cfg)
	f.sweep()
	if l := f.link("u1"); f.account("ada") == nil || l.RevokedAt == nil {
		t.Fatalf("%+v", l)
	}
	f.later(7*day + time.Minute)
	f.sweep()
	if f.account("ada") != nil {
		t.Fatal("never deleted")
	}
}

func TestHoldAndDeletionWait(t *testing.T) {
	f := heldAda(t, deletingAfter(7*day), "")
	f.groups()
	f.later(6 * day)
	f.sweep()
	if l := f.link("u1"); f.account("ada") == nil || !l.Held || l.Status != store.StatusSuspended {
		t.Fatalf("%+v", l)
	}
	f.later(day + time.Minute)
	f.sweep()
	if l := f.link("u1"); f.account("ada") != nil || l == nil || !l.Held || l.Linked() || l.RevokedAt != nil {
		t.Fatalf("the account should be gone and the hold still there: %+v", l)
	}
}

func TestDeletionOfADeletedUserWaits(t *testing.T) {
	f := leavingAda(t, "")
	now := f.st.Now()
	f.setUser("u1", func(u *store.User) { u.DeletedAt = &now })
	f.sweep()
	if _, err := f.st.GetUser(f.ctx, "u1"); err != nil || f.account("ada") == nil {
		t.Fatalf("gone too early: %v", err)
	}
	f.later(7*day + time.Minute)
	f.sweep()
	if _, err := f.st.GetUser(f.ctx, "u1"); !errors.Is(err, store.ErrNotFound) || f.account("ada") != nil {
		t.Fatalf("something is left: %v", err)
	}
}

// The adapter does not load on the day the account is due.
func TestBrokenAdapterWhileAccountsWait(t *testing.T) {
	f := leavingAda(t, "")
	working := f.e.Service("demo")
	f.e.setService(&Service{Cfg: working.Cfg, LoadErr: errors.New("SyntaxError")})
	f.later(6 * day)
	f.sweep()
	if l := f.link("u1"); l.Status != store.StatusSuspended {
		t.Fatalf("nothing had to run yet: %+v", l)
	}
	f.later(2 * day)
	f.sweep()
	if l := f.link("u1"); l.Status != store.StatusError || !strings.Contains(l.LastError, "delete() could not run") {
		t.Fatalf("%+v", l)
	}
	f.groups("users")
	f.e.setService(working)
	f.sweep()
	if l := f.link("u1"); l.Status != store.StatusActive || f.account("ada").Disabled {
		t.Fatalf("access came back in time: %+v", l)
	}
}

func TestDeletionThatWaitsNeedsSuspend(t *testing.T) {
	a := &sandbox.Adapter{Hooks: []string{sandbox.HookDelete}}
	sc := &config.Service{}
	deletingAfter(day)(sc)
	if p := CheckPolicy(sc, a); len(p) != 2 || !strings.Contains(p[0], "suspend(ctx)") || !strings.Contains(p[1], "resume(ctx)") {
		t.Fatalf("problems = %q", p)
	}
	deletingAfter(0)(sc)
	if p := CheckPolicy(sc, a); len(p) != 0 {
		t.Fatalf("problems = %q", p)
	}
}
