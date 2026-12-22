package engine

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/store"
)

// An admin's hold is about the person, not about one account in the app. These
// tests try to get around it.

func deleting(sc *config.Service) { sc.OnRevoke = config.OnRevokeDelete }

// heldAda has an account that an admin suspended.
func heldAda(t *testing.T, mutate func(*config.Service), script string) *fixture {
	t.Helper()
	f := newFixture(t, mutate, script)
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Suspend(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) groups(g ...string) {
	f.t.Helper()
	f.setUser("u1", func(u *store.User) { u.Groups = g })
	f.scim("u1")
}

func TestHoldOutlivesTheAccount(t *testing.T) {
	for name, remove := range map[string]func(f *fixture){
		"access lost": func(f *fixture) { f.groups() },
		"admin delete": func(f *fixture) {
			if _, err := f.e.Delete(f.ctx, f.admin, "u1", "demo"); err != nil {
				f.t.Fatal(err)
			}
		},
		"admin unlink": func(f *fixture) {
			if _, err := f.e.Unlink(f.ctx, f.admin, "u1", "demo"); err != nil {
				f.t.Fatal(err)
			}
			if _, err := f.app.Exec(`DELETE FROM accounts`); err != nil {
				f.t.Fatal(err)
			}
		},
		"user deleted and restored": func(f *fixture) {
			now := time.Now()
			f.setUser("u1", func(u *store.User) { u.DeletedAt = &now })
			f.scim("u1")
			f.setUser("u1", func(u *store.User) { u.DeletedAt = nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := heldAda(t, func(sc *config.Service) { deleting(sc); auto(sc) }, "")
			ada := Actor{Type: ActorUser, ID: "ada"}
			remove(f)
			if f.accounts() != 0 {
				t.Fatal("the account should be gone")
			}
			f.groups("users")
			f.login("u1")
			f.later(time.Hour)
			f.e.ReconcileAll(f.ctx, System)
			if f.accounts() != 0 {
				t.Fatal("the person got a new account around the hold")
			}
			if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); opCode(err) != CodeConflict || f.accounts() != 0 {
				t.Fatalf("activate while held: %v, %d accounts", err, f.accounts())
			}
			// Neither the owner nor a slip of the admin drops the hold.
			for what, op := range map[string]func() error{
				"owner delete": func() error { _, err := f.e.Delete(f.ctx, ada, "u1", "demo"); return err },
				"admin delete": func() error { _, err := f.e.Delete(f.ctx, f.admin, "u1", "demo"); return err },
				"admin adopt":  func() error { _, err := f.e.Adopt(f.ctx, f.admin, "u1", "demo", "ada", nil); return err },
				"admin unlink": func() error { _, err := f.e.Unlink(f.ctx, f.admin, "u1", "demo"); return err },
			} {
				if err := op(); opCode(err) != CodeConflict {
					t.Fatalf("%s: %v", what, err)
				}
			}
			if l := f.link("u1"); l == nil || !l.Held || l.Linked() {
				t.Fatalf("the hold is gone: %+v", l)
			}

			if _, err := f.e.Resume(f.ctx, f.admin, "u1", "demo"); err != nil {
				t.Fatalf("an admin lifts the hold: %v", err)
			}
			if l := f.link("u1"); l != nil {
				t.Fatalf("a lifted hold leaves nothing behind: %+v", l)
			}
			if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil || f.account("ada") == nil {
				t.Fatalf("activate after the hold: %v", err)
			}
		})
	}
}

// moody lets tests choose how suspend and resume end: resume turns the
// account on and then fails for half@example.com, suspend fails for anybody
// called stuck.
func moody(t *testing.T) string {
	return edit(t, halfway(t, "resume", "0"), `export function suspend(ctx) {`, `export function suspend(ctx) {
  if (ctx.user.name === "stuck") throw new Error("suspend: connection refused");`)
}

func TestFailedResumeOfAHeldAccount(t *testing.T) {
	for _, policy := range []string{config.OnRevokeSuspend, config.OnRevokeDelete, config.OnRevokeIgnore} {
		t.Run(policy, func(t *testing.T) {
			f := heldAda(t, func(sc *config.Service) { sc.OnRevoke = policy }, moody(t))
			set := func(email, name string) {
				f.setUser("u1", func(u *store.User) { u.Email, u.Name = email, name })
			}
			set("half@example.com", "ada")
			if _, err := f.e.Resume(f.ctx, f.admin, "u1", "demo"); opCode(err) != CodeHookFailed || !strings.Contains(err.Error(), "resume: connection reset") {
				t.Fatalf("resume should fail: %v", err)
			}
			if l := f.link("u1"); !f.account("ada").Disabled || !l.Held || l.Status != store.StatusSuspended || l.ErrorKind != "" {
				t.Fatalf("held, but usable in the app=%v: %+v", !f.account("ada").Disabled, l)
			}

			// Now turning it off again fails as well.
			set("half@example.com", "stuck")
			_, err := f.e.Resume(f.ctx, f.admin, "u1", "demo")
			if opCode(err) != CodeHookFailed || !strings.Contains(err.Error(), "suspend: connection refused") {
				t.Fatalf("the admin is not told that the account may be usable: %v", err)
			}
			f.scim("u1")
			if l := f.link("u1"); !l.Held || l.Status != store.StatusError || l.ErrorKind != ErrKindRevoke {
				t.Fatalf("nothing asks for attention: %+v", l)
			}
			// Without any waiting time, and without access as well.
			set("half@example.com", "ada")
			if policy == config.OnRevokeIgnore {
				f.groups()
			}
			f.scim("u1")
			if l := f.link("u1"); !f.account("ada").Disabled || !l.Held || l.Status != store.StatusSuspended || l.LastError != "" {
				t.Fatalf("not suspended again, usable in the app=%v: %+v", !f.account("ada").Disabled, l)
			}
			// Known to be suspended: nothing left to do.
			before := len(f.audit())
			f.scim("u1")
			if n := len(f.audit()); n != before {
				t.Fatal("suspend runs on every trigger")
			}
			f.groups("users")
			set("ada@example.com", "ada")
			if _, err := f.e.Resume(f.ctx, f.admin, "u1", "demo"); err != nil || f.account("ada").Disabled {
				t.Fatalf("the hold cannot be lifted any more: %v", err)
			}
		})
	}
}

// The admin must be able to lift a hold whose suspend keeps failing.
func TestResumeAfterSuspendingAgainFailed(t *testing.T) {
	f := heldAda(t, deleting, moody(t))
	f.setUser("u1", func(u *store.User) { u.Email, u.Name = "half@example.com", "stuck" })
	if _, err := f.e.Resume(f.ctx, f.admin, "u1", "demo"); opCode(err) != CodeHookFailed {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Email = "ada@example.com" })
	if _, err := f.e.Resume(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if l := f.link("u1"); l.Held || l.Status != store.StatusActive || f.account("ada").Disabled {
		t.Fatalf("%+v", l)
	}
}

func TestResolveKeepsAHeldAccountSuspended(t *testing.T) {
	f := heldAda(t, func(sc *config.Service) { sc.OnRevoke = config.OnRevokeIgnore }, "")
	f.groups()
	if _, err := f.e.Resolve(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if l := f.link("u1"); !l.Held || l.Status != store.StatusSuspended {
		t.Fatalf("held, but marked %s", l.Status)
	}
}

// second is what a new process sees while the first one is in a hook.
func (f *fixture) second() *Engine { return New(f.ctx, f.cfg, f.st, f.e.rt, f.e.conns, nil) }

func TestProcessStopsWhileResumeOfAHeldAccountRuns(t *testing.T) {
	stmt := `ctx.conn.db.exec("UPDATE accounts SET disabled = 0 WHERE name = ?", [ctx.link.externalId]);`
	f := heldAda(t, nil, edit(t, demoScript, stmt, stmt+pause))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = f.e.Resume(f.ctx, f.admin, "u1", "demo")
	}()
	f.eventually("resume did not run", func() bool { return !f.account("ada").Disabled })
	if err := f.second().ReconcileUser(f.ctx, System, "u1", Mode{}); err != nil {
		t.Fatal(err)
	}
	disabled := f.account("ada").Disabled
	<-done
	if !disabled {
		t.Fatal("the account stays usable although the hold was never lifted")
	}
}

// The adapter broke while nobody knew whether the held account is usable.
func TestHeldAccountWaitsVisiblyForABrokenAdapter(t *testing.T) {
	f := heldAda(t, nil, moody(t))
	f.setUser("u1", func(u *store.User) { u.Email, u.Name = "half@example.com", "stuck" })
	if _, err := f.e.Resume(f.ctx, f.admin, "u1", "demo"); opCode(err) != CodeHookFailed {
		t.Fatal(err)
	}
	working := f.e.Service("demo")
	f.e.setService(&Service{Cfg: working.Cfg, LoadErr: errors.New("SyntaxError")})
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusError || !strings.Contains(l.LastError, "SyntaxError") {
		t.Fatalf("%+v", l)
	}
	f.e.setService(working)
	f.setUser("u1", func(u *store.User) { u.Name = "ada" })
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusSuspended || !f.account("ada").Disabled {
		t.Fatalf("%+v", l)
	}
}

// A resume that was cut off is not a refusal, so it does not wait.
func TestInterruptedResumeIsRepeatedAtOnce(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.groups()
	l := f.link("u1")
	l.ErrorKind = ErrKindResume // what resume() leaves when the process stops
	if err := f.st.PutLink(f.ctx, l); err != nil {
		t.Fatal(err)
	}
	f.groups("users")
	if l := f.link("u1"); l.Status != store.StatusActive || f.account("ada").Disabled {
		t.Fatalf("%+v", l)
	}
}
