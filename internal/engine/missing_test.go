package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/store"
)

// missingScript checks that every statement hit the account.
const missingScript = `import { defineAdapter, AccountMissingError } from "bridgerr";
const hit = ({ rowsAffected }) => { if (rowsAffected === 0) throw new AccountMissingError(); };
export default defineAdapter({
  register(ctx) {
    ctx.conn.db.exec` + "`INSERT INTO accounts (name, email, pw) VALUES (${ctx.options.username}, ${ctx.options.email}, '')`" + `;
    return { externalId: ctx.options.username };
  },
  update(ctx) { hit(ctx.conn.db.exec` + "`UPDATE accounts SET email = ${ctx.options.email} WHERE name = ${ctx.link.externalId}`" + `); },
  suspend(ctx) { hit(ctx.conn.db.exec` + "`UPDATE accounts SET disabled = 1 WHERE name = ${ctx.link.externalId}`" + `); },
  resume(ctx) { hit(ctx.conn.db.exec` + "`UPDATE accounts SET disabled = 0 WHERE name = ${ctx.link.externalId}`" + `); },
  delete(ctx) { hit(ctx.conn.db.exec` + "`DELETE FROM accounts WHERE name = ${ctx.link.externalId}`" + `); },
  status(ctx) {
    if (!ctx.conn.db.queryOne` + "`SELECT 1 FROM accounts WHERE name = ${ctx.link.externalId}`" + `) throw new AccountMissingError("no row");
    return { exists: true };
  },
  actions: { reset: { label: "Reset", run(ctx) { hit(ctx.conn.db.exec` + "`UPDATE accounts SET pw = 'x' WHERE name = ${ctx.link.externalId}`" + `); } } },
});`

// lostAda has a link to an account somebody deleted in the app.
func lostAda(t *testing.T, mutate func(*config.Service), script string) *fixture {
	t.Helper()
	f := newFixture(t, mutate, script)
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.lose()
	return f
}

func (f *fixture) lose() {
	f.t.Helper()
	if _, err := f.app.Exec(`DELETE FROM accounts`); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) bringBack(disabled int) {
	f.t.Helper()
	if _, err := f.app.Exec(`INSERT INTO accounts (name, email, pw, disabled) VALUES ('ada', 'ada@example.com', '', ?)`, disabled); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) wantMissing(err error) {
	f.t.Helper()
	if opCode(err) != CodeHookFailed {
		f.t.Fatalf("error = %v", err)
	}
	if oe := err.(*OpError); oe.Message != "The account could not be found in the app." || oe.Link == nil || oe.Link.ErrorKind != ErrKindMissing {
		f.t.Fatalf("answer = %q, link %+v", oe.Message, oe.Link)
	}
	if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindMissing || l.LastError != "the account ada no longer exists in the app" {
		f.t.Fatalf("link = %+v", l)
	}
}

func TestHooksFindTheAccountMissing(t *testing.T) {
	ada := Actor{Type: ActorUser, ID: "ada"}

	t.Run("action", func(t *testing.T) {
		f := lostAda(t, nil, missingScript)
		_, err := f.e.RunAction(f.ctx, ada, "u1", "demo", "reset", nil)
		f.wantMissing(err)
		_, err = f.e.Sync(f.ctx, ada, "u1", "demo", true) // status() throws it too
		f.wantMissing(err)
		f.bringBack(0)
		if _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); err != nil || f.link("u1").Status != store.StatusActive {
			t.Fatalf("the account is back: %v, %+v", err, f.link("u1"))
		}
	})

	t.Run("update", func(t *testing.T) {
		f := lostAda(t, nil, missingScript)
		f.setUser("u1", func(u *store.User) { u.Email = "new@example.com" })
		f.login("u1")
		if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindMissing {
			t.Fatalf("link = %+v", l)
		}
		n := len(f.audit())
		f.login("u1") // not repeated by itself: a person has to look
		if len(f.audit()) != n {
			t.Fatal("update ran again")
		}
		f.bringBack(0)
		if _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); err != nil {
			t.Fatal(err)
		}
		if l, a := f.link("u1"), f.account("ada"); l.Status != store.StatusActive || l.ErrorKind != "" || a.Email != "new@example.com" {
			t.Fatalf("the update is still due: %+v, %+v", l, a)
		}
	})

	t.Run("suspend by an admin", func(t *testing.T) {
		f := lostAda(t, nil, missingScript)
		_, err := f.e.Suspend(f.ctx, f.admin, "u1", "demo")
		f.wantMissing(err)
	})

	t.Run("access lost and regained", func(t *testing.T) {
		f := lostAda(t, nil, missingScript)
		f.groups()
		if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindMissing {
			t.Fatalf("link = %+v", l)
		}
		n := len(f.audit())
		f.e.ReconcileAll(f.ctx, System)
		if len(f.audit()) != n {
			t.Fatal("every sweep writes that the account is still gone")
		}
		// But it keeps looking: a restored account must not stay usable.
		f.bringBack(0)
		f.e.ReconcileAll(f.ctx, System)
		if l := f.link("u1"); !f.account("ada").Disabled || l.Status != store.StatusSuspended || l.ErrorKind != "" {
			t.Fatalf("usable without access: %+v", l)
		}
		f.lose()
		f.groups("users")
		if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindMissing {
			t.Fatalf("resume() did not say it is gone: %+v", l)
		}
	})

	t.Run("delete", func(t *testing.T) {
		f := lostAda(t, nil, missingScript)
		if _, err := f.e.Delete(f.ctx, ada, "u1", "demo"); err != nil || f.link("u1") != nil {
			t.Fatalf("%v, link %+v", err, f.link("u1"))
		}
		if a := f.audit()[0]; a.Outcome != "ok" || len(a.Logs) != 1 || !strings.Contains(a.Logs[0].Msg, "no longer has this account") {
			t.Errorf("audit = %+v", a)
		}
		f = lostAda(t, deleting, missingScript)
		f.groups()
		if f.link("u1") != nil {
			t.Fatalf("access lost: %+v", f.link("u1"))
		}
	})

	t.Run("adopt", func(t *testing.T) {
		f := newFixture(t, nil, missingScript)
		f.user("u1", "ada", "ada@example.com", "users")
		if _, err := f.e.Adopt(f.ctx, f.admin, "u1", "demo", "nobody", nil); err == nil || err.(*OpError).Message != "No account with that identifier exists in the app." || f.link("u1") != nil {
			t.Fatalf("adopt: %v", err)
		}
	})

	t.Run("without a status hook", func(t *testing.T) {
		f := lostAda(t, nil, strings.Replace(missingScript, "  status(ctx) {", "  options: undefined, find(ctx) {", 1))
		_, err := f.e.RunAction(f.ctx, ada, "u1", "demo", "reset", nil)
		f.wantMissing(err)
		if _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); err != nil || f.link("u1").Status != store.StatusActive {
			t.Fatalf("nothing else can lift it: %v, %+v", err, f.link("u1"))
		}
	})
}

// A hold is about the person, so an account that comes and goes does not
// lift it.
func TestMissingAccountKeepsTheHold(t *testing.T) {
	f := heldAda(t, nil, missingScript)
	f.lose()
	_, err := f.e.Resume(f.ctx, f.admin, "u1", "demo")
	f.wantMissing(err)
	if !f.link("u1").Held {
		t.Fatal("a failed resume lifted the hold")
	}
	f.bringBack(0)
	f.login("u1")
	if l := f.link("u1"); !l.Held || l.Status != store.StatusSuspended || !f.account("ada").Disabled {
		t.Fatalf("the account is usable in spite of the hold: %+v", l)
	}
	if _, err := f.e.Resume(f.ctx, f.admin, "u1", "demo"); err != nil || f.link("u1").Held || f.account("ada").Disabled {
		t.Fatalf("lifting the hold: %v, %+v", err, f.link("u1"))
	}
}

// The account vanished while it was suspended, and comes back from a backup
// the way it was. Seeing it again does not mean that its owner can use it.
func TestSuspendedAccountComesBack(t *testing.T) {
	noStatus := strings.Replace(missingScript, "  status(ctx) {", "  options: undefined, find(ctx) {", 1)
	flaky := strings.Replace(missingScript, "  suspend(ctx) {", `  suspend(ctx) { if (ctx.user.name === "stuck") throw new Error("timeout");`, 1)
	for _, tt := range []struct {
		name, script string
		// lose makes the account disappear and the engine notice.
		lose func(f *fixture)
	}{
		{"resume", missingScript, func(f *fixture) {
			f.groups()
			f.lose()
			f.groups("users")
		}},
		{"resume, no status hook", noStatus, func(f *fixture) {
			f.groups()
			f.lose()
			f.groups("users")
		}},
		{"suspend that may have worked", flaky, func(f *fixture) {
			f.setUser("u1", func(u *store.User) { u.Name = "stuck" })
			f.setUser("u1", func(u *store.User) { u.Groups = nil })
			if err := f.e.ReconcileUser(f.ctx, SCIM, "u1", Mode{}); err != nil {
				f.t.Fatal(err)
			}
			if l := f.link("u1"); l.ErrorKind != ErrKindRevoke {
				f.t.Fatalf("suspend() should fail: %+v", l)
			}
			f.lose()
			f.setUser("u1", func(u *store.User) { u.Name = "ada" })
			f.groups()
			f.groups("users")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, nil, tt.script)
			f.user("u1", "ada", "ada@example.com", "users")
			if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
				t.Fatal(err)
			}
			tt.lose(f)
			if l := f.link("u1"); l.Status != store.StatusError || l.ErrorKind != ErrKindMissing {
				t.Fatalf("link = %+v", l)
			}
			f.bringBack(1)
			n := len(f.audit())
			f.later(24 * time.Hour)
			f.e.ReconcileAll(f.ctx, System)
			if len(f.audit()) != n {
				t.Fatal("a sweep acts on a missing account by itself")
			}
			f.setUser("u1", func(u *store.User) { u.Email = "new@example.com" })
			if _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); err != nil {
				t.Fatal(err)
			}
			l, a := f.link("u1"), f.account("ada")
			if l.Status != store.StatusActive || l.ErrorKind != "" || a.Disabled || a.Email != "new@example.com" {
				t.Fatalf("the portal says %q, the account is disabled = %v, email %s", l.Status, a.Disabled, a.Email)
			}
			// That is settled now.
			f.lose()
			if _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); tt.script != noStatus && err == nil {
				t.Fatal("status() did not notice")
			}
			if f.link("u1").ResumeDue {
				t.Fatal("an active account that vanished was never suspended")
			}
		})
	}
}

// An admin who put it right by hand is believed.
func TestResolveSettlesAMissingAccount(t *testing.T) {
	f := newFixture(t, nil, missingScript)
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.groups()
	f.lose()
	f.groups("users")
	if !f.link("u1").ResumeDue {
		t.Fatal("nothing to settle")
	}
	if _, err := f.e.Resolve(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if l := f.link("u1"); l.Status != store.StatusActive || l.ResumeDue {
		t.Fatalf("link = %+v", l)
	}
}
