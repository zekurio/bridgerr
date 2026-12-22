package engine

import (
	"errors"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/store"
)

// refusing makes a hook of the demo script throw err while the app has an
// account called "guard".
func refusing(t *testing.T, hook, err string) string {
	t.Helper()
	return edit(t, demoScript, "function "+hook+"(ctx) {", "function "+hook+`(ctx) {
  if (ctx.conn.db.queryOne("SELECT 1 AS x FROM accounts WHERE name = 'guard'")) throw `+err+`;`)
}

func (f *fixture) guard(on bool) {
	f.t.Helper()
	q := `DELETE FROM accounts WHERE name = 'guard'`
	if on {
		q = `INSERT INTO accounts (name) VALUES ('guard')`
	}
	if _, err := f.app.Exec(q); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) wantUserError(step, want string) {
	f.t.Helper()
	if l := f.link("u1"); l == nil || l.UserError != want || want != "" && !strings.Contains(l.LastError, want) {
		f.t.Fatalf("%s: want the words %q, have %+v", step, want, l)
	}
}

func TestUserErrorGoesWhenAnotherErrorTakesItsPlace(t *testing.T) {
	const words = "You still have books at home."
	f := newFixture(t, deleting, refusing(t, "remove", `new UserError("  `+words+` ")`))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.guard(true)
	f.groups()
	f.wantUserError("delete() refused", words)

	// The script is broken now, so nobody knows whether the reason still holds.
	svc := f.e.Service("demo")
	adapter := svc.Adapter
	svc.Adapter, svc.LoadErr = nil, errors.New("SyntaxError")
	f.scim("u1")
	f.wantUserError("the adapter did not load", "")
	svc.Adapter, svc.LoadErr = adapter, nil
	f.scim("u1")
	f.wantUserError("delete() refused again", words)

	f.guard(false)
	f.scim("u1")
	if l := f.link("u1"); l != nil {
		t.Fatalf("after delete(): %+v", l)
	}
}

func TestUserErrorOfOptions(t *testing.T) {
	const words = "Your profile has no address."
	f := newFixture(t, nil, edit(t, demoScript, "function options(u) {", `function options(u) {
  if (!u.email) throw new UserError("`+words+`");
  if (u.email === "x") throw new Error("boom");`))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ email, want string }{{"", words}, {"x", ""}, {"", words}, {"ada@example.com", ""}} {
		f.setUser("u1", func(u *store.User) { u.Email = step.email })
		f.scim("u1")
		f.wantUserError("address "+step.email, step.want)
	}
	if l := f.link("u1"); l.Status != store.StatusActive || l.LastError != "" {
		t.Fatalf("link = %+v", l)
	}
}

// An app that lost the account has nothing more to say about it.
func TestUserErrorGoesWithTheAccount(t *testing.T) {
	f := newFixture(t, nil, refusing(t, "update", `new UserError("Not today.")`))
	f.user("u1", "ada", "ada@example.com", "users")
	ada := Actor{Type: ActorUser, ID: "ada"}
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.guard(true)
	f.setUser("u1", func(u *store.User) { u.Email = "new@example.com" })
	f.scim("u1")
	f.wantUserError("update() refused", "Not today.")
	f.lose()
	f.guard(false)
	if _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); opCode(err) != CodeHookFailed || f.link("u1").ErrorKind != ErrKindMissing {
		t.Fatalf("sync: %v, %+v", err, f.link("u1"))
	}
	f.wantUserError("the account is gone", "")
}

// Suspending the account of a held person again is about the hold, whoever
// gives the occasion for it.
func TestCauseOfAHold(t *testing.T) {
	f := heldAda(t, nil, refusing(t, "suspend", `new Error("locked")`))
	// A resume() that was cut off: the account may be usable.
	l := f.link("u1")
	l.ErrorKind = ErrKindResume
	if err := f.st.PutLink(f.ctx, l); err != nil {
		t.Fatal(err)
	}
	f.guard(true)
	f.login("u1") // suspend() fails
	f.guard(false)
	if _, err := f.e.Sync(f.ctx, Actor{Type: ActorUser, ID: "ada"}, "u1", "demo", true); err != nil {
		t.Fatal(err)
	}
	h, err := f.st.AccountHistory(f.ctx, "u1", "demo", 2)
	if err != nil || len(h) != 2 {
		t.Fatalf("history: %+v, %v", h, err)
	}
	for i, outcome := range []string{"ok", "error"} {
		if h[i].Event != "suspend" || h[i].Outcome != outcome || h[i].Cause != ActorAdmin {
			t.Errorf("entry %d: %+v", i, h[i])
		}
	}
}

// Losing access deletes the account under this policy. An admin who presses
// Retry at that moment did not order it; one who presses Delete did.
func TestCauseOfADeletion(t *testing.T) {
	for want, run := range map[string]func(f *fixture) error{
		ActorSystem: func(f *fixture) error {
			f.setUser("u1", func(u *store.User) { u.Groups = nil })
			_, err := f.e.Sync(f.ctx, f.admin, "u1", "demo", false)
			return err
		},
		ActorAdmin: func(f *fixture) error { _, err := f.e.Delete(f.ctx, f.admin, "u1", "demo"); return err },
	} {
		f := newFixture(t, deleting, "")
		f.user("u1", "ada", "ada@example.com", "users")
		if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
			t.Fatal(err)
		}
		if err := run(f); err != nil {
			t.Fatal(err)
		}
		if h, err := f.st.AccountHistory(f.ctx, "u1", "demo", 1); err != nil || h[0].Event != "delete" || h[0].Cause != want {
			t.Errorf("want %s: %+v, %v", want, h, err)
		}
	}
}
