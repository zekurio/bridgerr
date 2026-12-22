package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/store"
)

// secretsScript hands out a new password whenever it can. The settings say
// whose account it claims to have found.
const secretsScript = `
const next = (ctx) => "password-" + ctx.conn.db.exec("INSERT INTO accounts (name) VALUES (lower(hex(randomblob(8))))").lastInsertId;
export function options(u) { return { username: u.username }; }
export function register(ctx) {
  return { externalId: ctx.user.claims.register ?? ctx.options.username, secrets: [{ label: "Password", value: next(ctx) }, { label: "PIN", value: "pin-271828" }] };
}
export function suspend() {}
export function resume(ctx) {
  return { externalId: ctx.user.claims.resume ?? ctx.link.externalId, secrets: [{ label: "Password", value: next(ctx) }] };
}
export const actions = {
  reset: { label: "Reset", run: (ctx) => ({ externalId: ctx.user.claims.reset ?? ctx.link.externalId, secrets: [{ label: "Password", value: next(ctx) }] }) },
  device: { label: "Add a device", inputs: [{ name: "name", label: "Name", type: "text" }],
    run: (ctx) => ({ secrets: [{ label: "Token", value: "token-" + ctx.input.name }] }) },
};
`

// waitingFor lists "label=value" of what waits for a person, without the
// number of a password.
func (f *fixture) waitingFor(sub string) (out []string) {
	for _, it := range f.e.PendingSecrets(sub) {
		for _, s := range it.Secrets {
			out = append(out, s.Label+"="+s.Value)
		}
	}
	return out
}

func (f *fixture) wantWaiting(sub, want string) {
	f.t.Helper()
	if got := strings.Join(f.waitingFor(sub), " "); got != want {
		f.t.Fatalf("waiting for %s: %q, want %q", sub, got, want)
	}
}

func TestSecretsWaitUntilTheyAreConfirmed(t *testing.T) {
	f := newFixture(t, nil, secretsScript)
	f.user("u1", "ada", "a@example.com", "users")
	f.user("u2", "bob", "b@example.com", "users")
	res, err := f.e.Activate(f.ctx, ada, "u1", "demo")
	if err != nil || len(res.Secrets) != 2 || res.SecretsID == "" {
		t.Fatalf("activate: %+v %v", res, err)
	}
	// The answer never arrived. Asking for the secrets does not use them up.
	for range 2 {
		f.wantWaiting("u1", "Password=password-1 PIN=pin-271828")
	}
	f.wantWaiting("u2", "")
	f.e.ConfirmSecrets("u2", []string{res.SecretsID})
	f.e.ConfirmSecrets("u1", []string{"unknown"})
	f.wantWaiting("u1", "Password=password-1 PIN=pin-271828")
	f.e.ConfirmSecrets("u1", []string{"unknown", res.SecretsID})
	f.wantWaiting("u1", "")
}

func TestHowLongSecretsWait(t *testing.T) {
	f := newFixture(t, nil, secretsScript)
	f.user("u1", "ada", "a@example.com", "users")
	reset := func() *Result {
		t.Helper()
		res, err := f.e.RunAction(f.ctx, ada, "u1", "demo", "reset", nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	f.e.ConfirmSecrets("u1", []string{f.e.PendingSecrets("u1")[0].ID})

	for _, tt := range []struct {
		name  string
		shown bool
		waits time.Duration
	}{{"never shown", false, 7 * 24 * time.Hour}, {"shown once", true, time.Hour}} {
		t.Run(tt.name, func(t *testing.T) {
			res := reset()
			if tt.shown {
				f.e.SecretsShown("u1", res.SecretsID)
			}
			f.later(tt.waits - time.Minute)
			if len(f.waitingFor("u1")) != 1 { // which shows them again
				t.Fatal("gone too early")
			}
			f.later(59 * time.Minute)
			if len(f.waitingFor("u1")) != 1 {
				t.Fatal("the hour did not start again")
			}
			f.later(61 * time.Minute)
			f.wantWaiting("u1", "")

			res = reset()
			if tt.shown {
				f.e.SecretsShown("u1", res.SecretsID)
			}
			f.later(tt.waits + time.Minute)
			f.wantWaiting("u1", "")
		})
	}
}

// Everybody but the owner reads the audit log, so the note must be there and
// the password must not.
func TestWhoseSecretsWait(t *testing.T) {
	const both, waits, gone = "Password=password-1 PIN=pin-271828", "waiting for the user's next visit", "discarded: nobody was present"
	for name, tt := range map[string]struct {
		run           func(f *fixture) error
		waiting, note string
	}{
		"push":    {func(f *fixture) error { return f.e.ReconcileUser(f.ctx, SCIM, "u1", Mode{}) }, "", gone},
		"sweep":   {func(f *fixture) error { f.e.ReconcileAll(f.ctx, System); return nil }, "", gone},
		"sign-in": {func(f *fixture) error { return f.e.ReconcileUser(f.ctx, ada, "u1", Mode{Login: true}) }, both, waits},
		"admin":   {func(f *fixture) error { return f.e.ReconcileUser(f.ctx, f.admin, "u1", Mode{Force: true}) }, both, waits},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, auto, secretsScript)
			f.user("u1", "ada", "a@example.com", "users")
			if err := tt.run(f); err != nil {
				t.Fatal(err)
			}
			f.later(6 * 24 * time.Hour)
			f.wantWaiting("u1", tt.waiting)
			log := string(mustJSON(f.audit()))
			if !strings.Contains(log, "2 one-time secret(s) "+tt.note) || strings.Contains(log, "password-1") {
				t.Fatalf("audit log: %s", log)
			}
		})
	}
}

func suspendedAda(t *testing.T, claims map[string]any) *fixture {
	t.Helper()
	f := newFixture(t, auto, secretsScript)
	f.user("u2", "bob", "b@example.com", "users")
	f.user("u1", "ada", "a@example.com", "users")
	f.login("u2")
	f.login("u1")
	f.groups()
	for _, sub := range []string{"u1", "u2"} {
		for _, it := range f.e.PendingSecrets(sub) {
			f.e.ConfirmSecrets(sub, []string{it.ID})
		}
	}
	f.setUser("u1", func(u *store.User) { u.Groups, u.Claims = []string{"users"}, claims })
	return f
}

// The app has the new password, and only this process knows it.
func TestSecretsOfAResumeThatCannotBeStored(t *testing.T) {
	f := suspendedAda(t, nil)
	repair := f.breakActivation()
	if _, err := f.e.Reconcile(f.ctx, ada, "u1", "demo", Mode{Login: true}); opCode(err) != CodeInternal {
		t.Fatalf("resume: %v", err)
	}
	if a := f.audit()[0]; a.Event != "resume" || a.Outcome != "error" || !strings.Contains(a.Message, "could not be stored") {
		t.Fatalf("audit: %+v", a)
	}
	f.wantWaiting("u1", "Password=password-3")
	repair()
	// The next push resumes it again. Nobody gets the new password, and the
	// first one no longer works.
	f.scim("u1")
	if l := f.link("u1"); l.Status != store.StatusActive {
		t.Fatalf("link: %+v", l)
	}
	f.wantWaiting("u1", "")
}

// The script returned bob's account, so the password may open that one.
func TestSecretsForSomebodyElsesAccountAreWithheld(t *testing.T) {
	bobs := func(hook string) map[string]any { return map[string]any{hook: "bob"} }
	for _, tt := range []struct {
		name string
		f    func(t *testing.T) *fixture
		run  func(f *fixture) error
	}{
		{"register", func(t *testing.T) *fixture {
			f := suspendedAda(t, bobs("register"))
			if _, err := f.e.Unlink(f.ctx, f.admin, "u1", "demo"); err != nil {
				t.Fatal(err)
			}
			return f
		}, func(f *fixture) error { _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); return err }},
		{"resume", func(t *testing.T) *fixture { return suspendedAda(t, bobs("resume")) },
			func(f *fixture) error { _, err := f.e.Sync(f.ctx, ada, "u1", "demo", true); return err }},
		{"action:reset", func(t *testing.T) *fixture {
			f := suspendedAda(t, bobs("reset"))
			f.scim("u1")
			return f
		}, func(f *fixture) error { _, err := f.e.RunAction(f.ctx, ada, "u1", "demo", "reset", nil); return err }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.f(t)
			if err := tt.run(f); opCode(err) != CodeHookFailed {
				t.Fatalf("a conflict should fail: %v", err)
			}
			f.wantWaiting("u1", "")
			if a := f.audit()[0]; a.Event != tt.name || !strings.Contains(a.Message, "linked to bob") || !strings.Contains(a.Message, "withheld") {
				t.Fatalf("audit: %+v", a)
			}
		})
	}
}

func TestNewerSecretsReplaceOlderOnes(t *testing.T) {
	f := newFixture(t, nil, secretsScript)
	f.user("u1", "ada", "a@example.com", "users")
	run := func(action string, input map[string]any) {
		t.Helper()
		if _, err := f.e.RunAction(f.ctx, ada, "u1", "demo", action, input); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.e.Activate(f.ctx, ada, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	run("reset", nil)
	run("reset", nil)
	f.wantWaiting("u1", "PIN=pin-271828 Password=password-3")
	// Two devices are two things, although the label is the same.
	run("device", map[string]any{"name": "phone"})
	run("device", map[string]any{"name": "tablet"})
	run("device", map[string]any{"name": "phone"})
	f.wantWaiting("u1", "PIN=pin-271828 Password=password-3 Token=token-tablet Token=token-phone")

	for i := range 2 * maxPending {
		run("device", map[string]any{"name": fmt.Sprint(i)})
	}
	if got := f.waitingFor("u1"); len(got) != maxPending || !slices.Contains(got, fmt.Sprintf("Token=token-%d", 2*maxPending-1)) {
		t.Fatalf("%d secrets wait, the last is %s", len(got), got[len(got)-1])
	}
}

// Another service's password with the same label is another password.
func TestSecretsOfTwoServicesDoNotMix(t *testing.T) {
	p := &pendingSecrets{now: time.Now, m: map[string][]PendingItem{}}
	secret := []Secret{{Label: "Password", Value: "x"}}
	first := p.add("u1", "one", origin{}, secret)
	second := p.add("u1", "two", origin{}, secret)
	if first == second || len(p.m["u1"]) != 2 {
		t.Fatalf("%q %q %+v", first, second, p.m)
	}
	p.drop("u1", "one")
	if len(p.m["u1"]) != 1 || p.m["u1"][0].ID != second {
		t.Fatalf("after the first account went: %+v", p.m)
	}
	if id := p.add("u1", "two", origin{}, nil); id != "" || len(p.m["u1"]) != 1 {
		t.Fatalf("an empty item: %q %+v", id, p.m)
	}
}
