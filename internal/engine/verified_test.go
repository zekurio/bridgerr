package engine

import (
	"testing"

	"github.com/zekurio/bridgerr/internal/store"
)

func TestScriptsSeeWhetherTheEmailIsVerified(t *testing.T) {
	f := newFixture(t, nil, edit(t, demoScript, `info: { Username: ctx.options.username,`, `info: { Verified: ctx.user.emailVerified, Username: ctx.options.username,`))
	for sub, want := range map[string]string{"yes": "true", "no": "false"} {
		f.user(sub, sub, "a@example.com", "users")
		f.setUser(sub, func(u *store.User) { u.EmailVerified = sub == "yes" })
		res, err := f.e.Activate(f.ctx, ada, sub, "demo")
		if err != nil || res.Link.Info[0].Label != "Verified" || res.Link.Info[0].Value != want {
			t.Errorf("%s: %+v %v", sub, res, err)
		}
	}
}

// The first sign-in after an upgrade fills the field in for everybody.
func TestVerifiedEmailAloneIsNoUpdate(t *testing.T) {
	noOptions := edit(t, demoScript, "export function options(u) { return { username: u.username, email: u.email }; }", "")
	for name, script := range map[string]string{"options()": "", "without options()": noOptions} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, auto, script)
			f.user("u1", "ada", "a@example.com", "users")
			f.login("u1")
			n := len(f.audit())
			f.setUser("u1", func(u *store.User) { u.EmailVerified = !u.EmailVerified })
			f.login("u1")
			if got := f.audit(); len(got) != n {
				t.Fatalf("%s ran", got[0].Event)
			}
		})
	}
}
