package api

import (
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

func TestStatusMessage(t *testing.T) {
	suspended := store.Link{Status: store.StatusSuspended, ExternalID: "ada"}
	held := suspended
	held.Held = true
	resume := suspended
	resume.ErrorKind = engine.ErrKindResume
	failed := store.Link{Status: store.StatusError, ExternalID: "ada", ErrorKind: engine.ErrKindUpdate, LastError: "duplicate key in db.internal"}

	missing, revoke, unfinished, refused, hold := failed, failed, failed, failed, store.Link{Status: store.StatusUnlinked, Held: true}
	missing.ErrorKind, revoke.ErrorKind, unfinished.ErrorKind = engine.ErrKindMissing, engine.ErrKindRevoke, engine.ErrKindUnfinished
	refused.UserError = "You need an address at example.org."
	outOfSync := store.Link{Status: store.StatusOutOfSync, ExternalID: "ada", ErrorKind: engine.ErrKindUpdate}

	for name, c := range map[string]struct {
		link       *store.Link
		onRevoke   string
		access     bool
		needsAdmin bool
		want       string
	}{
		"nothing":     {nil, config.OnRevokeSuspend, true, false, ""},
		"active":      {&store.Link{Status: store.StatusActive}, config.OnRevokeSuspend, true, false, ""},
		"missing":     {&missing, config.OnRevokeSuspend, true, true, "could not be found"},
		"not closed":  {&revoke, config.OnRevokeSuspend, false, true, "Your access ended"},
		"unfinished":  {&unfinished, config.OnRevokeSuspend, true, true, "may already have one. An administrator needs to look at this."},
		"refused":     {&refused, config.OnRevokeSuspend, true, true, refused.UserError},
		"out of sync": {&outOfSync, config.OnRevokeSuspend, true, true, "An administrator needs to apply the change."},
		"only a hold": {&hold, config.OnRevokeSuspend, true, true, "put this on hold"},
		// Without access nothing would run.
		"kept without access": {&failed, config.OnRevokeIgnore, false, true, "did not accept your current profile. An administrator"},
		"error":               {&failed, config.OnRevokeSuspend, true, false, "The app did not accept your current profile. Try again"},
		"held":                {&held, config.OnRevokeSuspend, false, true, "Suspended by an administrator."},
		"resumable":           {&suspended, config.OnRevokeSuspend, true, false, "Use Check now to turn the account on again."},
		"resume failed":       {&resume, config.OnRevokeSuspend, true, false, "turning the account on again did not work"},
		"no access":           {&suspended, config.OnRevokeSuspend, false, false, "Nothing in it was deleted."},
		"about to be erased":  {&suspended, config.OnRevokeDelete, false, false, "so this account is suspended."},
	} {
		svc := &engine.Service{Cfg: &config.Service{OnRevoke: c.onRevoke}, Adapter: &sandbox.Adapter{Hooks: []string{sandbox.HookResume}}}
		got := statusMessage(svc, c.link, c.access)
		if needsAdmin(svc, c.link, c.access) != c.needsAdmin {
			t.Errorf("%s: needs_admin should be %v", name, c.needsAdmin)
		}
		// Without the adapter, or without its resume(), no button helps.
		for _, a := range []*sandbox.Adapter{svc.Adapter, {}, nil} {
			s := &engine.Service{Cfg: svc.Cfg, Adapter: a}
			msg := strings.ToLower(statusMessage(s, c.link, c.access))
			if button := strings.Contains(msg, "try again") || strings.Contains(msg, "use check now"); button && (a == nil || needsAdmin(s, c.link, c.access)) {
				t.Errorf("%s: %q sends the person to a button that does not help", name, msg)
			}
		}
		if !strings.Contains(got, c.want) || (c.want == "") != (got == "") {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if strings.Contains(got, "db.internal") {
			t.Errorf("%s: the adapter's error reached the user: %q", name, got)
		}
		if c.onRevoke == config.OnRevokeDelete && strings.Contains(got, "deleted") {
			t.Errorf("%s: promises that nothing is deleted under on_revoke: delete: %q", name, got)
		}
	}
}
