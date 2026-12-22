package engine

import (
	"context"

	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// Candidate is what the adapter's find(ctx) said about a user without a link.
type Candidate struct {
	// Supported is false when the adapter has no find hook.
	Supported bool
	// Account is the match; nil when there is none.
	Account *FoundAccount
	// TakenBy is another user the account is already linked to.
	TakenBy *store.User
}

// FoundAccount is an app account that find(ctx) matched to a user.
type FoundAccount struct {
	ExternalID string
	// State is nil when the adapter returned none.
	State map[string]any
	Info  []store.InfoItem
}

// Candidate looks for an app account the user already has, so that an admin
// does not have to know its identifier to adopt it. It stores nothing; Adopt
// checks everything again.
func (e *Engine) Candidate(ctx context.Context, actor Actor, sub, serviceID string) (*Candidate, error) {
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if err := adoptable(u, link); err != nil {
		return nil, err
	}
	if svc.Adapter == nil {
		return nil, unavailable(svc)
	}
	if !svc.Adapter.Has(sandbox.HookFind) {
		return &Candidate{}, nil
	}
	opts, _, oout := e.Options(ctx, svc, u)
	if oout.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "options", "error", oout.Err.Detail(), oout.Duration, oout.Logs)
		return nil, hookFailure(oout, id, link)
	}
	hr, out := e.runChecked(ctx, svc, u, nil, hookCall{hook: sandbox.HookFind, options: opts})
	if out.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "find", "error", out.Err.Detail(), out.Duration, out.Logs)
		return nil, hookFailure(out, id, link)
	}
	res := &Candidate{Supported: true}
	if !hr.HasExternalID {
		e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "find", "ok", "no matching account", out.Duration, out.Logs)
		return res, nil
	}
	res.Account = &FoundAccount{ExternalID: hr.ExternalID, State: hr.State, Info: hr.Info}
	msg := "found account " + hr.ExternalID
	if res.TakenBy, err = e.ownerOf(ctx, svc.Cfg.ID, hr.ExternalID, u.Sub); err != nil {
		return nil, e.internal(err)
	}
	if res.TakenBy != nil {
		msg += ", which is linked to " + res.TakenBy.Username
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "find", "ok", msg, out.Duration, out.Logs)
	return res, nil
}

// adoptable reports why an existing account cannot be linked to the user.
func adoptable(u *store.User, link *store.Link) error {
	if link.Linked() {
		return &OpError{Code: CodeConflict, Message: "This user already has a linked account on this service.", Link: link}
	}
	if link != nil && link.Held {
		return &OpError{Code: CodeConflict, Message: "This user is on hold here. Lift the hold before you link an account.", Link: link}
	}
	if u.Deleted() {
		return opErr(CodeConflict, "This user was deleted at the identity provider.")
	}
	return nil
}

// ownerOf returns the user other than sub an app account is linked to, or
// nil when nobody is.
func (e *Engine) ownerOf(ctx context.Context, serviceID, externalID, sub string) (*store.User, error) {
	links, err := e.store.ListLinks(ctx, store.LinkFilter{ServiceID: serviceID, ExternalID: externalID})
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		if l.UserSub != sub && l.Linked() {
			return e.store.GetUser(ctx, l.UserSub)
		}
	}
	return nil, nil
}
