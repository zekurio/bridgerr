package engine

import (
	"context"
	"errors"
	"maps"
	"strings"

	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// begin starts an operation on one (user, service) pair. It takes the pair's
// lock and only then reads both, so an operation that had to wait does not
// act on groups or on a script from before.
//
// What the owner asks for does not wait for others, see patience.
//
// The returned context no longer follows the caller's. Once an operation
// runs, neither a closed tab nor a shutdown may cut a hook off or keep its
// result from being stored: that would leave an app account nobody knows
// about. Hooks have their own time limits.
func (e *Engine) begin(ctx context.Context, actor Actor, sub, serviceID string) (context.Context, *store.User, *Service, func(), error) {
	fail := func(err error) (context.Context, *store.User, *Service, func(), error) {
		return nil, nil, nil, nil, err
	}
	if e.Service(serviceID) == nil {
		return fail(opErr(CodeNotFound, "Unknown service."))
	}
	unlock, ok := e.locks.acquire(lockKey(sub, serviceID), actor.patience())
	if !ok {
		return fail(opErr(CodeConflict, "Something else is still running on this account. Try again in a moment."))
	}
	if err := ctx.Err(); err != nil {
		unlock()
		return fail(&OpError{Code: CodeInternal, Message: "Another operation on this account took too long. Try again in a moment.", Detail: err.Error()})
	}
	ctx = context.WithoutCancel(ctx)
	u, err := e.store.GetUser(ctx, sub)
	if err != nil {
		unlock()
		if errors.Is(err, store.ErrNotFound) {
			return fail(opErr(CodeNotFound, "Unknown user."))
		}
		return fail(e.internal(err))
	}
	// Nobody else can be registering, so a note means that the last attempt
	// could not record what came of it.
	open, err := e.store.Registering(ctx, sub, serviceID)
	if err == nil && open {
		err = e.unfinished(ctx, sub, serviceID, "bridgerr could not record how register() ended")
	}
	if err != nil {
		unlock()
		return fail(e.internal(err))
	}
	return ctx, u, e.Service(serviceID), unlock, nil
}

// runChecked runs a hook and validates what it returned. A result that cannot
// be used ends up in out.Err, like a throw; hr is nil then.
func (e *Engine) runChecked(ctx context.Context, svc *Service, u *store.User, link *store.Link, c hookCall) (hr *hookResult, out *sandbox.Outcome) {
	out = e.run(ctx, svc, u, link, c)
	if out.Err != nil {
		return nil, out
	}
	name := c.hook
	if c.hook == sandbox.HookAction {
		name = "actions." + c.action + ".run"
	}
	hr, err := checkResult(c.hook, out.Result)
	if err != nil && c.hook == sandbox.HookRegister {
		// The account exists by now. A flaw in, say, info is no reason to
		// forget about it.
		if kept := salvageResult(out.Result); kept != nil {
			hr, err = kept, nil
		}
	}
	if err != nil {
		resultError(out, name, err)
		return nil, out
	}
	return hr, out
}

// record stores what a successful hook returned, with the changes done makes
// to the link, and returns the new link. The old one stays as it was.
//
// The store refuses an account that belongs to somebody else. That is checked
// here and not before the hook, because another person's hook may have
// returned the same account a moment ago. It ends up in out.Err, like a
// throw, and the returned link is nil.
func (e *Engine) record(ctx context.Context, link *store.Link, hook string, hr *hookResult, out *sandbox.Outcome, done func(*store.Link)) (*store.Link, error) {
	next := *link
	next.State = maps.Clone(link.State)
	hr.apply(&next, hook == sandbox.HookRegister)
	done(&next)
	err := e.store.PutLink(ctx, &next)
	if errors.Is(err, store.ErrConflict) {
		msg := "the account " + next.ExternalID + " is already linked to somebody else"
		if owner, err := e.ownerOf(ctx, link.ServiceID, next.ExternalID, link.UserSub); err == nil && owner != nil {
			msg = "the account " + next.ExternalID + " is already linked to " + owner.Username
		}
		resultError(out, hook, errors.New(msg))
		return nil, nil
	}
	if err != nil {
		return nil, e.internal(err)
	}
	return &next, nil
}

// failed records a failed hook on the link. What the hook could not do does not
// matter any more when it found the account gone.
func failed(link *store.Link, err *sandbox.Error, kind, msg string) {
	setError(link, store.StatusError, kind, msg, err)
	if err.Kind == sandbox.KindMissing {
		missing(link)
	}
}

// setError puts an error in the place of the last one. err is what the script
// threw, nil when no script is to blame.
func setError(link *store.Link, status, kind, msg string, err *sandbox.Error) {
	link.Status, link.ErrorKind, link.LastError, link.UserError = status, kind, msg, ""
	if err != nil && err.Kind == sandbox.KindUser {
		link.UserError = truncate(strings.TrimSpace(err.Message), maxMessage)
	}
}

// missing marks the app account as gone. status() or a person can say later
// that it is back.
func missing(link *store.Link) {
	setError(link, store.StatusError, ErrKindMissing, "the account "+link.ExternalID+" no longer exists in the app", nil)
}

// noteMissing is for hooks whose other failures leave the link as it was.
func (e *Engine) noteMissing(ctx context.Context, link *store.Link, err *sandbox.Error) error {
	if err.Kind != sandbox.KindMissing {
		return nil
	}
	missing(link)
	if err := e.store.PutLink(ctx, link); err != nil {
		return e.internal(err)
	}
	return nil
}

// forget drops the link to an account that is gone or no longer managed. An
// admin's hold stays behind as a link without an account: it is about the
// person, who could set up a new account otherwise. forget returns that link.
func (e *Engine) forget(ctx context.Context, link *store.Link) (*store.Link, error) {
	e.pending.drop(link.UserSub, link.ServiceID)
	if !link.Held {
		if err := e.store.DeleteLink(ctx, link.UserSub, link.ServiceID); err != nil {
			return nil, e.internal(err)
		}
		return nil, nil
	}
	hold := &store.Link{
		UserSub: link.UserSub, ServiceID: link.ServiceID, CreatedAt: link.CreatedAt,
		Status: store.StatusUnlinked, Held: true,
	}
	if err := e.store.PutLink(ctx, hold); err != nil {
		return nil, e.internal(err)
	}
	return hold, nil
}

// holdStays tells an admin what forget left behind.
func holdStays(hold *store.Link) string {
	if hold == nil {
		return ""
	}
	return "The hold stays, so no new account can be set up until it is lifted."
}

// unfinishedHint tells an admin what to do about ErrKindUnfinished.
const unfinishedHint = "The app may already have an account for this user: adopt it if there is one, retry if there is none"

// unclear says what an admin has to know when a failed register() may have left
// an account behind. It is empty when that cannot be.
//
// A script that throws had the chance to clean up. That does not count when a
// call got no answer, because then the script knows no more than bridgerr, and
// when it did not throw on purpose.
func unclear(out *sandbox.Outcome) string {
	switch {
	case out.Lost != "":
		if strings.Contains(out.Err.Message, out.Lost) {
			return unfinishedHint
		}
		return out.Lost + ". " + unfinishedHint
	case out.Err.Kind == sandbox.KindResult, out.Changed && !onPurpose(out.Err):
		return unfinishedHint
	}
	return ""
}

// onPurpose reports whether the script itself threw the error, and not the
// JavaScript engine because of a bug.
func onPurpose(err *sandbox.Error) bool {
	switch err.Kind {
	case sandbox.KindThrow:
		switch err.Name {
		case "TypeError", "ReferenceError", "RangeError", "SyntaxError", "URIError", "InternalError":
			return false
		}
		return true
	case sandbox.KindUser, sandbox.KindMissing:
		return true
	}
	return false
}

// RecoverInterrupted marks the registrations that were running when the last
// process stopped. Call it before the engine is used.
func (e *Engine) RecoverInterrupted(ctx context.Context) error {
	open, err := e.store.Registrations(ctx)
	if err != nil {
		return err
	}
	for _, r := range open {
		if err := e.unfinished(ctx, r.UserSub, r.ServiceID, "bridgerr stopped while register() was running"); err != nil {
			return err
		}
	}
	return nil
}

// unfinished turns the note about a registration without a recorded outcome
// into a link that says so, unless the outcome did get recorded.
func (e *Engine) unfinished(ctx context.Context, sub, service, why string) error {
	link, err := e.getLink(ctx, sub, service)
	if err != nil {
		return err
	}
	if !link.Linked() {
		if link == nil {
			link = &store.Link{UserSub: sub, ServiceID: service}
		}
		setError(link, store.StatusError, ErrKindUnfinished, why+". "+unfinishedHint, nil)
		if err := e.store.PutLink(ctx, link); err != nil {
			return err
		}
		e.Audit(ctx, System, sub, service, "register", "error", link.LastError, 0, nil)
	}
	return e.store.EndRegistration(ctx, sub, service)
}
