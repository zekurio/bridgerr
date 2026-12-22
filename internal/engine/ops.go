package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// Link returns the stored link, or nil when there is none.
func (e *Engine) Link(ctx context.Context, sub, service string) (*store.Link, error) {
	return e.getLink(ctx, sub, service)
}

// refuseUnfinished keeps everybody but an admin away from an account nobody
// knows the state of. Setting it up again could create a second one, and
// deleting the record would hide the first.
func refuseUnfinished(actor Actor, link *store.Link) error {
	if link == nil || link.ErrorKind != ErrKindUnfinished || actor.Type != ActorUser {
		return nil
	}
	return &OpError{Code: CodeConflict, Message: "Setting up this account did not finish, so the app may already have one. An administrator has to check that first.", Link: link}
}

// Activate registers the user's account on a service they have access to.
func (e *Engine) Activate(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if !Eligible(u, svc) {
		return nil, &OpError{Code: CodeForbidden, Message: "You do not have access to this service.", Link: link}
	}
	if link.Linked() {
		return nil, &OpError{Code: CodeConflict, Message: "This account is already active.", Link: link}
	}
	if link != nil && link.Held {
		return nil, &OpError{Code: CodeConflict, Message: "An administrator put this on hold, so only they can let you set up an account.", Link: link}
	}
	if err := refuseUnfinished(actor, link); err != nil {
		return nil, err
	}
	return e.reconcileLocked(ctx, actor, u, svc, Mode{Activate: true, Interactive: true, Force: true})
}

// Sync re-evaluates the link, retries failed steps and runs the adapter's
// live status check. interactive controls whether secrets are returned.
func (e *Engine) Sync(ctx context.Context, actor Actor, sub, serviceID string, interactive bool) (*Result, error) {
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if err := refuseUnfinished(actor, link); err != nil {
		return nil, err
	}
	res, err := e.reconcileLocked(ctx, actor, u, svc, Mode{Force: true, Repeat: true, Interactive: interactive})
	if err != nil {
		return res, err
	}
	link = res.Link
	if !link.Linked() || link.Status == store.StatusSuspended || svc.Adapter == nil || !svc.Adapter.Has(sandbox.HookStatus) {
		return res, nil
	}
	sres, err := e.checkStatus(ctx, actor, u, svc, link)
	return sres.after(res), err
}

// checkStatus runs the adapter's status(ctx) hook and records the answer.
func (e *Engine) checkStatus(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link) (*Result, error) {
	opts := e.revokeOptions(ctx, svc, u, link)
	hr, out := e.runChecked(ctx, svc, u, link, hookCall{hook: sandbox.HookStatus, options: opts})
	var checked *store.Link
	if out.Err == nil && *hr.Exists {
		var err error
		if checked, err = e.record(ctx, link, sandbox.HookStatus, hr, out, func(l *store.Link) {
			now := e.store.Now()
			l.LastSyncedAt = &now
			if l.ErrorKind == ErrKindMissing || l.ErrorKind == ErrKindRevoke || l.ErrorKind == ErrKindDelete {
				clearError(l)
				l.Status = store.StatusActive
			}
		}); err != nil {
			return nil, err
		}
	}
	if out.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "status", "error", out.Err.Detail(), out.Duration, out.Logs)
		return &Result{Link: link}, hookFailure(out, id, link)
	}
	if !*hr.Exists {
		missing(link)
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "status", "error", link.LastError, out.Duration, out.Logs)
		return &Result{Link: link, Changed: true}, &OpError{
			Code: CodeHookFailed, Message: "The account could not be found in the app.", Detail: link.LastError, AuditID: id, Link: link,
		}
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "status", "ok", "", out.Duration, out.Logs)
	return &Result{Link: checked, Changed: true}, nil
}

// RunAction runs one of the adapter's custom actions for the user.
func (e *Engine) RunAction(ctx context.Context, actor Actor, sub, serviceID, actionID string, input map[string]any) (*Result, error) {
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if svc.Adapter == nil {
		return nil, unavailable(svc)
	}
	def := svc.Adapter.Action(actionID)
	if def == nil {
		return nil, opErr(CodeNotFound, "Unknown action.")
	}
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if !Eligible(u, svc) {
		return nil, &OpError{Code: CodeForbidden, Message: "You do not have access to this service.", Link: link}
	}
	if !ActionsAllowed(link) {
		return nil, &OpError{Code: CodeConflict, Message: "This action is not available in the account's current state.", Link: link}
	}
	clean, err := def.ValidateInput(input)
	if err != nil {
		return nil, &OpError{Code: CodeInvalidInput, Message: err.Error(), Link: link}
	}
	event := "action:" + actionID
	opts, _, oout := e.Options(ctx, svc, u)
	if oout.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "options", "error", oout.Err.Detail(), oout.Duration, oout.Logs)
		return &Result{Link: link}, hookFailure(oout, id, link)
	}
	hr, out := e.runChecked(ctx, svc, u, link, hookCall{hook: sandbox.HookAction, action: actionID, event: event, options: opts, input: clean})
	from := actionOrigin(actionID, clean)
	changed := out.Err == nil && (hr.HasExternalID || hr.HasState || hr.HasInfo)
	after := link
	if changed {
		if after, err = e.record(ctx, link, "actions."+actionID+".run", hr, out, func(*store.Link) {}); err != nil {
			// The app has the new password by now, so its owner needs it.
			e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, event, "error", "the action ran, but its result could not be stored: "+err.Error(), out.Duration, out.Logs)
			return &Result{
				Link: link, Changed: true, Secrets: hr.Secrets, SecretsID: e.pending.add(u.Sub, svc.Cfg.ID, from, hr.Secrets),
				Message: strings.TrimSpace(hr.Message + " bridgerr could not save the result, so what you see here may be out of date."),
			}, nil
		}
	}
	if out.Err != nil {
		if err := e.noteMissing(ctx, link, out.Err); err != nil {
			return nil, err
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, event, "error", joinNotes(out.Err.Detail(), withheld(hr)), out.Duration, out.Logs)
		return &Result{Link: link}, hookFailure(out, id, link)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, event, "ok", strings.Join(hr.Warnings, "; "), out.Duration, out.Logs)
	return &Result{
		Link: after, Message: hr.Message, Changed: changed,
		Secrets: hr.Secrets, SecretsID: e.pending.add(u.Sub, svc.Cfg.ID, from, hr.Secrets),
	}, nil
}

// ActionsAllowed reports whether custom actions may run on the link.
func ActionsAllowed(l *store.Link) bool {
	return l.Linked() && (l.Status == store.StatusActive || l.Status == store.StatusOutOfSync)
}

// onlyAHold answers operations that need an account when the link is no more
// than an admin's hold, see forget.
const onlyAHold = "There is no account here any more, only an administrator's hold."

// Delete runs the adapter's delete hook and forgets the link, except for an
// admin's hold. The owner of a held account cannot delete it.
func (e *Engine) Delete(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if link == nil {
		return nil, opErr(CodeNotFound, "There is no account to delete.")
	}
	if !link.Linked() && link.Held {
		return nil, &OpError{Code: CodeConflict, Message: onlyAHold, Link: link}
	}
	if err := refuseUnfinished(actor, link); err != nil {
		return nil, err
	}
	if !link.Linked() {
		// nothing exists in the app; just drop the leftover
		if err := e.store.DeleteLink(ctx, u.Sub, svc.Cfg.ID); err != nil {
			return nil, e.internal(err)
		}
		e.gcUser(ctx, u)
		return &Result{Changed: true}, nil
	}
	if link.Held && actor.Type == ActorUser {
		return nil, &OpError{Code: CodeConflict, Message: "An administrator suspended this account, so only they can delete it.", Link: link}
	}
	if svc.Adapter == nil {
		return &Result{Link: link}, unavailable(svc)
	}
	if !svc.Adapter.Has(sandbox.HookDelete) {
		return nil, &OpError{Code: CodeConflict, Message: "This service does not support deleting accounts.",
			Detail: "the adapter has no delete() hook", Link: link}
	}
	out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookDelete, options: e.revokeOptions(ctx, svc, u, link)})
	if out.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "delete", "error", out.Err.Detail(), out.Duration, out.Logs)
		return &Result{Link: link}, hookFailure(out, id, link)
	}
	hold, err := e.forget(ctx, link)
	if err != nil {
		return nil, err
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "delete", "ok", joinNotes("removed account "+link.ExternalID, holdStays(hold)), out.Duration, out.Logs)
	e.gcUser(ctx, u)
	return &Result{Link: hold, Message: holdStays(hold), Changed: true}, nil
}

// ---------------------------------------------------------------------------
// admin operations
// ---------------------------------------------------------------------------

// Resolve accepts the desired options as applied without running a hook:
// the admin fixed the app by hand.
func (e *Engine) Resolve(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if !link.Linked() {
		return nil, &OpError{Code: CodeConflict, Message: "There is no linked account to resolve.", Link: link}
	}
	was := link.Status
	switch {
	case link.DesiredHash != "" && len(link.DesiredOptions) > 0:
		link.OptionsHash, link.LastOptions = link.DesiredHash, link.DesiredOptions
	case svc.Adapter != nil && u.Usable():
		if opts, hash, out := e.Options(ctx, svc, u); out.Err == nil {
			link.OptionsHash, link.LastOptions = hash, opts
		}
	}
	kind := link.ErrorKind
	clearError(link)
	link.ResumeDue = false
	now := e.store.Now()
	link.LastSyncedAt = &now
	eligible := Eligible(u, svc)
	switch {
	case !eligible && kind == ErrKindDelete:
		// the admin removed the account by hand
		hold, err := e.forget(ctx, link)
		if err != nil {
			return nil, err
		}
		e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resolve", "ok", joinNotes("marked as up to date (was "+was+")", "link removed", holdStays(hold)), 0, nil)
		e.gcUser(ctx, u)
		return &Result{Link: hold, Message: holdStays(hold), Changed: true}, nil
	case link.Held, !eligible && (kind == ErrKindRevoke || svc.Cfg.OnRevoke == config.OnRevokeSuspend || e.waiting(svc, link)):
		link.Status = store.StatusSuspended
	default:
		link.Status = store.StatusActive
	}
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resolve", "ok", "marked as up to date (was "+was+")", 0, nil)
	return &Result{Link: link, Changed: true}, nil
}

// Suspend runs the adapter's suspend hook and places an admin hold, so the
// account is not resumed automatically.
func (e *Engine) Suspend(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if !link.Linked() {
		return nil, &OpError{Code: CodeConflict, Message: "There is no linked account to suspend.", Link: link}
	}
	if suspended(link) {
		if !link.Held {
			link.Held = true
			if err := e.store.PutLink(ctx, link); err != nil {
				return nil, e.internal(err)
			}
			e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "suspend", "ok", "admin hold placed on suspended account", 0, nil)
		}
		return &Result{Link: link, Changed: true}, nil
	}
	if svc.Adapter != nil && !svc.Adapter.Has(sandbox.HookSuspend) {
		return nil, &OpError{Code: CodeConflict, Message: "This service does not support suspending accounts.",
			Detail: "the adapter has no suspend() hook", Link: link}
	}
	// The hold comes first. Whatever becomes of suspend(), every later check
	// runs it again until the account is off.
	link.Held = true
	setError(link, store.StatusError, ErrKindRevoke, reasonHeld+", but suspend() did not finish", nil)
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	res, err := e.disable(ctx, actor, u, svc, link, reasonHeld)
	if oe := (*OpError)(nil); errors.As(err, &oe) {
		oe.Detail += "\nThe hold is in place, so bridgerr keeps trying."
	}
	return res, err
}

// Resume lifts an admin hold and, when the user still has access, runs the
// adapter's resume hook. Secrets produced by resume are not shown to the
// admin; they wait for their owner.
func (e *Engine) Resume(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	if e.Service(serviceID) == nil {
		return e.orphan(ctx, sub, serviceID, func(ctx context.Context, link *store.Link) (*Result, error) {
			if !link.Held || link.Linked() {
				return nil, &OpError{Code: CodeConflict, Message: "This service is no longer configured, so the account cannot be resumed. Remove the link instead.", Link: link}
			}
			return e.liftHold(ctx, actor, link)
		})
	}
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if link != nil && link.Held && !link.Linked() {
		res, err := e.liftHold(ctx, actor, link)
		if err == nil {
			e.gcUser(ctx, u)
		}
		return res, err
	}
	// A held account whose suspend() failed has the status "error".
	if !link.Linked() || !link.Held && link.Status != store.StatusSuspended {
		return nil, &OpError{Code: CodeConflict, Message: "The account is not suspended.", Link: link}
	}
	if !Eligible(u, svc) {
		if link.Held {
			link.Held = false
			if err := e.store.PutLink(ctx, link); err != nil {
				return nil, e.internal(err)
			}
			e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resume", "skipped", "admin hold lifted; the user has no access, so the account stays suspended", 0, nil)
		}
		return &Result{Link: link, Message: "Hold lifted. The user has no access to this service, so the account stays suspended.", Changed: true}, nil
	}
	return e.reconcileLocked(ctx, actor, u, svc, Mode{Resume: true, Force: true})
}

// liftHold removes a link that is no more than a hold, see forget.
func (e *Engine) liftHold(ctx context.Context, actor Actor, link *store.Link) (*Result, error) {
	if err := e.store.DeleteLink(ctx, link.UserSub, link.ServiceID); err != nil {
		return nil, e.internal(err)
	}
	e.Audit(ctx, actor, link.UserSub, link.ServiceID, "resume", "ok", "admin hold lifted; there was no account", 0, nil)
	return &Result{Message: "Hold lifted. There is no account, so the user can set up a new one if they have access.", Changed: true}, nil
}

// orphan runs fn on the link to a service that is no longer configured, under
// the lock that keeps operations on one account apart.
func (e *Engine) orphan(ctx context.Context, sub, serviceID string, fn func(context.Context, *store.Link) (*Result, error)) (*Result, error) {
	defer e.lock(sub, serviceID)()
	ctx = context.WithoutCancel(ctx)
	link, err := e.getLink(ctx, sub, serviceID)
	if err != nil {
		return nil, e.internal(err)
	}
	if link == nil {
		return nil, opErr(CodeNotFound, "There is no link to remove.")
	}
	res, err := fn(ctx, link)
	if err != nil {
		return nil, err
	}
	if u, err := e.store.GetUser(ctx, sub); err == nil {
		e.gcUser(ctx, u)
	}
	return res, nil
}

// Unlink forgets the link without touching the app. An admin's hold stays.
func (e *Engine) Unlink(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	if e.Service(serviceID) == nil {
		return e.orphan(ctx, sub, serviceID, func(ctx context.Context, link *store.Link) (*Result, error) {
			return e.unlink(ctx, actor, link, "link to a service that is no longer configured removed")
		})
	}
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if link == nil {
		return nil, opErr(CodeNotFound, "There is no link to remove.")
	}
	res, err := e.unlink(ctx, actor, link, "link removed without touching the app")
	if err != nil {
		return nil, err
	}
	e.gcUser(ctx, u)
	return res, nil
}

func (e *Engine) unlink(ctx context.Context, actor Actor, link *store.Link, msg string) (*Result, error) {
	if link.Held && !link.Linked() {
		return nil, &OpError{Code: CodeConflict, Message: onlyAHold, Link: link}
	}
	hold, err := e.forget(ctx, link)
	if err != nil {
		return nil, err
	}
	if link.ExternalID != "" {
		msg += " (account " + link.ExternalID + " left as is)"
	}
	e.Audit(ctx, actor, link.UserSub, link.ServiceID, "unlink", "ok", joinNotes(msg, holdStays(hold)), 0, nil)
	return &Result{Link: hold, Message: holdStays(hold), Changed: true}, nil
}

// Adopt links a pre-existing app account to a user. It never registers
// anything; when the adapter has a status hook the account must exist.
func (e *Engine) Adopt(ctx context.Context, actor Actor, sub, serviceID, externalID string, state map[string]any) (*Result, error) {
	externalID = strings.TrimSpace(externalID)
	if externalID == "" || len(externalID) > maxExternalID {
		return nil, opErr("bad_request", "external_id is required.")
	}
	if b, _ := json.Marshal(state); len(b) > maxStateBytes {
		return nil, opErr("bad_request", "state is too large.")
	}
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
	// An account can only belong to one identity.
	if owner, err := e.ownerOf(ctx, svc.Cfg.ID, externalID, u.Sub); err != nil {
		return nil, e.internal(err)
	} else if owner != nil {
		return nil, opErr(CodeConflict, "That account is already linked to another user.")
	}

	opts, hash, oout := e.Options(ctx, svc, u)
	if oout.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "options", "error", oout.Err.Detail(), oout.Duration, oout.Logs)
		return nil, hookFailure(oout, id, nil)
	}
	now := e.store.Now()
	adopted := &store.Link{
		UserSub: u.Sub, ServiceID: svc.Cfg.ID, ExternalID: externalID, State: state,
		Status: store.StatusActive, OptionsHash: hash, LastOptions: opts, LastSyncedAt: &now,
	}
	if adopted.State == nil {
		adopted.State = map[string]any{}
	}
	var dur time.Duration
	var logs []sandbox.LogLine
	if svc.Adapter.Has(sandbox.HookStatus) {
		hr, out := e.runChecked(ctx, svc, u, adopted, hookCall{hook: sandbox.HookStatus, event: "adopt", options: opts})
		if out.Err != nil {
			id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "adopt", "error", joinNotes("account "+externalID, out.Err.Detail()), out.Duration, out.Logs)
			oe := hookFailure(out, id, nil)
			oe.Message = "The account could not be verified: " + oe.Message
			return nil, oe
		}
		if !*hr.Exists {
			id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "adopt", "error", "account "+externalID+" does not exist in the app", out.Duration, out.Logs)
			return nil, &OpError{Code: CodeHookFailed, Message: "No account with that identifier exists in the app.", AuditID: id}
		}
		hr.apply(adopted, false)
		adopted.ExternalID = externalID // status must not re-point the link
		dur, logs = out.Duration, out.Logs
	}
	if !Eligible(u, svc) && svc.Cfg.OnRevoke != config.OnRevokeIgnore {
		// Do not create an "active" account for someone without access;
		// the next reconciliation applies the revoke policy.
		defer e.Go(func() { _ = e.ReconcileUser(ctx, System, u.Sub, Mode{}) })
	}
	if err := e.store.PutLink(ctx, adopted); errors.Is(err, store.ErrConflict) {
		return nil, opErr(CodeConflict, "That account is already linked to another user.")
	} else if err != nil {
		return nil, e.internal(err)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "adopt", "ok", "adopted existing account "+externalID, dur, logs)
	return &Result{Link: adopted, Message: "Linked existing account " + externalID + ".", Changed: true}, nil
}
