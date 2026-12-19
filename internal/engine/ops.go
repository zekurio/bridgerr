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

// Activate registers the user's account on a service they have access to.
func (e *Engine) Activate(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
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
	return e.reconcileLocked(ctx, actor, u, svc, Mode{Activate: true, Interactive: true, Force: true})
}

// Sync re-evaluates the link, retries failed steps and runs the adapter's
// live status check. interactive controls whether secrets are returned.
func (e *Engine) Sync(ctx context.Context, actor Actor, sub, serviceID string, interactive bool) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
	defer unlock()
	res, err := e.reconcileLocked(ctx, actor, u, svc, Mode{Force: true, Interactive: interactive})
	if err != nil {
		return res, err
	}
	link := res.Link
	if !link.Linked() || link.Status == store.StatusSuspended || svc.Adapter == nil || !svc.Adapter.Has(sandbox.HookStatus) {
		return res, nil
	}
	sres, err := e.checkStatus(ctx, actor, u, svc, link)
	if sres != nil {
		sres.Secrets = res.Secrets
		if sres.Message == "" {
			sres.Message = res.Message
		}
		sres.Changed = sres.Changed || res.Changed
	}
	return sres, err
}

// checkStatus runs the adapter's status(ctx) hook and records the answer.
func (e *Engine) checkStatus(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link) (*Result, error) {
	opts := e.revokeOptions(ctx, svc, u, link)
	out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookStatus, options: opts})
	var hr *hookResult
	if out.Err == nil {
		var err error
		if hr, err = parseResult(out.Result); err != nil {
			resultError(out, "status", err)
		} else if hr.Exists == nil {
			resultError(out, "status", errors.New("exists (boolean) is required"))
		}
	}
	if out.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "status", "error", out.Err.Detail(), out.Duration, out.Logs)
		return &Result{Link: link}, hookFailure(out, id, link)
	}
	if !*hr.Exists {
		link.Status, link.ErrorKind = store.StatusError, ErrKindMissing
		link.LastError = "the account " + link.ExternalID + " no longer exists in the app"
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "status", "error", link.LastError, out.Duration, out.Logs)
		return &Result{Link: link, Changed: true}, &OpError{
			Code: CodeHookFailed, Message: "The account could not be found in the app.", Detail: link.LastError, AuditID: id, Link: link,
		}
	}
	now := time.Now().UTC()
	hr.apply(link, false)
	link.LastSyncedAt = &now
	if link.ErrorKind == ErrKindMissing {
		clearError(link)
		link.Status = store.StatusActive
	}
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "status", "ok", "", out.Duration, out.Logs)
	return &Result{Link: link, Changed: true}, nil
}

// RunAction runs one of the adapter's custom actions for the user.
func (e *Engine) RunAction(ctx context.Context, actor Actor, sub, serviceID, actionID string, input map[string]any) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	if svc.Adapter == nil {
		return nil, unavailable(svc)
	}
	def := svc.Adapter.Action(actionID)
	if def == nil {
		return nil, opErr(CodeNotFound, "Unknown action.")
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
	defer unlock()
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
	out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookAction, action: actionID, event: event, options: opts, input: clean})
	var hr *hookResult
	if out.Err == nil {
		if hr, err = parseResult(out.Result); err != nil {
			resultError(out, "actions."+actionID+".run", err)
		}
	}
	if out.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, event, "error", out.Err.Detail(), out.Duration, out.Logs)
		return &Result{Link: link}, hookFailure(out, id, link)
	}
	changed := hr.HasExternalID || hr.HasState || hr.HasInfo
	if changed {
		hr.apply(link, false)
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, event, "ok", strings.Join(hr.Warnings, "; "), out.Duration, out.Logs)
	return &Result{Link: link, Message: hr.Message, Secrets: hr.Secrets, Changed: changed}, nil
}

// ActionsAllowed reports whether custom actions may run on the link.
func ActionsAllowed(l *store.Link) bool {
	return l.Linked() && (l.Status == store.StatusActive || l.Status == store.StatusOutOfSync)
}

// Delete runs the adapter's delete hook and forgets the link.
func (e *Engine) Delete(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if link == nil {
		return nil, opErr(CodeNotFound, "There is no account to delete.")
	}
	if !link.Linked() {
		// nothing exists in the app; just drop the leftover
		if err := e.store.DeleteLink(ctx, u.Sub, svc.Cfg.ID); err != nil {
			return nil, e.internal(err)
		}
		e.gcUser(ctx, u)
		return &Result{Changed: true}, nil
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
	if err := e.store.DeleteLink(ctx, u.Sub, svc.Cfg.ID); err != nil {
		return nil, e.internal(err)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "delete", "ok", "removed account "+link.ExternalID, out.Duration, out.Logs)
	e.gcUser(ctx, u)
	return &Result{Changed: true}, nil
}

// ---------------------------------------------------------------------------
// admin operations
// ---------------------------------------------------------------------------

// Resolve accepts the desired options as applied without running a hook:
// the admin fixed the app by hand.
func (e *Engine) Resolve(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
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
	now := time.Now().UTC()
	link.LastSyncedAt = &now
	eligible := Eligible(u, svc)
	switch {
	case eligible:
		if !link.Held {
			link.Status = store.StatusActive
		}
	case kind == ErrKindRevoke && svc.Cfg.OnRevoke == config.OnRevokeDelete:
		// the admin removed the account by hand
		if err := e.store.DeleteLink(ctx, u.Sub, svc.Cfg.ID); err != nil {
			return nil, e.internal(err)
		}
		e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resolve", "ok", "marked resolved (was "+was+"); link removed", 0, nil)
		e.gcUser(ctx, u)
		return &Result{Changed: true}, nil
	case svc.Cfg.OnRevoke == config.OnRevokeSuspend:
		link.Status = store.StatusSuspended
	default:
		link.Status = store.StatusActive
	}
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resolve", "ok", "marked resolved (was "+was+")", 0, nil)
	return &Result{Link: link, Changed: true}, nil
}

// Suspend runs the adapter's suspend hook and places an admin hold, so the
// account is not resumed automatically.
func (e *Engine) Suspend(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if !link.Linked() {
		return nil, &OpError{Code: CodeConflict, Message: "There is no linked account to suspend.", Link: link}
	}
	if link.Status == store.StatusSuspended {
		if !link.Held {
			link.Held = true
			if err := e.store.PutLink(ctx, link); err != nil {
				return nil, e.internal(err)
			}
			e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "suspend", "ok", "admin hold placed on suspended account", 0, nil)
		}
		return &Result{Link: link, Changed: true}, nil
	}
	if svc.Adapter == nil {
		return &Result{Link: link}, unavailable(svc)
	}
	if !svc.Adapter.Has(sandbox.HookSuspend) {
		return nil, &OpError{Code: CodeConflict, Message: "This service does not support suspending accounts.",
			Detail: "the adapter has no suspend() hook", Link: link}
	}
	out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookSuspend, options: e.revokeOptions(ctx, svc, u, link)})
	var hr *hookResult
	if out.Err == nil {
		if hr, err = parseResult(out.Result); err != nil {
			resultError(out, "suspend", err)
		}
	}
	if out.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "suspend", "error", out.Err.Detail(), out.Duration, out.Logs)
		return &Result{Link: link}, hookFailure(out, id, link)
	}
	hr.apply(link, false)
	link.Status, link.Held = store.StatusSuspended, true
	link.LastError, link.ErrorKind = "", ""
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "suspend", "ok", "suspended by admin", out.Duration, out.Logs)
	return &Result{Link: link, Changed: true}, nil
}

// Resume lifts an admin hold and, when the user still has access, runs the
// adapter's resume hook. Secrets produced by resume are not shown to the
// admin; they are discarded (the user can run an action for new ones).
func (e *Engine) Resume(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if !link.Linked() || link.Status != store.StatusSuspended {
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

// Unlink forgets the link without touching the app.
func (e *Engine) Unlink(ctx context.Context, actor Actor, sub, serviceID string) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if link == nil {
		return nil, opErr(CodeNotFound, "There is no link to remove.")
	}
	if err := e.store.DeleteLink(ctx, u.Sub, svc.Cfg.ID); err != nil {
		return nil, e.internal(err)
	}
	msg := "link removed without touching the app"
	if link.ExternalID != "" {
		msg += " (account " + link.ExternalID + " left as is)"
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "unlink", "ok", msg, 0, nil)
	e.gcUser(ctx, u)
	return &Result{Changed: true}, nil
}

// Adopt links a pre-existing app account to a user. It never registers
// anything; when the adapter has a status hook the account must exist.
func (e *Engine) Adopt(ctx context.Context, actor Actor, sub, serviceID, externalID string, state map[string]any) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	externalID = strings.TrimSpace(externalID)
	if externalID == "" || len(externalID) > maxExternalID {
		return nil, opErr("bad_request", "external_id is required.")
	}
	if b, _ := json.Marshal(state); len(b) > maxStateBytes {
		return nil, opErr("bad_request", "state is too large.")
	}
	unlock := e.lock(u.Sub, svc.Cfg.ID)
	defer unlock()
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	if link.Linked() {
		return nil, &OpError{Code: CodeConflict, Message: "This user already has a linked account on this service.", Link: link}
	}
	if u.Deleted() {
		return nil, opErr(CodeConflict, "This user was deleted at the identity provider.")
	}
	if svc.Adapter == nil {
		return nil, unavailable(svc)
	}
	// An account can only belong to one identity.
	others, err := e.store.ListLinks(ctx, store.LinkFilter{ServiceID: svc.Cfg.ID})
	if err != nil {
		return nil, e.internal(err)
	}
	for _, o := range others {
		if o.ExternalID == externalID && o.UserSub != u.Sub {
			return nil, opErr(CodeConflict, "That account is already linked to another user.")
		}
	}

	opts, hash, oout := e.Options(ctx, svc, u)
	if oout.Err != nil {
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "options", "error", oout.Err.Detail(), oout.Duration, oout.Logs)
		return nil, hookFailure(oout, id, nil)
	}
	now := time.Now().UTC()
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
		out := e.run(ctx, svc, u, adopted, hookCall{hook: sandbox.HookStatus, event: "adopt", options: opts})
		var hr *hookResult
		if out.Err == nil {
			if hr, err = parseResult(out.Result); err != nil {
				resultError(out, "status", err)
			} else if hr.Exists == nil {
				resultError(out, "status", errors.New("exists (boolean) is required"))
			}
		}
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
		defer func() { go e.ReconcileUsers(context.WithoutCancel(ctx), System, []string{u.Sub}, Mode{}) }()
	}
	if err := e.store.PutLink(ctx, adopted); err != nil {
		return nil, e.internal(err)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "adopt", "ok", "adopted existing account "+externalID, dur, logs)
	return &Result{Link: adopted, Message: "Linked existing account " + externalID + ".", Changed: true}, nil
}
