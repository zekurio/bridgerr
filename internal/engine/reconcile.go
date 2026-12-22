package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// Mode tunes one reconciliation.
type Mode struct {
	// Force ignores retry backoff and re-runs failed steps (Sync, admin Retry).
	Force bool
	// Activate registers the account even when provisioning is manual.
	Activate bool
	// Interactive means the caller is the account's owner and gets the
	// secrets. Otherwise they only wait, see PendingSecrets.
	Interactive bool
	// Login marks reconciliation during the user's own sign-in.
	Login bool
	// Resume lifts an admin hold.
	Resume bool
	// Repeat runs register() again although nobody knows whether it already
	// made an account. Only for an admin who retries that one account.
	Repeat bool
}

// Reconcile brings one (user, service) pair in line with the IdP.
func (e *Engine) Reconcile(ctx context.Context, actor Actor, sub, serviceID string, mode Mode) (*Result, error) {
	if mode.Login {
		actor.Cause = CauseSignIn
	}
	ctx, u, svc, unlock, err := e.begin(ctx, actor, sub, serviceID)
	if busy := (*OpError)(nil); mode.Login && errors.As(err, &busy) && busy.Code == CodeConflict {
		return &Result{}, nil // the sign-in that waits already does this one's work
	}
	if err != nil {
		return nil, err
	}
	defer unlock()
	return e.reconcileLocked(ctx, actor, u, svc, mode)
}

func (e *Engine) internal(err error) *OpError {
	e.log.Error("internal error", "error", err)
	return &OpError{Code: CodeInternal, Message: "Something went wrong.", Detail: err.Error()}
}

func (e *Engine) getLink(ctx context.Context, sub, service string) (*store.Link, error) {
	l, err := e.store.GetLink(ctx, sub, service)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return l, err
}

func unavailable(svc *Service) *OpError {
	return &OpError{
		Code:    CodeHookFailed,
		Message: "This service is currently unavailable.",
		Detail:  fmt.Sprintf("the adapter script for %s could not be loaded: %v", svc.Cfg.ID, svc.LoadErr),
	}
}

func (e *Engine) reconcileLocked(ctx context.Context, actor Actor, u *store.User, svc *Service, mode Mode) (*Result, error) {
	link, err := e.getLink(ctx, u.Sub, svc.Cfg.ID)
	if err != nil {
		return nil, e.internal(err)
	}
	res := &Result{Link: link}
	if !Eligible(u, svc) {
		return e.revoke(ctx, actor, u, svc, link, mode)
	}
	if err := e.keepAccount(ctx, link); err != nil {
		return res, err
	}

	// --- held by an admin: nothing changes until the hold is lifted ----------
	held := link != nil && link.Held && !mode.Resume
	if held && link.Linked() && !suspended(link) {
		return e.disable(ctx, actor, u, svc, link, reasonHeld)
	}

	if svc.Adapter == nil {
		// Nothing can run. Only complain when somebody is waiting for it.
		if mode.Force || mode.Activate || mode.Resume {
			return res, unavailable(svc)
		}
		return res, nil
	}

	if held {
		return res, nil
	}

	opts, hash, out := e.Options(ctx, svc, u)
	if out.Err != nil {
		return e.optionsFailed(ctx, actor, u, svc, link, out, mode)
	}

	// --- not registered yet ------------------------------------------------
	if !link.Linked() {
		asked := mode.Activate || mode.Force && link != nil // a failed attempt, run again by hand
		if link != nil && link.ErrorKind == ErrKindUnfinished && !mode.Repeat {
			res.LeftAlone = true // another attempt could create a second account
			return res, nil
		}
		if !asked && svc.Cfg.Provision != config.ProvisionAuto {
			return res, nil
		}
		if link != nil && !asked {
			if link.ErrorKind == ErrKindRegister && link.DesiredHash == hash && e.store.Now().Sub(link.UpdatedAt) < retryBackoff {
				return res, nil // a recent automatic attempt already failed
			}
		}
		return e.register(ctx, actor, u, svc, link, opts, hash, mode)
	}

	// --- the app account went missing: needs a human -------------------------
	if link.ErrorKind == ErrKindMissing && !mode.Force {
		return res, nil
	}

	// --- delete() failed, then access came back: is the account still there? --
	if link.ErrorKind == ErrKindDelete && svc.Adapter.Has(sandbox.HookStatus) {
		r, err := e.checkStatus(ctx, actor, u, svc, link)
		if err != nil || r.Link.ErrorKind == ErrKindMissing {
			return r, err
		}
		res, link = r, r.Link
	}

	// --- suspended: resume when access is back -------------------------------
	if needsResume(link) {
		// Without an error text the last run was cut off, not refused.
		if link.ErrorKind == ErrKindResume && link.LastError != "" && !mode.Force && !mode.Resume && e.store.Now().Sub(link.UpdatedAt) < retryBackoff {
			return res, nil
		}
		r, err := e.resume(ctx, actor, u, svc, link, opts, mode)
		r = r.after(res)
		if err != nil {
			return r, err
		}
		res, link = r, r.Link
	}

	// --- options unchanged ---------------------------------------------------
	if !UpdateDue(link, hash) {
		if link.Status != store.StatusActive || link.ErrorKind != "" || link.DesiredHash != "" {
			if link.ErrorKind == ErrKindMissing && svc.Adapter.Has(sandbox.HookStatus) {
				return res, nil // Sync's status check decides
			}
			was := link.Status
			clearError(link)
			link.Status = store.StatusActive
			if err := e.store.PutLink(ctx, link); err != nil {
				return res, e.internal(err)
			}
			e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "sync", "ok", "back in sync (was "+was+")", 0, nil)
			res.Changed = true
		}
		return res, nil
	}

	// --- options changed -------------------------------------------------------
	if !svc.Adapter.Has(sandbox.HookUpdate) {
		if link.Status != store.StatusOutOfSync || link.DesiredHash != hash {
			setError(link, store.StatusOutOfSync, ErrKindUpdate,
				"the adapter has no update() hook: apply the change in the app by hand, then mark the account as up to date", nil)
			link.DesiredHash, link.DesiredOptions = hash, opts
			if err := e.store.PutLink(ctx, link); err != nil {
				return res, e.internal(err)
			}
			e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "update", "skipped",
				"options changed ("+changedKeys(link.LastOptions, opts)+") but the adapter has no update() hook", 0, nil)
			res.Changed = true
		}
		return res, nil
	}
	if link.Status == store.StatusError && link.ErrorKind == ErrKindUpdate && link.DesiredHash == hash &&
		!mode.Force && e.store.Now().Sub(link.UpdatedAt) < retryBackoff {
		return res, nil
	}
	r, err := e.update(ctx, actor, u, svc, link, opts, hash)
	return r.after(res), err
}

// after adds what an earlier step of the same operation has for the user. r
// may be nil.
func (r *Result) after(prev *Result) *Result {
	if r == nil {
		r = &Result{Link: prev.Link}
	}
	if len(r.Secrets) == 0 { // only one step of an operation has any
		r.Secrets, r.SecretsID = prev.Secrets, prev.SecretsID
	}
	r.Waiting += prev.Waiting
	r.Changed = r.Changed || prev.Changed
	if r.Message == "" {
		r.Message = prev.Message
	}
	return r
}

// needsResume reports whether the app account is, or may be, suspended. A
// suspend() that failed may have done its work before it did.
func needsResume(l *store.Link) bool {
	return l.Held || l.ResumeDue || l.Status == store.StatusSuspended || l.ErrorKind == ErrKindRevoke
}

// DeleteAt is when the account of somebody without access is due to be
// deleted. It is nil when it is not going to be, or not later than now.
func DeleteAt(svc *Service, l *store.Link) *time.Time {
	after := svc.Cfg.DeleteDelay()
	if after == 0 || !l.Linked() || l.RevokedAt == nil {
		return nil
	}
	// Computed, so that a longer delete_after also saves who waits already.
	at := l.RevokedAt.Add(after)
	return &at
}

// waiting reports whether the account stays suspended for now and is deleted
// later.
func (e *Engine) waiting(svc *Service, l *store.Link) bool {
	at := DeleteAt(svc, l)
	return at != nil && e.store.Now().Before(*at)
}

// keepAccount calls off a deletion that is due later: access is back, or
// on_revoke no longer deletes.
func (e *Engine) keepAccount(ctx context.Context, link *store.Link) error {
	if link == nil || link.RevokedAt == nil {
		return nil
	}
	link.RevokedAt = nil
	if err := e.store.PutLink(ctx, link); err != nil {
		return e.internal(err)
	}
	return nil
}

func clearError(l *store.Link) {
	l.LastError, l.ErrorKind, l.UserError = "", "", ""
	l.DesiredHash, l.DesiredOptions = "", nil
}

// hookFailure builds the OpError for a failed hook run.
func hookFailure(out *sandbox.Outcome, auditID int64, link *store.Link) *OpError {
	return &OpError{
		Code:    CodeHookFailed,
		Message: out.Err.UserMessage(),
		Detail:  out.Err.Error(),
		AuditID: auditID,
		Link:    link,
	}
}

// resultError turns an invalid hook result into a sandbox error so that it
// is reported exactly like a throw.
func resultError(out *sandbox.Outcome, hook string, err error) {
	msg := hook + "() returned an invalid result: "
	if _, ok := err.(unknownKey); ok {
		msg = hook + "() returned "
	}
	out.Err = &sandbox.Error{Kind: sandbox.KindResult, Message: msg + err.Error()}
}

func (e *Engine) optionsFailed(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, out *sandbox.Outcome, mode Mode) (*Result, error) {
	msg := "options(user) failed: " + out.Err.Error()
	res := &Result{Link: link}
	if link.Linked() && link.Held && suspended(link) {
		// An admin tried to lift the hold. The account is still suspended,
		// so there is nothing to put right later.
	} else if link.Linked() {
		if link.LastError == msg && !mode.Force {
			return res, nil // already recorded
		}
		status, kind := store.StatusError, ErrKindUpdate
		switch {
		case link.ErrorKind == ErrKindMissing || link.ErrorKind == ErrKindDelete:
			// These say what has to happen once options(user) works again.
			kind = link.ErrorKind
		case needsResume(link):
			status, kind = store.StatusSuspended, ErrKindResume
		}
		setError(link, status, kind, msg, out.Err)
		if err := e.store.PutLink(ctx, link); err != nil {
			return res, e.internal(err)
		}
		res.Changed = true
	} else if !mode.Activate && !mode.Force && svc.Cfg.Provision != config.ProvisionAuto {
		return res, nil
	}
	id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "options", "error", out.Err.Detail(), out.Duration, out.Logs)
	return res, hookFailure(out, id, link)
}

// deliver puts a hook's message and one-time secrets into res. The secrets go
// back to an interactive caller, and keep decides whether they wait for the
// account's owner. The note is for the audit log.
func (e *Engine) deliver(res *Result, actor Actor, u *store.User, svc *Service, hr *hookResult, mode Mode) (note string) {
	res.Message = hr.Message
	n := len(hr.Secrets)
	if n == 0 {
		return ""
	}
	id := e.keep(actor, u, svc, hr.Secrets)
	if mode.Interactive {
		res.Secrets, res.SecretsID = hr.Secrets, id
		return ""
	}
	// Somebody else reads the message, and it may quote a password.
	for _, s := range hr.Secrets {
		if strings.Contains(hr.Message, s.Value) {
			res.Message = ""
		}
	}
	if id == "" {
		return fmt.Sprintf("%d one-time secret(s) discarded: nobody was present to receive them", n)
	}
	res.Waiting = n
	return fmt.Sprintf("%d one-time secret(s) waiting for the user's next visit", n)
}

func joinNotes(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}

func (e *Engine) register(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, opts json.RawMessage, hash string, mode Mode) (*Result, error) {
	if err := e.store.BeginRegistration(ctx, u.Sub, svc.Cfg.ID); err != nil {
		return nil, e.internal(err)
	}
	blank := &store.Link{UserSub: u.Sub, ServiceID: svc.Cfg.ID}
	if link != nil {
		blank.CreatedAt = link.CreatedAt
	}
	hr, out := e.runChecked(ctx, svc, u, nil, hookCall{hook: sandbox.HookRegister, options: opts})
	var created *store.Link
	if out.Err == nil {
		var err error
		if created, err = e.record(ctx, blank, sandbox.HookRegister, hr, out, func(l *store.Link) {
			now := e.store.Now()
			l.Status, l.LastSyncedAt = store.StatusActive, &now
			l.OptionsHash, l.LastOptions = hash, opts
		}); err != nil {
			e.log.Error("account was created in the app but the link could not be stored", "user", u.Sub, "service", svc.Cfg.ID, "external_id", hr.ExternalID, "error", err)
			e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "register", "error",
				"account "+hr.ExternalID+" was created but the link could not be stored; adopt it manually: "+err.Error(), out.Duration, out.Logs)
			e.pending.add(u.Sub, svc.Cfg.ID, origin{}, hr.Secrets)
			return nil, err
		}
	}
	if out.Err != nil {
		failed := blank
		setError(failed, store.StatusError, ErrKindRegister, out.Err.Error(), out.Err)
		detail := out.Err.Detail()
		if hint := unclear(out); hint != "" {
			failed.ErrorKind = ErrKindUnfinished
			failed.LastError = strings.TrimRight(failed.LastError, ".") + ". " + hint
			detail += "\n" + hint
		}
		failed.DesiredHash, failed.DesiredOptions = hash, opts
		if err := e.store.PutLink(ctx, failed); err != nil {
			return nil, e.internal(err)
		}
		e.registered(ctx, u, svc)
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "register", "error", joinNotes(detail, withheld(hr)), out.Duration, out.Logs)
		return &Result{Link: failed, Changed: true}, hookFailure(out, id, failed)
	}

	e.registered(ctx, u, svc)
	res := &Result{Link: created, Changed: true}
	note := e.deliver(res, actor, u, svc, hr, mode)
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "register", "ok",
		joinNotes("created account "+created.ExternalID, note, strings.Join(hr.Warnings, "; ")), out.Duration, out.Logs)
	return res, nil
}

// registered drops the note that a registration is running. Its outcome is in
// the link by now, so a leftover note does no harm.
func (e *Engine) registered(ctx context.Context, u *store.User, svc *Service) {
	if err := e.store.EndRegistration(ctx, u.Sub, svc.Cfg.ID); err != nil {
		e.log.Warn("cannot close a registration", "user", u.Sub, "service", svc.Cfg.ID, "error", err)
	}
}

// UpdateDue reports whether options with this hash still have to reach the app.
func UpdateDue(link *store.Link, hash string) bool { return link.OptionsHash != hash }

// StartUpdate notes on the link that update() is about to run. Until it has
// succeeded the app may hold any mix of old and new values. Without a hash
// every later check runs update() again, even when the profile goes back to
// what it was or this process stops here.
func StartUpdate(link *store.Link, opts json.RawMessage, hash string) {
	link.OptionsHash = ""
	link.DesiredHash, link.DesiredOptions = hash, opts
}

func (e *Engine) update(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, opts json.RawMessage, hash string) (*Result, error) {
	prev := link.LastOptions
	keys := changedKeys(prev, opts)
	if keys == "" {
		keys = "nothing new, but the last update did not finish"
	}
	StartUpdate(link, opts, hash)
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	hr, out := e.runChecked(ctx, svc, u, link, hookCall{hook: sandbox.HookUpdate, options: opts, prev: prev})
	var updated *store.Link
	if out.Err == nil {
		var err error
		if updated, err = e.record(ctx, link, sandbox.HookUpdate, hr, out, func(l *store.Link) {
			now := e.store.Now()
			clearError(l)
			l.Status, l.LastSyncedAt = store.StatusActive, &now
			l.OptionsHash, l.LastOptions = hash, opts
		}); err != nil {
			return nil, err
		}
	}
	if out.Err != nil {
		failed(link, out.Err, ErrKindUpdate, out.Err.Error())
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "update", "error",
			joinNotes("changed: "+keys, out.Err.Detail()), out.Duration, out.Logs)
		return &Result{Link: link, Changed: true}, hookFailure(out, id, link)
	}
	msg := "applied changes to: " + keys
	if updated.ExternalID != link.ExternalID {
		msg += fmt.Sprintf("; external id %s → %s", link.ExternalID, updated.ExternalID)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "update", "ok", joinNotes(msg, strings.Join(hr.Warnings, "; ")), out.Duration, out.Logs)
	return &Result{Link: updated, Changed: true}, nil
}

func (e *Engine) resume(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, opts json.RawMessage, mode Mode) (*Result, error) {
	if !svc.Adapter.Has(sandbox.HookResume) {
		return &Result{Link: link}, &OpError{Code: CodeConflict, Message: "This account cannot be resumed automatically.",
			Detail: "the adapter has no resume() hook", Link: link}
	}
	// From here on the account may be usable. The note stays when the hook
	// fails or this process stops, see suspended.
	setError(link, store.StatusSuspended, ErrKindResume, "", nil)
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	hr, out := e.runChecked(ctx, svc, u, link, hookCall{hook: sandbox.HookResume, options: opts})
	var resumed *store.Link
	if out.Err == nil {
		var err error
		if resumed, err = e.record(ctx, link, sandbox.HookResume, hr, out, func(l *store.Link) {
			now := e.store.Now()
			setError(l, store.StatusActive, "", "", nil)
			l.Held, l.ResumeDue, l.LastSyncedAt = false, false, &now
		}); err != nil {
			// The app has the new password by now, so its owner needs it.
			e.pending.add(u.Sub, svc.Cfg.ID, origin{}, hr.Secrets)
			e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resume", "error",
				"the account was resumed, but the result could not be stored: "+err.Error(), out.Duration, out.Logs)
			return nil, err
		}
	}
	if out.Err != nil {
		setError(link, store.StatusSuspended, ErrKindResume, out.Err.Error(), out.Err)
		if out.Err.Kind == sandbox.KindMissing {
			missing(link)
			link.ResumeDue = true
		}
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resume", "error", joinNotes(out.Err.Detail(), withheld(hr)), out.Duration, out.Logs)
		res, failure := &Result{Link: link, Changed: true}, hookFailure(out, id, link)
		if link.Held && link.ErrorKind != ErrKindMissing {
			// The hold was not lifted, so the account must not stay usable.
			off, err := e.disable(ctx, actor, u, svc, link, reasonHeld)
			if err != nil {
				failure.Detail += "\nTurning the account off again failed too, so it may be usable: " + err.Error()
			}
			if off != nil {
				res.Link, failure.Link = off.Link, off.Link
			}
		}
		return res, failure
	}
	res := &Result{Link: resumed, Changed: true}
	note := e.deliver(res, actor, u, svc, hr, mode)
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resume", "ok", joinNotes(note, strings.Join(hr.Warnings, "; ")), out.Duration, out.Logs)
	return res, nil
}

// revokeOptions computes ctx.options for hooks that run after access was
// lost. The mapping may no longer be computable (deleted user), in which
// case the last applied options are used.
func (e *Engine) revokeOptions(ctx context.Context, svc *Service, u *store.User, link *store.Link) json.RawMessage {
	if opts, _, out := e.Options(ctx, svc, u); out.Err == nil {
		return opts
	}
	if link != nil && len(link.LastOptions) > 0 {
		return link.LastOptions
	}
	return json.RawMessage("{}")
}

// revoke applies the service's on_revoke policy to a user who lost access
// or was deactivated. Failures are retried on every trigger: leaving an
// account usable after revocation is the one thing that must not linger.
func (e *Engine) revoke(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, mode Mode) (*Result, error) {
	res := &Result{Link: link}
	if link == nil {
		return res, nil
	}
	if !link.Linked() {
		if link.Held || link.ErrorKind == ErrKindUnfinished {
			return res, nil // a hold, or the only trace of an account that may exist
		}
		// leftover of a failed registration
		if err := e.store.DeleteLink(ctx, u.Sub, svc.Cfg.ID); err != nil {
			return res, e.internal(err)
		}
		return &Result{Changed: true}, nil
	}
	trigger := actor
	actor = actor.policy()
	reason := "access revoked"
	if !u.Usable() {
		reason = "user deactivated"
		if u.Deleted() {
			reason = "user deleted"
		}
	}

	if svc.Cfg.OnRevoke != config.OnRevokeDelete {
		if err := e.keepAccount(ctx, link); err != nil {
			return res, err
		}
		if svc.Cfg.OnRevoke == config.OnRevokeIgnore {
			if !link.Held {
				return res, nil
			}
			reason = reasonHeld
		}
		if suspended(link) {
			return res, nil
		}
		return e.disable(ctx, actor, u, svc, link, reason)
	}

	if after := svc.Cfg.DeleteDelay(); after > 0 && link.RevokedAt == nil {
		// First of all, so that the time runs whatever becomes of suspend().
		now := e.store.Now()
		link.RevokedAt = &now
		if err := e.store.PutLink(ctx, link); err != nil {
			return res, e.internal(err)
		}
		e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "delete", "skipped",
			reason+"; due on "+now.Add(after).Format("2006-01-02 15:04 MST")+", unless access comes back before", 0, nil)
		res.Changed = true
	}
	if e.waiting(svc, link) {
		if suspended(link) {
			return res, nil
		}
		return e.disable(ctx, actor, u, svc, link, reason)
	}

	if svc.Adapter == nil {
		return e.revokeLater(ctx, actor, u, svc, link, sandbox.HookDelete, reason)
	}
	// It can take a while until delete() gets its turn, and access may have
	// come back by then. So this is asked at the last moment.
	var fresh *store.User
	var failure error
	out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookDelete, options: e.revokeOptions(ctx, svc, u, link), before: func() bool {
		if fresh, failure = e.store.GetUser(ctx, u.Sub); failure != nil || Eligible(fresh, svc) {
			return false
		}
		// From here on the account may be gone. The note stays when the hook
		// fails or this process stops.
		link.ResumeDue = needsResume(link)
		link.ErrorKind, link.LastError, link.UserError = ErrKindDelete, "", ""
		failure = e.store.PutLink(ctx, link)
		return failure == nil
	}})
	if failure != nil {
		return res, e.internal(failure)
	}
	if out.Stopped {
		return e.reconcileLocked(ctx, trigger, fresh, svc, mode)
	}
	if out.Err != nil {
		setError(link, store.StatusError, ErrKindDelete, reason+", but delete() failed: "+out.Err.Error(), out.Err)
		if err := e.store.PutLink(ctx, link); err != nil {
			return res, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "delete", "error", joinNotes(reason, out.Err.Detail()), out.Duration, out.Logs)
		return &Result{Link: link, Changed: true}, hookFailure(out, id, link)
	}
	hold, err := e.forget(ctx, link)
	if err != nil {
		return res, err
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "delete", "ok", joinNotes(reason, "removed account "+link.ExternalID, holdStays(hold)), out.Duration, out.Logs)
	return &Result{Link: hold, Changed: true}, nil
}

// reasonHeld is why disable runs for somebody who has access.
const reasonHeld = "held by an administrator"

// disable runs suspend() and records the outcome. The error of a failed run
// makes every later trigger run it again, without any waiting time.
func (e *Engine) disable(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, reason string) (*Result, error) {
	if reason == reasonHeld {
		actor.Cause = ActorAdmin // whoever triggers it, the hold is why
	}
	if svc.Adapter == nil {
		return e.revokeLater(ctx, actor, u, svc, link, sandbox.HookSuspend, reason)
	}
	due := needsResume(link)
	if !due {
		// Noted before the hook runs. If this process stops during it, the
		// account may be suspended although the link does not say so.
		link.ResumeDue = true
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
	}
	hr, out := e.runChecked(ctx, svc, u, link, hookCall{hook: sandbox.HookSuspend, options: e.revokeOptions(ctx, svc, u, link)})
	var off *store.Link
	if out.Err == nil {
		var err error
		if off, err = e.record(ctx, link, sandbox.HookSuspend, hr, out, func(l *store.Link) {
			clearError(l)
			l.Status, l.ResumeDue = store.StatusSuspended, false
		}); err != nil {
			return nil, err
		}
	}
	if out.Err != nil {
		if out.Err.Kind == sandbox.KindMissing && link.ErrorKind == ErrKindMissing {
			return &Result{Link: link}, hookFailure(out, 0, link) // still gone
		}
		failed(link, out.Err, ErrKindRevoke, reason+", but suspend() failed: "+out.Err.Error())
		link.ResumeDue = due && link.ErrorKind == ErrKindMissing
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "suspend", "error", joinNotes(reason, out.Err.Detail()), out.Duration, out.Logs)
		return &Result{Link: link, Changed: true}, hookFailure(out, id, link)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "suspend", "ok", reason, out.Duration, out.Logs)
	return &Result{Link: off, Changed: true}, nil
}

// suspended reports whether the app account is known to be suspended. After
// a resume() that failed or was cut off it may be usable.
func suspended(l *store.Link) bool {
	return l.Status == store.StatusSuspended && l.ErrorKind != ErrKindResume
}

// revokeLater records that an account could not be closed because the adapter
// did not load. The next trigger after it is fixed closes it.
func (e *Engine) revokeLater(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, hook, reason string) (*Result, error) {
	msg := fmt.Sprintf("%s, but %s() could not run: the adapter did not load: %v", reason, hook, svc.LoadErr)
	kind := ErrKindRevoke
	if hook == sandbox.HookDelete {
		kind = ErrKindDelete
	}
	if link.ErrorKind != kind || link.LastError != msg {
		link.ResumeDue = needsResume(link)
		setError(link, store.StatusError, kind, msg, nil)
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
		e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, hook, "error", msg, 0, nil)
	}
	return &Result{Link: link}, unavailable(svc)
}
