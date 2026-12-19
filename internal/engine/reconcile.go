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
	// Interactive means the caller shows returned secrets itself.
	Interactive bool
	// Login marks reconciliation during the user's own sign-in: secrets are
	// queued in memory for their next page load.
	Login bool
	// Resume lifts an admin hold.
	Resume bool
}

// Reconcile brings one (user, service) pair in line with the IdP.
func (e *Engine) Reconcile(ctx context.Context, actor Actor, sub, serviceID string, mode Mode) (*Result, error) {
	u, svc, err := e.lookup(ctx, sub, serviceID)
	if err != nil {
		return nil, err
	}
	return e.reconcile(ctx, actor, u, svc, mode)
}

func (e *Engine) lookup(ctx context.Context, sub, serviceID string) (*store.User, *Service, error) {
	svc := e.services[serviceID]
	if svc == nil {
		return nil, nil, opErr(CodeNotFound, "Unknown service.")
	}
	u, err := e.store.GetUser(ctx, sub)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, opErr(CodeNotFound, "Unknown user.")
	}
	if err != nil {
		return nil, nil, e.internal(err)
	}
	return u, svc, nil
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

func (e *Engine) reconcile(ctx context.Context, actor Actor, u *store.User, svc *Service, mode Mode) (*Result, error) {
	unlock := e.lock(u.Sub, svc.Cfg.ID)
	defer unlock()
	return e.reconcileLocked(ctx, actor, u, svc, mode)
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
	eligible := Eligible(u, svc)

	if svc.Adapter == nil {
		// Nothing can run. Only complain when somebody is waiting for it.
		if mode.Force || mode.Activate || mode.Resume {
			return res, unavailable(svc)
		}
		return res, nil
	}

	if !eligible {
		return e.revoke(ctx, actor, u, svc, link)
	}

	opts, hash, out := e.Options(ctx, svc, u)
	if out.Err != nil {
		return e.optionsFailed(ctx, actor, u, svc, link, out, mode)
	}

	// --- not registered yet ------------------------------------------------
	if !link.Linked() {
		if !mode.Activate && svc.Cfg.Provision != config.ProvisionAuto {
			return res, nil
		}
		if link != nil && link.ErrorKind == ErrKindRegister && !mode.Force && !mode.Activate &&
			link.DesiredHash == hash && time.Since(link.UpdatedAt) < retryBackoff {
			return res, nil // a recent automatic attempt already failed
		}
		return e.register(ctx, actor, u, svc, link, opts, hash, mode)
	}

	// --- suspended: resume when access is back -------------------------------
	if link.Status == store.StatusSuspended {
		if link.Held && !mode.Resume {
			return res, nil
		}
		if link.ErrorKind == ErrKindResume && !mode.Force && !mode.Resume && time.Since(link.UpdatedAt) < retryBackoff {
			return res, nil
		}
		r, err := e.resume(ctx, actor, u, svc, link, opts, mode)
		if err != nil {
			return r, err
		}
		res, link = r, r.Link
	}

	// --- the app account went missing: needs a human -------------------------
	if link.ErrorKind == ErrKindMissing && !mode.Force {
		return res, nil
	}

	// --- options unchanged ---------------------------------------------------
	if link.OptionsHash == hash {
		if link.Status != store.StatusActive || link.ErrorKind != "" || link.DesiredHash != "" {
			if link.ErrorKind == ErrKindMissing {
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
			link.Status = store.StatusOutOfSync
			link.ErrorKind = ErrKindUpdate
			link.DesiredHash, link.DesiredOptions = hash, opts
			link.LastError = "the adapter has no update() hook: apply the change in the app by hand, then mark the link resolved"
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
		!mode.Force && time.Since(link.UpdatedAt) < retryBackoff {
		return res, nil
	}
	r, err := e.update(ctx, actor, u, svc, link, opts, hash)
	if r != nil {
		// keep secrets a preceding resume produced
		r.Secrets = append(res.Secrets, r.Secrets...)
		if r.Message == "" {
			r.Message = res.Message
		}
	}
	return r, err
}

func clearError(l *store.Link) {
	l.LastError, l.ErrorKind = "", ""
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
	out.Err = &sandbox.Error{Kind: sandbox.KindResult, Message: hook + "() returned an invalid result: " + err.Error()}
}

func (e *Engine) optionsFailed(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, out *sandbox.Outcome, mode Mode) (*Result, error) {
	msg := "options(user) failed: " + out.Err.Error()
	res := &Result{Link: link}
	if link.Linked() {
		if link.LastError == msg && !mode.Force {
			return res, nil // already recorded
		}
		link.Status, link.ErrorKind, link.LastError = store.StatusError, ErrKindUpdate, msg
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

// deliver routes one-time secrets: back to an interactive caller, into the
// in-memory queue during the user's login, or nowhere.
func (e *Engine) deliver(u *store.User, svc *Service, secrets []Secret, mode Mode) (returned []Secret, note string) {
	if len(secrets) == 0 {
		return nil, ""
	}
	switch {
	case mode.Interactive:
		return secrets, ""
	case mode.Login:
		e.pending.add(u.Sub, svc.Cfg.ID, secrets)
		return nil, fmt.Sprintf("%d one-time secret(s) queued for the user's next page load", len(secrets))
	default:
		return nil, fmt.Sprintf("%d one-time secret(s) discarded: nobody was present to receive them", len(secrets))
	}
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
	out := e.run(ctx, svc, u, nil, hookCall{hook: sandbox.HookRegister, options: opts})
	var hr *hookResult
	if out.Err == nil {
		var err error
		if hr, err = parseResult(out.Result); err != nil {
			resultError(out, "register", err)
		} else if !hr.HasExternalID {
			resultError(out, "register", errors.New("externalId is required"))
		}
	}
	now := time.Now().UTC()
	if out.Err != nil {
		failed := &store.Link{UserSub: u.Sub, ServiceID: svc.Cfg.ID}
		if link != nil {
			failed.CreatedAt = link.CreatedAt
		}
		failed.Status, failed.ErrorKind = store.StatusError, ErrKindRegister
		failed.LastError = out.Err.Error()
		failed.DesiredHash, failed.DesiredOptions = hash, opts
		if err := e.store.PutLink(ctx, failed); err != nil {
			return nil, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "register", "error", out.Err.Detail(), out.Duration, out.Logs)
		return &Result{Link: failed, Changed: true}, hookFailure(out, id, failed)
	}

	created := &store.Link{
		UserSub: u.Sub, ServiceID: svc.Cfg.ID, Status: store.StatusActive,
		OptionsHash: hash, LastOptions: opts, LastSyncedAt: &now,
	}
	if link != nil {
		created.CreatedAt = link.CreatedAt
	}
	hr.apply(created, true)
	if err := e.store.PutLink(ctx, created); err != nil {
		e.log.Error("account was created in the app but the link could not be stored", "user", u.Sub, "service", svc.Cfg.ID, "external_id", created.ExternalID, "error", err)
		e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "register", "error",
			"account "+created.ExternalID+" was created but the link could not be stored; adopt it manually: "+err.Error(), out.Duration, out.Logs)
		return nil, e.internal(err)
	}
	secrets, note := e.deliver(u, svc, hr.Secrets, mode)
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "register", "ok",
		joinNotes("created account "+created.ExternalID, note, strings.Join(hr.Warnings, "; ")), out.Duration, out.Logs)
	return &Result{Link: created, Message: hr.Message, Secrets: secrets, Changed: true}, nil
}

func (e *Engine) update(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, opts json.RawMessage, hash string) (*Result, error) {
	prev := link.LastOptions
	out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookUpdate, options: opts, prev: prev})
	var hr *hookResult
	if out.Err == nil {
		var err error
		if hr, err = parseResult(out.Result); err != nil {
			resultError(out, "update", err)
		}
	}
	keys := changedKeys(prev, opts)
	if out.Err != nil {
		link.Status, link.ErrorKind = store.StatusError, ErrKindUpdate
		link.LastError = out.Err.Error()
		link.DesiredHash, link.DesiredOptions = hash, opts
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "update", "error",
			joinNotes("changed: "+keys, out.Err.Detail()), out.Duration, out.Logs)
		return &Result{Link: link, Changed: true}, hookFailure(out, id, link)
	}
	now := time.Now().UTC()
	oldID := link.ExternalID
	hr.apply(link, false)
	clearError(link)
	link.Status = store.StatusActive
	link.OptionsHash, link.LastOptions = hash, opts
	link.LastSyncedAt = &now
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	msg := "applied changes to: " + keys
	if link.ExternalID != oldID {
		msg += fmt.Sprintf("; external id %s → %s", oldID, link.ExternalID)
	}
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "update", "ok", joinNotes(msg, strings.Join(hr.Warnings, "; ")), out.Duration, out.Logs)
	return &Result{Link: link, Message: hr.Message, Changed: true}, nil
}

func (e *Engine) resume(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link, opts json.RawMessage, mode Mode) (*Result, error) {
	if !svc.Adapter.Has(sandbox.HookResume) {
		return &Result{Link: link}, &OpError{Code: CodeConflict, Message: "This account cannot be resumed automatically.",
			Detail: "the adapter has no resume() hook", Link: link}
	}
	out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookResume, options: opts})
	var hr *hookResult
	if out.Err == nil {
		var err error
		if hr, err = parseResult(out.Result); err != nil {
			resultError(out, "resume", err)
		}
	}
	if out.Err != nil {
		link.ErrorKind, link.LastError = ErrKindResume, out.Err.Error()
		if err := e.store.PutLink(ctx, link); err != nil {
			return nil, e.internal(err)
		}
		id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resume", "error", out.Err.Detail(), out.Duration, out.Logs)
		return &Result{Link: link, Changed: true}, hookFailure(out, id, link)
	}
	now := time.Now().UTC()
	hr.apply(link, false)
	link.Status, link.Held = store.StatusActive, false
	link.LastError, link.ErrorKind = "", ""
	link.LastSyncedAt = &now
	if err := e.store.PutLink(ctx, link); err != nil {
		return nil, e.internal(err)
	}
	secrets, note := e.deliver(u, svc, hr.Secrets, mode)
	e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "resume", "ok", joinNotes(note, strings.Join(hr.Warnings, "; ")), out.Duration, out.Logs)
	return &Result{Link: link, Message: hr.Message, Secrets: secrets, Changed: true}, nil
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
func (e *Engine) revoke(ctx context.Context, actor Actor, u *store.User, svc *Service, link *store.Link) (*Result, error) {
	res := &Result{Link: link}
	if link == nil {
		return res, nil
	}
	if !link.Linked() {
		// leftover of a failed registration
		if err := e.store.DeleteLink(ctx, u.Sub, svc.Cfg.ID); err != nil {
			return res, e.internal(err)
		}
		return &Result{Changed: true}, nil
	}
	reason := "access revoked"
	if !u.Usable() {
		reason = "user deactivated"
		if u.Deleted() {
			reason = "user deleted"
		}
	}

	switch svc.Cfg.OnRevoke {
	case config.OnRevokeIgnore:
		return res, nil

	case config.OnRevokeSuspend:
		if link.Status == store.StatusSuspended {
			return res, nil
		}
		out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookSuspend, options: e.revokeOptions(ctx, svc, u, link)})
		var hr *hookResult
		if out.Err == nil {
			var err error
			if hr, err = parseResult(out.Result); err != nil {
				resultError(out, "suspend", err)
			}
		}
		if out.Err != nil {
			link.Status, link.ErrorKind = store.StatusError, ErrKindRevoke
			link.LastError = reason + ", but suspend() failed: " + out.Err.Error()
			if err := e.store.PutLink(ctx, link); err != nil {
				return res, e.internal(err)
			}
			id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "suspend", "error", joinNotes(reason, out.Err.Detail()), out.Duration, out.Logs)
			return &Result{Link: link, Changed: true}, hookFailure(out, id, link)
		}
		hr.apply(link, false)
		clearError(link)
		link.Status = store.StatusSuspended
		if err := e.store.PutLink(ctx, link); err != nil {
			return res, e.internal(err)
		}
		e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "suspend", "ok", reason, out.Duration, out.Logs)
		return &Result{Link: link, Changed: true}, nil

	case config.OnRevokeDelete:
		out := e.run(ctx, svc, u, link, hookCall{hook: sandbox.HookDelete, options: e.revokeOptions(ctx, svc, u, link)})
		if out.Err != nil {
			link.Status, link.ErrorKind = store.StatusError, ErrKindRevoke
			link.LastError = reason + ", but delete() failed: " + out.Err.Error()
			if err := e.store.PutLink(ctx, link); err != nil {
				return res, e.internal(err)
			}
			id := e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "delete", "error", joinNotes(reason, out.Err.Detail()), out.Duration, out.Logs)
			return &Result{Link: link, Changed: true}, hookFailure(out, id, link)
		}
		if err := e.store.DeleteLink(ctx, u.Sub, svc.Cfg.ID); err != nil {
			return res, e.internal(err)
		}
		e.Audit(ctx, actor, u.Sub, svc.Cfg.ID, "delete", "ok", reason+"; removed account "+link.ExternalID, out.Duration, out.Logs)
		return &Result{Changed: true}, nil
	}
	return res, nil
}
