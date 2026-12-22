package engine

import (
	"context"
	"encoding/json"

	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// HookRun is a single hook run outside a reconciliation, for tooling such as
// `bridgerr test`.
type HookRun struct {
	Hook string
	// Action is the action id when Hook is sandbox.HookAction. Input must
	// already have passed the action's ValidateInput.
	Action string
	Input  map[string]any
	User   *store.User
	Link   *store.Link
	// Options skips options(user) when set.
	Options     json.RawMessage
	PrevOptions json.RawMessage
}

// HookOutcome is what RunHook found.
type HookOutcome struct {
	*sandbox.Outcome
	// Options is what the hook saw as ctx.options.
	Options json.RawMessage
	// Summary is the validated result; nil when the run failed.
	Summary *ResultSummary
	// InOptions reports that options(user) failed, so the hook never ran.
	InOptions bool
}

// RunHook runs a hook with the context the engine would give it and holds the
// result to the engine's rules. It stores nothing, so it also works on an
// engine without a store.
func (e *Engine) RunHook(ctx context.Context, svc *Service, r HookRun) *HookOutcome {
	h := &HookOutcome{Options: r.Options}
	var optLogs []sandbox.LogLine
	if h.Options == nil {
		opts, _, out := e.Options(ctx, svc, r.User)
		optLogs = out.Logs
		h.Options = opts
		switch {
		case r.Hook == sandbox.HookOptions:
			h.Outcome, h.InOptions = out, out.Err != nil
			if out.Err == nil {
				out.Result = opts
			}
			return h
		case out.Err == nil:
		case r.Hook == sandbox.HookSuspend, r.Hook == sandbox.HookDelete, r.Hook == sandbox.HookStatus:
			h.Options = e.revokeOptions(ctx, svc, r.User, r.Link)
		default:
			h.Outcome, h.InOptions = out, true
			return h
		}
	}
	call := hookCall{hook: r.Hook, action: r.Action, options: h.Options, prev: r.PrevOptions, input: r.Input}
	name := r.Hook
	if r.Hook == sandbox.HookAction {
		call.event, name = "action:"+r.Action, "actions."+r.Action+".run"
	}
	h.Outcome = e.run(ctx, svc, r.User, r.Link, call)
	h.Logs = append(append([]sandbox.LogLine{}, optLogs...), h.Logs...)
	if h.Err != nil {
		return h
	}
	sum, err := CheckResult(r.Hook, h.Result)
	if err != nil {
		resultError(h.Outcome, name, err)
		return h
	}
	h.Summary = sum
	return h
}

// HookFailed notes a failed hook on the link of a tool that has no store.
func HookFailed(link *store.Link, hook string, err *sandbox.Error) {
	switch {
	case hook == sandbox.HookUpdate:
		failed(link, err, ErrKindUpdate, err.Error())
	case err.Kind == sandbox.KindMissing:
		missing(link)
	}
}
