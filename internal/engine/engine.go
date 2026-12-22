// Package engine is bridgerr's core: it decides, for every (user, service)
// pair, which adapter hook has to run to make the app account match what the
// identity provider says, runs it in the sandbox, and records the outcome.
//
// The same reconciliation path serves OIDC logins, SCIM pushes, the periodic
// sweep and admin retries; user and admin buttons are thin operations on top.
package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// Actor types.
const (
	ActorUser   = "user"
	ActorSCIM   = "scim"
	ActorAdmin  = "admin"
	ActorSystem = "system"
)

// Actor is who caused an operation.
type Actor struct {
	Type string
	// ID is a username or sub for people, "scim" / "system" otherwise.
	ID string
	// Cause is set when the actor only gave the occasion for something it did
	// not ask for: an actor type or CauseSignIn. The audit log names the
	// actor, the history of the account's owner the cause.
	Cause string
}

// CauseSignIn is what bridgerr does by itself when somebody signs in.
const CauseSignIn = "sign_in"

// policy is the actor for what follows from lost access. Nobody asked for it
// by pressing a button, not even an admin.
func (a Actor) policy() Actor {
	if a.Cause == "" && (a.Type == ActorUser || a.Type == ActorAdmin) {
		a.Cause = ActorSystem
	}
	return a
}

// System is the actor for background work.
var System = Actor{Type: ActorSystem, ID: "system"}

// SCIM is the actor for provisioning pushes.
var SCIM = Actor{Type: ActorSCIM, ID: "scim"}

// Error kinds stored on a link (store.Link.ErrorKind).
const (
	ErrKindRegister = "register"
	// ErrKindUnfinished is a register that ended without a usable answer, so
	// the app may have an account that bridgerr does not know. Only a person
	// can tell, so it is never retried automatically.
	ErrKindUnfinished = "unfinished"
	ErrKindUpdate     = "update"
	// ErrKindRevoke is a suspend() that failed or could not run.
	ErrKindRevoke = "revoke"
	// ErrKindDelete is a delete() after access ended that failed, could not
	// run or was cut off. The account may be gone.
	ErrKindDelete  = "delete"
	ErrKindResume  = "resume"
	ErrKindMissing = "missing"
)

// retryBackoff is how long a failed automatic step waits before the next
// automatic attempt. Manual retries ignore it.
const retryBackoff = 10 * time.Minute

// Service is a configured service with its loaded adapter.
type Service struct {
	Cfg *config.Service
	// Adapter is nil when the script failed to load; LoadErr says why.
	Adapter *sandbox.Adapter
	LoadErr error
	// Conns maps the names the script sees to connectors.
	Conns map[string]connector.Connector
	// Keys holds the service's signing keys by the name the script sees.
	Keys map[string][]byte
}

// Secret is a one-time value for the user.
type Secret struct {
	Label       string  `json:"label"`
	Value       string  `json:"value"`
	Description *string `json:"description"`
}

// Result is the outcome of an operation on one link.
type Result struct {
	// Link is the link afterwards; nil when none exists.
	Link *store.Link
	// Message is a short confirmation from the adapter.
	Message string
	// Secrets are for an answer to the account's owner. They also wait under
	// SecretsID until the owner confirms them, see PendingSecrets.
	Secrets   []Secret
	SecretsID string
	// Waiting counts the secrets kept for the owner's next visit because
	// somebody else ran the operation.
	Waiting int
	// Changed reports whether a hook ran or the link was modified.
	Changed bool
	// LeftAlone reports that nothing was done because the outcome of an
	// earlier register() is unknown, see ErrKindUnfinished.
	LeftAlone bool
}

// Error codes of OpError.
const (
	CodeNotFound     = "not_found"
	CodeForbidden    = "forbidden"
	CodeConflict     = "conflict"
	CodeInvalidInput = "invalid_input"
	CodeHookFailed   = "hook_failed"
	CodeInternal     = "internal"
)

// OpError is a failed operation.
type OpError struct {
	Code string
	// Message is safe to show to the end user.
	Message string
	// Detail is the full story for admins and the audit log.
	Detail  string
	AuditID int64
	// Link is the link after the failure, when it still exists.
	Link *store.Link
}

func (e *OpError) Error() string {
	if e.Detail != "" {
		return e.Detail
	}
	return e.Message
}

func opErr(code, msg string) *OpError { return &OpError{Code: code, Message: msg} }

// Engine ties configuration, storage, connectors and the sandbox together.
type Engine struct {
	cfg   *config.Config
	store *store.Store
	rt    *sandbox.Runtime
	conns *connector.Registry
	log   *slog.Logger
	// services maps ids to loaded services. Reload replaces entries, so it
	// is only touched through Service, Services and setService.
	servicesMu sync.RWMutex
	services   map[string]*Service
	order      []string
	locks      keyedMutex
	bulkLocks  keyedMutex // by service, see bulk
	sweep      cursors
	pending    *pendingSecrets
	bg         sync.WaitGroup
}

// New loads every service's adapter. A script that fails to load does not
// stop bridgerr: the service is kept with LoadErr set and its operations
// fail until the script is fixed.
func New(ctx context.Context, cfg *config.Config, st *store.Store, rt *sandbox.Runtime, conns *connector.Registry, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{
		cfg: cfg, store: st, rt: rt, conns: conns, log: log,
		services: map[string]*Service{},
		pending:  &pendingSecrets{now: st.Now, m: map[string][]PendingItem{}},
	}
	for _, sc := range cfg.Services {
		svc := e.loadService(ctx, sc)
		if svc.LoadErr != nil {
			reason := svc.LoadErr.Error()
			if le := (*sandbox.LoadError)(nil); errors.As(svc.LoadErr, &le) {
				reason = le.Summary()
			}
			log.Error("service unavailable", "service", sc.ID, "script", sc.ScriptPath, "error", reason)
		}
		e.services[sc.ID] = svc
		e.order = append(e.order, sc.ID)
	}
	return e
}

// CheckPolicy reports hooks the YAML policy needs but the script lacks.
func CheckPolicy(sc *config.Service, a *sandbox.Adapter) []string {
	var problems []string
	switch sc.OnRevoke {
	case config.OnRevokeSuspend:
		if !a.Has(sandbox.HookSuspend) {
			problems = append(problems, "on_revoke is \"suspend\" but the script does not export suspend(ctx)")
		}
		if !a.Has(sandbox.HookResume) {
			problems = append(problems, "on_revoke is \"suspend\" but the script does not export resume(ctx)")
		}
	case config.OnRevokeDelete:
		if !a.Has(sandbox.HookDelete) {
			problems = append(problems, "on_revoke is \"delete\" but the script does not export delete(ctx)")
		}
		if sc.DeleteDelay() == 0 {
			break
		}
		for _, hook := range []string{sandbox.HookSuspend, sandbox.HookResume} {
			if !a.Has(hook) {
				problems = append(problems, "on_revoke is \"delete\", which suspends the account until delete_after has passed, but the script does not export "+
					hook+"(ctx); delete_after: 0 deletes at once and does not need it")
			}
		}
	}
	return problems
}

// CheckRequires compares what the script requires with what the service's
// YAML binds. Problems make the service unusable; warnings are settings the
// script does not know.
func CheckRequires(cfg *config.Config, sc *config.Service, a *sandbox.Adapter) (problems, warnings []string) {
	b := sandbox.Bindings{Path: "services." + sc.ID, Connections: map[string]string{}, Settings: sc.Settings}
	for _, bound := range sc.Connections {
		typ := ""
		if c := cfg.Connections[bound.Connection]; c != nil {
			typ = c.Type
		}
		b.Connections[bound.Alias] = typ
	}
	for name := range sc.Keys {
		b.Keys = append(b.Keys, name)
	}
	return a.CheckBindings(b)
}

// Service returns a configured service.
func (e *Engine) Service(id string) *Service {
	e.servicesMu.RLock()
	defer e.servicesMu.RUnlock()
	return e.services[id]
}

// Services returns every service in configuration order.
func (e *Engine) Services() []*Service {
	e.servicesMu.RLock()
	defer e.servicesMu.RUnlock()
	out := make([]*Service, 0, len(e.order))
	for _, id := range e.order {
		out = append(out, e.services[id])
	}
	return out
}

// Config returns the configuration the engine runs with.
func (e *Engine) Config() *config.Config { return e.cfg }

// Eligible reports whether the user may hold an active account on svc.
func Eligible(u *store.User, svc *Service) bool {
	return u != nil && u.Usable() && svc.Cfg.HasAccess(u.Groups)
}

// ---------------------------------------------------------------------------
// per-(user, service) locking
// ---------------------------------------------------------------------------

type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*lockEntry
}

type lockEntry struct {
	mu   sync.Mutex
	refs int
	// queued is set while a sign-in waits for mu.
	queued bool
}

// patience says what to do when somebody else has a lock.
type patience int

const (
	// alwaysWait is for the identity provider, admins and bridgerr itself.
	alwaysWait patience = iota
	// neverWait is for what a person asks for: a queue of their requests
	// could keep an admin's suspend out.
	neverWait
	// waitOnce is for sign-ins, which could do the same. The one that waits
	// reads the user after it got the lock, so it acts for all later ones.
	waitOnce
)

func (a Actor) patience() patience {
	switch {
	case a.Cause == CauseSignIn:
		return waitOnce
	case a.Type == ActorUser && a.Cause == "":
		return neverWait
	}
	return alwaysWait
}

func (k *keyedMutex) lock(key string) func() {
	unlock, _ := k.acquire(key, alwaysWait)
	return unlock
}

// acquire returns false when the caller's patience does not stretch to a
// lock that somebody has or waits for.
func (k *keyedMutex) acquire(key string, p patience) (func(), bool) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*lockEntry{}
	}
	e := k.m[key]
	if e != nil && (p == neverWait || p == waitOnce && e.queued) {
		k.mu.Unlock()
		return nil, false
	}
	if e == nil {
		e = &lockEntry{}
		k.m[key] = e
	}
	e.refs++
	e.queued = e.queued || p == waitOnce
	k.mu.Unlock()

	e.mu.Lock()
	if p == waitOnce {
		k.mu.Lock()
		e.queued = false
		k.mu.Unlock()
	}
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}, true
}

func lockKey(sub, service string) string { return sub + "\x00" + service }

func (e *Engine) lock(sub, service string) func() { return e.locks.lock(lockKey(sub, service)) }

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

func toStoreLogs(in []sandbox.LogLine) []store.LogLine {
	out := make([]store.LogLine, len(in))
	for i, l := range in {
		out[i] = store.LogLine{Level: l.Level, Msg: l.Msg}
	}
	return out
}

// Audit appends an entry to the audit log. Failures to write are logged,
// never propagated: the audit trail must not break the operation it records.
//
// dur is how long the hook ran, zero when none did. The hook statistics count
// entries with a duration, so a run is recorded with at least a millisecond.
func (e *Engine) Audit(ctx context.Context, actor Actor, sub, service, event, outcome, message string, dur time.Duration, logs []sandbox.LogLine) int64 {
	ms := dur.Milliseconds()
	if dur > 0 && ms == 0 {
		ms = 1
	}
	entry := &store.AuditEntry{
		ActorType: actor.Type, Actor: actor.ID, Cause: actor.Cause, UserSub: sub, ServiceID: service,
		Event: event, Outcome: outcome, DurationMS: ms, Message: message, Logs: toStoreLogs(logs),
	}
	// The record must be written even when the request that caused it is gone.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	id, err := e.store.AddAudit(wctx, entry)
	if err != nil {
		e.log.Error("cannot write audit entry", "event", event, "error", err)
	}
	level := slog.LevelInfo
	if outcome == "error" {
		level = slog.LevelWarn
	}
	e.log.Log(ctx, level, "audit", "event", event, "outcome", outcome, "actor", actor.Type+":"+actor.ID, "user", sub, "service", service, "ms", ms, "message", message)
	return id
}

// ---------------------------------------------------------------------------
// hook execution
// ---------------------------------------------------------------------------

func userData(u *store.User) sandbox.UserData {
	return sandbox.UserData{
		Sub: u.Sub, Username: u.Username, Email: u.Email, EmailVerified: u.EmailVerified, Name: u.Name,
		Groups: append([]string{}, u.Groups...), Active: u.Usable(), Claims: u.Claims,
	}
}

func linkData(l *store.Link) sandbox.LinkData {
	if l == nil {
		return sandbox.LinkData{Status: store.StatusUnlinked, State: map[string]any{}}
	}
	return sandbox.LinkData{ExternalID: l.ExternalID, State: l.State, Status: l.Status}
}

type hookCall struct {
	hook    string
	action  string
	event   string
	options json.RawMessage
	prev    json.RawMessage
	input   map[string]any
	before  func() bool // see sandbox.Invocation
}

func (e *Engine) run(ctx context.Context, svc *Service, u *store.User, link *store.Link, c hookCall) *sandbox.Outcome {
	if c.event == "" {
		c.event = c.hook
	}
	out := e.rt.Run(ctx, &sandbox.Invocation{
		ScriptName:  svc.Adapter.Name,
		Source:      svc.Adapter.Source,
		Hook:        c.hook,
		Action:      c.action,
		Event:       c.event,
		User:        userData(u),
		Options:     c.options,
		PrevOptions: c.prev,
		Input:       c.input,
		Secrets:     typedPasswords(svc.Adapter.Action(c.action), c.input),
		Link:        linkData(link),
		Service: sandbox.ServiceData{
			ID: svc.Cfg.ID, Name: svc.Cfg.Name, URL: svc.Cfg.URL, Settings: svc.Cfg.Settings,
		},
		Conns:   svc.Conns,
		Keys:    svc.Keys,
		Timeout: e.cfg.HookTimeout(svc.Cfg),
		Before:  c.before,
	})
	// Two hooks have an answer for an account that is gone.
	if out.Err != nil && out.Err.Kind == sandbox.KindMissing {
		switch c.hook {
		case sandbox.HookStatus:
			out.Result, out.Err = json.RawMessage(`{"exists":false}`), nil
		case sandbox.HookDelete:
			out.Logs = append(out.Logs, sandbox.LogLine{Level: "info", Msg: "nothing to delete: " + out.Err.Message})
			out.Err = nil
		}
	}
	return out
}

// typedPasswords returns what somebody typed into the password fields of an
// action.
func typedPasswords(def *sandbox.ActionDef, input map[string]any) (out []string) {
	if def == nil {
		return nil
	}
	for _, f := range def.Inputs {
		if v, ok := input[f.Name].(string); ok && f.Type == "password" {
			out = append(out, v)
		}
	}
	return out
}

// Options runs the adapter's pure options(user, { settings }) and returns the
// canonical JSON (sorted keys) with its hash.
func (e *Engine) Options(ctx context.Context, svc *Service, u *store.User) (json.RawMessage, string, *sandbox.Outcome) {
	out := e.rt.Run(ctx, &sandbox.Invocation{
		ScriptName: svc.Adapter.Name,
		Source:     svc.Adapter.Source,
		Hook:       sandbox.HookOptions,
		User:       userData(u),
		Service:    sandbox.ServiceData{ID: svc.Cfg.ID, Settings: svc.Cfg.Settings},
		Timeout:    e.cfg.HookTimeout(svc.Cfg),
	})
	if out.Err != nil {
		return nil, "", out
	}
	canon, err := CanonicalOptions(out.Result)
	if err != nil {
		out.Err = &sandbox.Error{Kind: sandbox.KindResult, Message: "options(user) " + err.Error()}
		return nil, "", out
	}
	return canon, HashOptions(canon), out
}

// CanonicalOptions validates that raw is a JSON object and re-encodes it
// with sorted keys so equal options always hash equally.
func CanonicalOptions(raw json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errors.New("must return a JSON-serialisable object")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("must return a plain object")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil { // map keys are emitted sorted
		return nil, errors.New("must return a JSON-serialisable object")
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// HashOptions returns the hex SHA-256 of canonical options.
func HashOptions(canon json.RawMessage) string {
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

// Go runs work that outlives the request it came from. Wait knows about it.
func (e *Engine) Go(fn func()) { e.bg.Go(fn) }

// Wait blocks until all work started with Go is done. The store and the
// connections must stay open until then.
func (e *Engine) Wait() { e.bg.Wait() }
