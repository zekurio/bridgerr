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
	"fmt"
	"log/slog"
	"sort"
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
}

// System is the actor for background work.
var System = Actor{Type: ActorSystem, ID: "system"}

// SCIM is the actor for provisioning pushes.
var SCIM = Actor{Type: ActorSCIM, ID: "scim"}

// Error kinds stored on a link (store.Link.ErrorKind).
const (
	ErrKindRegister = "register"
	ErrKindUpdate   = "update"
	ErrKindRevoke   = "revoke"
	ErrKindResume   = "resume"
	ErrKindMissing  = "missing"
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
	Secrets []Secret
	// Changed reports whether a hook ran or the link was modified.
	Changed bool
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
	cfg      *config.Config
	store    *store.Store
	rt       *sandbox.Runtime
	conns    *connector.Registry
	log      *slog.Logger
	services map[string]*Service
	order    []string
	locks    keyedMutex
	pending  *pendingSecrets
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
		pending:  newPendingSecrets(),
	}
	for _, sc := range cfg.Services {
		svc := &Service{Cfg: sc, Conns: map[string]connector.Connector{}}
		for _, b := range sc.Connections {
			c, ok := conns.Get(b.Connection)
			if !ok {
				svc.LoadErr = fmt.Errorf("connection %q is not available", b.Connection)
				continue
			}
			svc.Conns[b.Alias] = c
		}
		if keys, err := sc.KeyMaterial(); err != nil {
			svc.LoadErr = err
		} else {
			svc.Keys = keys
		}
		if svc.LoadErr == nil {
			a, err := rt.LoadAdapter(ctx, sc.ScriptPath)
			if err != nil {
				svc.LoadErr = err
			} else {
				svc.Adapter = a
				if problems := CheckPolicy(sc, a); len(problems) > 0 {
					svc.Adapter = nil
					svc.LoadErr = &sandbox.LoadError{Path: sc.ScriptPath, Problems: problems}
				}
			}
		}
		if svc.LoadErr != nil {
			log.Error("service unavailable", "service", sc.ID, "script", sc.ScriptPath, "error", svc.LoadErr)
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
	}
	return problems
}

// Service returns a configured service.
func (e *Engine) Service(id string) *Service { return e.services[id] }

// Services returns every service in configuration order.
func (e *Engine) Services() []*Service {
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
}

func (k *keyedMutex) lock(key string) func() {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*lockEntry{}
	}
	e := k.m[key]
	if e == nil {
		e = &lockEntry{}
		k.m[key] = e
	}
	e.refs++
	k.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}

func (e *Engine) lock(sub, service string) func() {
	return e.locks.lock(sub + "\x00" + service)
}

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
func (e *Engine) Audit(ctx context.Context, actor Actor, sub, service, event, outcome, message string, dur time.Duration, logs []sandbox.LogLine) int64 {
	entry := &store.AuditEntry{
		ActorType: actor.Type, Actor: actor.ID, UserSub: sub, ServiceID: service,
		Event: event, Outcome: outcome, DurationMS: dur.Milliseconds(), Message: message, Logs: toStoreLogs(logs),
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
	e.log.Log(ctx, level, "audit", "event", event, "outcome", outcome, "actor", actor.Type+":"+actor.ID, "user", sub, "service", service, "ms", dur.Milliseconds(), "message", message)
	return id
}

// ---------------------------------------------------------------------------
// hook execution
// ---------------------------------------------------------------------------

func userData(u *store.User) sandbox.UserData {
	return sandbox.UserData{
		Sub: u.Sub, Username: u.Username, Email: u.Email, Name: u.Name,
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
}

func (e *Engine) run(ctx context.Context, svc *Service, u *store.User, link *store.Link, c hookCall) *sandbox.Outcome {
	if c.event == "" {
		c.event = c.hook
	}
	return e.rt.Run(ctx, &sandbox.Invocation{
		ScriptName:  svc.Adapter.Name,
		Source:      svc.Adapter.Source,
		Hook:        c.hook,
		Action:      c.action,
		Event:       c.event,
		User:        userData(u),
		Options:     c.options,
		PrevOptions: c.prev,
		Input:       c.input,
		Link:        linkData(link),
		Service: sandbox.ServiceData{
			ID: svc.Cfg.ID, Name: svc.Cfg.Name, URL: svc.Cfg.URL, Settings: svc.Cfg.Settings,
		},
		Conns:   svc.Conns,
		Keys:    svc.Keys,
		Timeout: e.cfg.HookTimeout(svc.Cfg),
	})
}

// Options runs the adapter's pure options(user) mapping and returns the
// canonical JSON (sorted keys) with its hash.
func (e *Engine) Options(ctx context.Context, svc *Service, u *store.User) (json.RawMessage, string, *sandbox.Outcome) {
	out := e.rt.Run(ctx, &sandbox.Invocation{
		ScriptName: svc.Adapter.Name,
		Source:     svc.Adapter.Source,
		Hook:       sandbox.HookOptions,
		User:       userData(u),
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

// ---------------------------------------------------------------------------
// one-time secrets waiting for their owner
// ---------------------------------------------------------------------------

// PendingItem is a batch of secrets produced for one service while the user
// was not looking at a result dialog.
type PendingItem struct {
	ServiceID string
	Secrets   []Secret
	expires   time.Time
}

// pendingSecrets holds secrets in process memory only, for a short time.
// They are never written to disk.
type pendingSecrets struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string][]PendingItem
}

func newPendingSecrets() *pendingSecrets {
	return &pendingSecrets{ttl: 10 * time.Minute, m: map[string][]PendingItem{}}
}

func (p *pendingSecrets) add(sub, service string, secrets []Secret) {
	if len(secrets) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gc()
	p.m[sub] = append(p.m[sub], PendingItem{ServiceID: service, Secrets: secrets, expires: time.Now().Add(p.ttl)})
}

func (p *pendingSecrets) take(sub string) []PendingItem {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gc()
	items := p.m[sub]
	delete(p.m, sub)
	return items
}

func (p *pendingSecrets) gc() {
	now := time.Now()
	for sub, items := range p.m {
		kept := items[:0]
		for _, it := range items {
			if it.expires.After(now) {
				kept = append(kept, it)
			}
		}
		if len(kept) == 0 {
			delete(p.m, sub)
		} else {
			p.m[sub] = kept
		}
	}
}

// TakePendingSecrets returns and forgets the secrets waiting for a user.
func (e *Engine) TakePendingSecrets(sub string) []PendingItem {
	return e.pending.take(sub)
}

// ---------------------------------------------------------------------------
// bulk reconciliation
// ---------------------------------------------------------------------------

// ReconcileUser reconciles every service for one user. Errors of individual
// services are recorded on their links and in the audit log; the returned
// error is only for failures to read the user.
func (e *Engine) ReconcileUser(ctx context.Context, actor Actor, sub string, mode Mode) error {
	u, err := e.store.GetUser(ctx, sub)
	if err != nil {
		return err
	}
	for _, svc := range e.Services() {
		if _, err := e.reconcile(ctx, actor, u, svc, mode); err != nil {
			var oe *OpError
			if !errors.As(err, &oe) {
				e.log.Error("reconcile failed", "user", sub, "service", svc.Cfg.ID, "error", err)
			}
		}
	}
	e.gcUser(ctx, u)
	return nil
}

// ReconcileUsers reconciles several users (e.g. everyone affected by a
// group change).
func (e *Engine) ReconcileUsers(ctx context.Context, actor Actor, subs []string, mode Mode) {
	seen := map[string]bool{}
	for _, sub := range subs {
		if seen[sub] {
			continue
		}
		seen[sub] = true
		if err := e.ReconcileUser(ctx, actor, sub, mode); err != nil && !errors.Is(err, store.ErrNotFound) {
			e.log.Error("reconcile failed", "user", sub, "error", err)
		}
	}
}

// ReconcileAll sweeps every known user. It heals transient failures and
// applies policy changes made in YAML (access groups, provision mode).
func (e *Engine) ReconcileAll(ctx context.Context, actor Actor) {
	users, err := e.store.ListUsers(ctx, true)
	if err != nil {
		e.log.Error("sweep: cannot list users", "error", err)
		return
	}
	subs := make([]string, 0, len(users))
	for _, u := range users {
		subs = append(subs, u.Sub)
	}
	sort.Strings(subs)
	for _, sub := range subs {
		if ctx.Err() != nil {
			return
		}
		_ = e.ReconcileUser(ctx, actor, sub, Mode{})
	}
}

// gcUser removes the tombstone of a user the IdP deleted once no link is
// left that still needs the row.
func (e *Engine) gcUser(ctx context.Context, u *store.User) {
	if !u.Deleted() {
		return
	}
	links, err := e.store.ListLinks(ctx, store.LinkFilter{UserSub: u.Sub})
	if err != nil || len(links) > 0 {
		return
	}
	if err := e.store.DeleteUser(ctx, u.Sub); err != nil {
		e.log.Error("cannot remove deleted user", "user", u.Sub, "error", err)
	}
}
