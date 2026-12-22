// Package sandbox runs adapter scripts. Every invocation gets a fresh
// QuickJS-NG instance compiled to WebAssembly and executed by wazero:
//
//   - no filesystem (the WASI root is mounted on a path that cannot exist),
//     no environment variables, no sockets, no sleeping;
//   - a hard wall-clock deadline (the module is torn down when the context
//     expires, even inside a tight loop);
//   - a hard memory ceiling (the linear memory allocator refuses to grow past
//     the limit, which QuickJS reports as "out of memory");
//   - exactly one host import, a JSON-in/JSON-out dispatcher that only
//     reaches the connections bound to the service being run.
//
// The JavaScript half, including the virtual module "bridgerr" that adapters
// import, is in js/. Its types are in internal/sdk/adapter.d.ts.
package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fastschema/qjs"

	"github.com/zekurio/bridgerr/internal/connector"
)

// Hook names accepted by Run.
const (
	HookDescribe = "describe"
	HookOptions  = "options"
	HookRegister = "register"
	HookUpdate   = "update"
	HookSuspend  = "suspend"
	HookResume   = "resume"
	HookDelete   = "delete"
	HookStatus   = "status"
	// HookFind looks for an account the user already has in the app.
	HookFind   = "find"
	HookAction = "action"
)

// Limits on what a run may use or produce, whatever the script does.
const (
	maxSlots = 8 // runs at the same time
	// maxServiceSlots is for the runs of one service, so that an app that hangs
	// does not keep the others waiting.
	maxServiceSlots = 4
	maxLogLines     = 200
	maxLogLen       = 2000
	maxOpenTx       = 4
	maxResultSize   = 1 << 20 // JSON returned by a hook

	defaultSlotWait = 30 * time.Second

	maxScripts        = 64   // compiled scripts kept
	maxOptions        = 4096 // options(user) results kept
	maxOptionsOutcome = 4096 // bytes of a result worth keeping
)

// UserData is `ctx.user`.
type UserData struct {
	Sub      string `json:"sub"`
	Username string `json:"username"`
	Email    string `json:"email"`
	// EmailVerified reports that the identity provider vouches for Email.
	EmailVerified bool           `json:"emailVerified"`
	Name          string         `json:"name"`
	Groups        []string       `json:"groups"`
	Active        bool           `json:"active"`
	Claims        map[string]any `json:"claims"`
}

// LinkData is `ctx.link`.
type LinkData struct {
	ExternalID string         `json:"externalId"`
	State      map[string]any `json:"state"`
	Status     string         `json:"status"`
}

// ServiceData is `ctx.service` and, for Settings, `ctx.settings`.
type ServiceData struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	// Settings is the YAML `settings:` block. The script reads it as
	// `ctx.settings`, with the defaults it declares filled in.
	Settings map[string]any `json:"-"`
}

// Invocation describes one hook run.
type Invocation struct {
	// ScriptName is used in stack traces (e.g. "invidious.js").
	ScriptName string
	Source     string
	Hook       string
	// Action is the action id when Hook is HookAction.
	Action      string
	Event       string
	User        UserData
	Options     json.RawMessage
	PrevOptions json.RawMessage
	Input       map[string]any
	Link        LinkData
	Service     ServiceData
	// Secrets are values in Input or elsewhere that must stay out of logs and
	// errors, such as a password somebody typed.
	Secrets []string
	// Conns maps the name a script sees to the connector behind it.
	Conns map[string]connector.Connector
	// Keys maps the name a script sees (`ctx.keys.<name>`) to key material.
	// The script gets an opaque handle; the bytes never enter the sandbox.
	Keys map[string][]byte
	// Before is asked once the run has its sandbox slot and before the script
	// starts. When it answers false nothing runs, see Outcome.Stopped.
	Before func() bool
	// Timeout overrides the runtime default when positive. It starts when the
	// run gets a sandbox slot, not while it waits for one.
	Timeout time.Duration
}

// LogLine is one captured log message.
type LogLine struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

// Outcome is the result of a run. Err is nil on success.
type Outcome struct {
	// Result is the JSON the hook returned ("null" when it returned nothing).
	Result json.RawMessage
	Logs   []LogLine
	// Stopped says that Invocation.Before kept the script from running.
	Stopped bool
	// Duration is how long the run held its sandbox slot; Waited how long it
	// queued for one.
	Duration time.Duration
	Waited   time.Duration
	Err      *Error
	// Changed reports that the hook changed something in an app, or may have.
	Changed bool
	// Lost names the first call that may have changed something but got no
	// usable answer, and says what happened to it. The script can have dealt
	// with that, or hidden it.
	Lost string
	// secrets are the values that must never reach a log.
	secrets redactor
}

// Runtime runs invocations with fixed resource limits.
type Runtime struct {
	memoryLimit int64
	timeout     time.Duration
	slotWait    time.Duration
	sem         chan struct{}
	mu          sync.Mutex
	services    map[string]chan struct{} // like sem, by service
	scripts     *lru[[]byte]             // bytecode by script
	options     *lru[*Outcome]           // options() by script, user and settings
}

// New returns a Runtime. memoryLimit is the ceiling of a sandbox's entire
// linear memory in bytes; timeout the default wall-clock limit per hook.
func New(memoryLimit int64, timeout time.Duration) *Runtime {
	if memoryLimit <= 0 {
		memoryLimit = 32 << 20
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Runtime{
		memoryLimit: memoryLimit, timeout: timeout, slotWait: defaultSlotWait,
		sem: make(chan struct{}, maxSlots), services: map[string]chan struct{}{},
		scripts: newLRU[[]byte](maxScripts),
		options: newLRU[*Outcome](maxOptions),
	}
}

// Timeout returns the default hook timeout.
func (rt *Runtime) Timeout() time.Duration { return rt.timeout }

// Run executes one hook and always returns an Outcome.
//
// options(user, { settings }) sees nothing else and is documented to be pure,
// so a successful result is remembered by script, user and settings: a sweep
// asks for it once per user and service, every time.
func (rt *Runtime) Run(parent context.Context, inv *Invocation) *Outcome {
	if inv.Hook != HookOptions {
		return rt.run(parent, inv)
	}
	input, err := json.Marshal([]any{inv.User, inv.Service.Settings})
	if err != nil {
		return rt.run(parent, inv)
	}
	key := sha256.Sum256(slices.Concat([]byte(inv.ScriptName), []byte{0}, []byte(inv.Source), []byte{0}, input))
	if hit, ok := rt.options.get(key); ok {
		return hit.clone()
	}
	out := rt.run(parent, inv)
	if out.Err == nil && len(out.Logs) == 0 && len(out.Result) <= maxOptionsOutcome {
		hit := out.clone()
		hit.Duration, hit.Waited = 0, 0
		rt.options.put(key, hit)
	}
	return out
}

func (o *Outcome) clone() *Outcome {
	c := *o
	c.Result, c.Logs = slices.Clone(o.Result), append([]LogLine{}, o.Logs...)
	return &c
}

func (rt *Runtime) run(parent context.Context, inv *Invocation) *Outcome {
	out := &Outcome{Result: json.RawMessage("null"), Logs: []LogLine{}}
	if err := warm(); err != nil {
		out.Err = &Error{Kind: KindInternal, Message: "cannot start sandbox: " + firstLine(err.Error())}
		return out
	}

	queued := time.Now()
	release, busy := rt.acquire(parent, inv.Service.ID)
	if busy != nil {
		out.Waited, out.Err = time.Since(queued), busy
		return out
	}
	defer release()
	start := time.Now()
	out.Waited = start.Sub(queued)
	if inv.Before != nil && !inv.Before() {
		out.Stopped = true
		return out
	}

	timeout := inv.Timeout
	if timeout <= 0 {
		timeout = rt.timeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	r := &run{ctx: ctx, inv: inv, name: moduleName(inv.ScriptName), txs: map[string]*openTx{}}
	for _, v := range inv.Secrets {
		r.known.add(v)
	}
	for _, c := range inv.Conns {
		r.hide(c)
	}
	raw, runErr := r.exec(rt)
	r.cleanup()

	out.Logs = append(out.Logs, r.logs...)
	if r.dropped > 0 {
		out.Logs = append(out.Logs, LogLine{Level: "warn", Msg: fmt.Sprintf("… %d more log lines dropped", r.dropped)})
	}
	out.Duration = time.Since(start)
	out.Changed, out.Lost = r.changed, r.lost

	if out.Err = runErr; runErr == nil {
		out.Result, out.Err = r.outcome(raw)
	}
	// Whatever else went wrong is a consequence of these two.
	switch e := out.Err; {
	case e == nil:
	case ctx.Err() != nil && e.Kind != KindLoad && e.Kind != KindUser:
		out.Err = ctxError(parent, timeout)
	case r.refused:
		out.Err = memoryError(rt.memoryLimit)
		out.Err.Frame = e.Frame
	}

	out.redact(r.known)
	return out
}

// acquire waits for a sandbox slot. Waiting has its own bound: it says
// nothing about the hook, whose clock starts afterwards.
func (rt *Runtime) acquire(parent context.Context, service string) (release func(), err *Error) {
	wait := time.NewTimer(rt.slotWait)
	defer wait.Stop()
	take := func(slots chan struct{}, busy string) *Error {
		select {
		case slots <- struct{}{}:
			return nil
		default:
		}
		select {
		case slots <- struct{}{}:
			return nil
		case <-wait.C:
		case <-parent.Done():
			if !errors.Is(parent.Err(), context.DeadlineExceeded) {
				return &Error{Kind: KindCanceled, Message: "cancelled"}
			}
		}
		return &Error{Kind: KindBusy, Message: "the hook did not run: " + busy}
	}

	// The service's own slots come first: its other hooks wait there, and not
	// in the queue all services share.
	own := rt.serviceSlots(service)
	if err := take(own, fmt.Sprintf("%d others of this service were still running", maxServiceSlots)); err != nil {
		return nil, err
	}
	if err := take(rt.sem, fmt.Sprintf("all %d sandbox slots stayed busy", cap(rt.sem))); err != nil {
		<-own
		return nil, err
	}
	return func() { <-rt.sem; <-own }, nil
}

func (rt *Runtime) serviceSlots(service string) chan struct{} {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	slots, ok := rt.services[service]
	if !ok {
		slots = make(chan struct{}, maxServiceSlots)
		rt.services[service] = slots
	}
	return slots
}

// outcome decodes the envelope main() produced.
func (r *run) outcome(raw string) (json.RawMessage, *Error) {
	none := json.RawMessage("null")
	if raw == "" {
		return none, &Error{Kind: KindResult, Message: r.hookName() + " returned a promise that never settles: nothing is left to run that could resolve it"}
	}
	var env struct {
		OK  json.RawMessage `json:"ok"`
		Err *scriptError    `json:"err"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		return none, &Error{Kind: KindResult, Message: "hook result is not valid JSON"}
	}
	if env.Err != nil {
		e := env.Err.toError(r.name, r.inv.Source, 0)
		if e.Name == "InternalError" || e.Name == "RangeError" {
			if strings.Contains(e.Message, "stack overflow") || strings.Contains(e.Message, "Maximum call stack") {
				return none, &Error{Kind: KindCrash, Message: "stack overflow", Frame: e.Frame}
			}
		}
		switch r.inv.Hook {
		case HookOptions, HookFind, HookRegister:
			if e.Kind == KindMissing {
				e.Kind = KindThrow // these run without an account
			}
		}
		return none, e
	}
	if len(env.OK) > maxResultSize {
		return none, &Error{Kind: KindResult, Message: fmt.Sprintf("%s returned %s of JSON; the limit is %s", r.hookName(), fmtBytes(int64(len(env.OK))), fmtBytes(maxResultSize))}
	}
	if len(env.OK) > 0 {
		return env.OK, nil
	}
	return none, nil
}

func (r *run) hookName() string {
	if r.inv.Hook == HookAction {
		return "actions." + r.inv.Action + ".run()"
	}
	return r.inv.Hook + "()"
}

func ctxError(parent context.Context, timeout time.Duration) *Error {
	if parent.Err() != nil && !errors.Is(parent.Err(), context.DeadlineExceeded) {
		return &Error{Kind: KindCanceled, Message: "cancelled"}
	}
	return &Error{Kind: KindTimeout, Message: fmt.Sprintf("timed out after %s", timeout)}
}

func fmtBytes(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%d GiB", n>>30)
	case n >= 1<<20:
		return fmt.Sprintf("%d MiB", n>>20)
	default:
		return fmt.Sprintf("%d KiB", n>>10)
	}
}

var moduleNameRe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// moduleName turns a script file name into a safe ES module specifier.
func moduleName(name string) string {
	name = moduleNameRe.ReplaceAllString(filepath.Base(name), "_")
	name = strings.TrimLeft(name, ".")
	if name == "" || !strings.HasSuffix(name, ".js") && !strings.HasSuffix(name, ".mjs") {
		name += ".js"
	}
	if name == ".js" {
		name = "adapter.js"
	}
	return name
}

// run is the host state of one invocation.
type run struct {
	ctx     context.Context
	inv     *Invocation
	name    string // module name, as it appears in stack traces
	logs    []LogLine
	dropped int
	txs     map[string]*openTx
	txSeq   int
	// secrets are generated values as text, secretBytes the raw ones, so an
	// encoding of them made later is recognised too.
	secrets     []string
	secretBytes [][]byte
	// known has the secrets, the credentials of the connections and what
	// somebody typed into a password field.
	known   redactor
	tracked int // bytes of generated secrets in known
	// changed and lost are for the Outcome.
	changed bool
	lost    string
	refused bool // the sandbox wanted more memory than it may have
}

// hide keeps the credentials of a connection out of the logs. A login makes
// new ones, so this has to happen after each request too.
func (r *run) hide(c connector.Connector) {
	for _, v := range connector.Secrets(c) {
		r.known.add(v)
	}
}

// note remembers what a call did to the app, whatever the script makes of it.
func (r *run) note(effect connector.Effect, lost string) {
	r.changed = r.changed || effect != connector.NoEffect
	if r.lost == "" {
		r.lost = lost
	}
}

type openTx struct {
	conn   string
	tx     connector.Tx
	writes bool // a statement in it changed something
}

// exec builds the VM, runs the hook and returns the JSON envelope produced
// by main(). Every qjs call may panic (that is how the library reports traps
// and a closed module), hence the recover.
func (r *run) exec(rt *Runtime) (result string, rerr *Error) {
	defer func() {
		if p := recover(); p != nil {
			rerr = classifyPanic(r.ctx, p, rt.memoryLimit)
		}
	}()

	code, rerr := rt.compile(r.ctx, r.name, r.inv.Source)
	if rerr != nil {
		return "", rerr
	}
	vm, err := newVM(r.ctx, uint64(rt.memoryLimit))
	if err != nil {
		return "", startError(r.ctx, err)
	}
	defer func() {
		r.refused = vm.memory.refused
		vm.close()
	}()

	vm.SetFunc("__bridgerr_host", r.hostFunc)
	main, err := vm.Eval(preludeName, qjs.Bytecode(boot.prelude))
	if err != nil {
		return "", &Error{Kind: KindInternal, Message: "prelude failed: " + firstLine(err.Error())}
	}
	if _, err := vm.Load(sdkName, qjs.Bytecode(boot.sdk)); err != nil {
		return "", &Error{Kind: KindInternal, Message: "sdk failed: " + firstLine(err.Error())}
	}
	if _, err := vm.Load(r.name, qjs.Bytecode(code)); err != nil {
		return "", loadError(err, r.name, r.inv.Source)
	}

	// The SDK first: it takes its hand-over global away from the adapter.
	entry := "import " + jsString(sdkName) + ";\nimport * as ns from " + jsString(r.name) + ";\nexport default ns;\n"
	ns, err := vm.Eval(entryName, qjs.Code(entry), qjs.TypeModule())
	if err != nil {
		return "", loadError(err, r.name, r.inv.Source)
	}
	take, err := vm.Invoke(main, vm.NewUndefined(), ns)
	if err != nil {
		return "", &Error{Kind: KindInternal, Message: "cannot run the hook: " + firstLine(err.Error())}
	}
	// Evaluating anything drains the job queue: promises the hook returned or
	// left behind run to their end before the outcome is read.
	if _, err := vm.Eval(entryName, qjs.Code("0")); err != nil {
		return "", &Error{Kind: KindInternal, Message: "cannot finish the hook: " + firstLine(err.Error())}
	}
	result, err = vm.take(take)
	if err != nil {
		return "", &Error{Kind: KindInternal, Message: "cannot read the result: " + firstLine(err.Error())}
	}
	return result, nil
}

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// cleanup rolls back transactions the script left open.
func (r *run) cleanup() {
	if len(r.txs) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for id, t := range r.txs {
		_ = t.tx.Rollback(ctx)
		delete(r.txs, id)
	}
}

func (r *run) log(level, msg string) {
	if level != "warn" {
		level = "info"
	}
	if len(r.logs) >= maxLogLines {
		r.dropped++
		return
	}
	msg = strings.ToValidUTF8(msg[:min(len(msg), maxLogLen+longestSecret)], "\uFFFD")
	r.logs = append(r.logs, LogLine{Level: level, Msg: r.known.clean(msg)})
}

// encodeJSON marshals without HTML escaping.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
