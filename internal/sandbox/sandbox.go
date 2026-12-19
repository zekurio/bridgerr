// Package sandbox runs adapter scripts. Every invocation gets a fresh
// QuickJS-NG instance compiled to WebAssembly and executed by wazero:
//
//   - no filesystem (the WASI root is mounted on a path that cannot exist),
//     no environment variables, no sockets;
//   - a hard wall-clock deadline (the module is torn down when the context
//     expires, even inside a tight loop);
//   - a hard memory ceiling (the linear memory allocator refuses to grow past
//     the limit, which QuickJS reports as "out of memory");
//   - exactly one host import, a JSON-in/JSON-out dispatcher that only
//     reaches the connections bound to the service being run.
package sandbox

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fastschema/qjs"
	"github.com/tetratelabs/wazero/experimental"

	"github.com/zekurio/bridgerr/internal/connector"
)

//go:embed prelude.js
var prelude string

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
	HookAction   = "action"
)

// Limits on what a script may log.
const (
	maxLogLines = 200
	maxLogLen   = 2000
	maxOpenTx   = 4
)

// noFS is mounted as the WASI root. Nothing can exist below a character
// device, so every filesystem call inside the sandbox traps.
var noFS = filepath.Join(os.DevNull, "bridgerr-sandbox")

// UserData is `ctx.user`.
type UserData struct {
	Sub      string         `json:"sub"`
	Username string         `json:"username"`
	Email    string         `json:"email"`
	Name     string         `json:"name"`
	Groups   []string       `json:"groups"`
	Active   bool           `json:"active"`
	Claims   map[string]any `json:"claims"`
}

// LinkData is `ctx.link`.
type LinkData struct {
	ExternalID string         `json:"externalId"`
	State      map[string]any `json:"state"`
	Status     string         `json:"status"`
}

// ServiceData is `ctx.service`.
type ServiceData struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	URL      string         `json:"url"`
	Settings map[string]any `json:"settings"`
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
	// Conns maps the name a script sees to the connector behind it.
	Conns map[string]connector.Connector
	// Keys maps the name a script sees (`ctx.keys.<name>`) to key material.
	// The script gets an opaque handle; the bytes never enter the sandbox.
	Keys map[string][]byte
	// Timeout overrides the runtime default when positive.
	Timeout time.Duration
}

// LogLine is one captured log message.
type LogLine struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

// Error kinds.
const (
	KindThrow    = "throw"    // the adapter threw
	KindUser     = "user"     // the adapter threw a UserError
	KindTimeout  = "timeout"  // deadline exceeded
	KindCanceled = "canceled" // caller went away
	KindMemory   = "memory"   // memory limit hit
	KindCrash    = "crash"    // the VM trapped (stack overflow, forbidden syscall)
	KindLoad     = "load"     // syntax error or failure while importing
	KindResult   = "result"   // the hook returned something unusable
	KindInternal = "internal" // bridgerr bug or resource exhaustion
)

// Error is a failed hook run.
type Error struct {
	Kind    string
	Name    string
	Message string
	Stack   string
	// Code is set for database errors (SQLSTATE / SQLite code) that the
	// adapter let escape.
	Code string
}

func (e *Error) Error() string {
	switch e.Kind {
	case KindThrow, KindUser:
		if e.Name != "" && e.Name != "Error" {
			return e.Name + ": " + e.Message
		}
		return e.Message
	}
	return e.Message
}

// Detail returns the message with the stack trace, for the audit log.
func (e *Error) Detail() string {
	msg := e.Error()
	if st := strings.TrimSpace(e.Stack); st != "" {
		msg += "\n" + st
	}
	return msg
}

// UserMessage returns the text an end user may see: the adapter's own words
// for a UserError, a generic sentence otherwise.
func (e *Error) UserMessage() string {
	switch e.Kind {
	case KindUser:
		return e.Message
	case KindTimeout:
		return "The operation timed out."
	default:
		return "The operation failed."
	}
}

// Outcome is the result of a run. Err is nil on success.
type Outcome struct {
	// Result is the JSON the hook returned ("null" when it returned nothing).
	Result   json.RawMessage
	Logs     []LogLine
	Duration time.Duration
	Err      *Error
	// redact holds values that must never reach a log.
	redact []string
}

// Redact removes every tracked secret from s.
func (o *Outcome) Redact(s string) string {
	for _, v := range o.redact {
		s = strings.ReplaceAll(s, v, "[redacted]")
	}
	return s
}

// AddSecrets registers additional values to scrub from logs and messages
// and re-applies redaction to what was captured.
func (o *Outcome) AddSecrets(values ...string) {
	for _, v := range values {
		if len(v) >= minRedactLen {
			o.redact = append(o.redact, v)
		}
	}
	sort.Slice(o.redact, func(i, j int) bool { return len(o.redact[i]) > len(o.redact[j]) })
	for i := range o.Logs {
		o.Logs[i].Msg = o.Redact(o.Logs[i].Msg)
	}
	if o.Err != nil {
		o.Err.Message = o.Redact(o.Err.Message)
		o.Err.Stack = o.Redact(o.Err.Stack)
	}
}

// minRedactLen keeps short random values (e.g. randomHex(1)) from turning
// logs into confetti.
const minRedactLen = 6

// Runtime runs invocations with fixed resource limits.
type Runtime struct {
	memoryLimit int64
	timeout     time.Duration
	sem         chan struct{}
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
	return &Runtime{memoryLimit: memoryLimit, timeout: timeout, sem: make(chan struct{}, 8)}
}

// Timeout returns the default hook timeout.
func (rt *Runtime) Timeout() time.Duration { return rt.timeout }

var warmOnce sync.Once

// warm compiles the QuickJS WebAssembly module once per process. The
// library caches the result, so later sandboxes start in milliseconds. The
// compilation itself takes a few hundred milliseconds, and seconds on a
// small machine, so it happens here and not inside a hook's deadline.
func warm() {
	warmOnce.Do(func() {
		defer func() { _ = recover() }()
		vm, err := qjs.New(vmOptions(context.Background()))
		if err == nil {
			vm.Close()
		}
	})
}

// vmOptions are the options of every sandbox, the warm-up included. The
// library builds its process-wide runtime configuration from the first call
// it sees, so all calls must agree. CloseOnContextDone matters most: without
// it no deadline could stop a script.
func vmOptions(ctx context.Context) qjs.Option {
	return qjs.Option{
		Context:            ctx,
		CloseOnContextDone: true,
		CWD:                noFS,
		Stdout:             io.Discard,
		Stderr:             io.Discard,
	}
}

// Run executes one hook and always returns an Outcome.
func (rt *Runtime) Run(parent context.Context, inv *Invocation) *Outcome {
	warm()
	start := time.Now()
	out := &Outcome{Result: json.RawMessage("null"), Logs: []LogLine{}}

	timeout := inv.Timeout
	if timeout <= 0 {
		timeout = rt.timeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	select {
	case rt.sem <- struct{}{}:
		defer func() { <-rt.sem }()
	case <-ctx.Done():
		out.Err = ctxError(parent, timeout)
		out.Duration = time.Since(start)
		return out
	}

	r := &run{ctx: ctx, inv: inv, txs: map[string]*openTx{}}
	raw, runErr := r.exec(uint64(rt.memoryLimit))
	r.cleanup()

	out.Logs = r.logs
	if r.dropped > 0 {
		out.Logs = append(out.Logs, LogLine{Level: "warn", Msg: fmt.Sprintf("… %d more log lines dropped", r.dropped)})
	}
	out.Duration = time.Since(start)

	switch {
	case runErr != nil:
		// A deadline is the root cause of whatever else went wrong.
		if ctx.Err() != nil && runErr.Kind != KindLoad {
			runErr = ctxError(parent, timeout)
		}
		out.Err = runErr
	default:
		var env struct {
			OK  json.RawMessage `json:"ok"`
			Err *struct {
				Name    string `json:"name"`
				Message string `json:"message"`
				Stack   string `json:"stack"`
				User    bool   `json:"user"`
				Code    string `json:"code"`
			} `json:"err"`
		}
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			out.Err = &Error{Kind: KindResult, Message: "hook result is not valid JSON"}
			break
		}
		if env.Err != nil {
			e := &Error{Kind: KindThrow, Name: env.Err.Name, Message: env.Err.Message, Stack: env.Err.Stack, Code: env.Err.Code}
			switch {
			case env.Err.User:
				e.Kind = KindUser
			case ctx.Err() != nil:
				e = ctxError(parent, timeout)
			case env.Err.Name == "InternalError" && strings.Contains(env.Err.Message, "out of memory"):
				e.Kind = KindMemory
				e.Message = fmt.Sprintf("memory limit exceeded (%s)", fmtBytes(rt.memoryLimit))
			case env.Err.Name == "InternalError" && strings.Contains(env.Err.Message, "stack overflow"):
				e.Kind = KindCrash
				e.Message = "stack overflow"
			}
			out.Err = e
			break
		}
		if len(env.OK) > 0 {
			out.Result = env.OK
		}
	}

	// Scrub everything the host generated in this run, plus whatever the
	// hook itself declared secret.
	secrets := append([]string(nil), r.secrets...)
	secrets = append(secrets, declaredSecrets(out.Result)...)
	out.AddSecrets(secrets...)
	return out
}

func ctxError(parent context.Context, timeout time.Duration) *Error {
	if parent.Err() != nil && !errors.Is(parent.Err(), context.DeadlineExceeded) {
		return &Error{Kind: KindCanceled, Message: "cancelled"}
	}
	return &Error{Kind: KindTimeout, Message: fmt.Sprintf("timed out after %s", timeout)}
}

// declaredSecrets extracts `secrets[].value` from a hook result.
func declaredSecrets(result json.RawMessage) []string {
	var r struct {
		Secrets []struct {
			Value any `json:"value"`
		} `json:"secrets"`
	}
	if json.Unmarshal(result, &r) != nil {
		return nil
	}
	var out []string
	for _, s := range r.Secrets {
		if v, ok := s.Value.(string); ok && v != "" {
			out = append(out, v)
		}
	}
	return out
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
	logs    []LogLine
	dropped int
	txs     map[string]*openTx
	txSeq   int
	secrets []string
}

type openTx struct {
	conn string
	tx   connector.Tx
}

// exec builds the VM, runs the hook and returns the JSON envelope produced
// by the prelude. Every qjs call may panic (that is how the library reports
// traps and a closed module), hence the recover.
func (r *run) exec(memoryLimit uint64) (result string, rerr *Error) {
	defer func() {
		if p := recover(); p != nil {
			rerr = r.classifyPanic(p, memoryLimit)
		}
	}()

	wctx := experimental.WithMemoryAllocator(r.ctx, cappedAllocator{limit: memoryLimit})
	vm, err := qjs.New(vmOptions(wctx))
	if err != nil {
		if r.ctx.Err() != nil {
			return "", &Error{Kind: KindTimeout, Message: "timed out before the sandbox started"}
		}
		return "", &Error{Kind: KindInternal, Message: "cannot start sandbox: " + firstLine(err.Error())}
	}
	defer func() {
		// Closing a module that was torn down by the deadline panics.
		defer func() { _ = recover() }()
		vm.Close()
	}()

	c := vm.Context()
	c.SetFunc("__bridgerr_host", r.hostFunc)

	if v, err := c.Eval("bridgerr:prelude", qjs.Code(prelude)); err != nil {
		return "", &Error{Kind: KindInternal, Message: "prelude failed: " + firstLine(err.Error())}
	} else if v != nil {
		v.Free()
	}

	name := moduleName(r.inv.ScriptName)
	if _, err := c.Load(name, qjs.Code(r.inv.Source)); err != nil {
		return "", loadError(err)
	}

	spec, _ := json.Marshal(name)
	entry := "import * as ns from " + string(spec) + ";\nexport default await globalThis.__bridgerr_main(ns);\n"
	v, err := c.Eval("bridgerr:entry", qjs.Code(entry), qjs.TypeModule())
	if err != nil {
		return "", loadError(err)
	}
	defer v.Free()
	if !v.IsString() {
		return "", &Error{Kind: KindResult, Message: "hook produced no result"}
	}
	return v.String(), nil
}

// loadError describes a failure to parse or initialise the script module.
func loadError(err error) *Error {
	msg := strings.TrimSpace(err.Error())
	first, rest, _ := strings.Cut(msg, "\n")
	name := ""
	if i := strings.Index(first, ": "); i > 0 && !strings.ContainsAny(first[:i], " \t") {
		name = first[:i]
		first = first[i+2:]
	}
	if strings.Contains(msg, "could not load module") || strings.Contains(msg, "fd_prestat") {
		first = "scripts are single-file ES modules: importing other files is not possible in the sandbox (" + first + ")"
	}
	return &Error{Kind: KindLoad, Name: name, Message: first, Stack: strings.TrimSpace(rest)}
}

func (r *run) classifyPanic(p any, memoryLimit uint64) *Error {
	msg := fmt.Sprint(p)
	switch {
	case r.ctx.Err() != nil || strings.Contains(msg, "context deadline exceeded") || strings.Contains(msg, "context canceled"):
		return &Error{Kind: KindTimeout, Message: "timed out"}
	case strings.Contains(msg, "fd_prestat") || strings.Contains(msg, "not a directory"):
		return &Error{Kind: KindCrash, Message: "the script tried to use the filesystem or import another file, which the sandbox does not allow"}
	case strings.Contains(msg, "out of memory"):
		return &Error{Kind: KindMemory, Message: fmt.Sprintf("memory limit exceeded (%s)", fmtBytes(int64(memoryLimit)))}
	case strings.Contains(msg, "out of bounds memory access") || strings.Contains(msg, "unreachable") || strings.Contains(msg, "stack overflow"):
		return &Error{Kind: KindCrash, Message: "the script crashed the sandbox (most likely unbounded recursion or memory exhaustion)"}
	case strings.Contains(msg, "exit_code") || strings.Contains(msg, "module closed"):
		return &Error{Kind: KindCrash, Message: "the script terminated the sandbox"}
	}
	return &Error{Kind: KindInternal, Message: "sandbox failure: " + firstLine(msg)}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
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
	msg = strings.ToValidUTF8(msg, "\uFFFD")
	if len(msg) > maxLogLen {
		msg = msg[:maxLogLen] + "… (truncated)"
	}
	r.logs = append(r.logs, LogLine{Level: level, Msg: msg})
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

// ---------------------------------------------------------------------------
// memory ceiling
// ---------------------------------------------------------------------------

// cappedAllocator backs the sandbox's linear memory with a Go slice that
// refuses to grow beyond limit. wazero then fails memory.grow, malloc
// returns NULL and QuickJS raises "out of memory".
type cappedAllocator struct{ limit uint64 }

func (a cappedAllocator) Allocate(capacity, _ uint64) experimental.LinearMemory {
	if capacity > a.limit {
		capacity = a.limit
	}
	return &cappedMemory{limit: a.limit, buf: make([]byte, 0, capacity)}
}

type cappedMemory struct {
	limit uint64
	buf   []byte
}

func (m *cappedMemory) Reallocate(size uint64) []byte {
	if size > m.limit {
		return nil
	}
	if size <= uint64(cap(m.buf)) {
		m.buf = m.buf[:size]
		return m.buf
	}
	// Grow geometrically to keep repeated memory.grow calls cheap, but never
	// reserve more than the limit.
	next := uint64(cap(m.buf)) * 2
	if next < size {
		next = size
	}
	if next > m.limit {
		next = m.limit
	}
	nb := make([]byte, size, next)
	copy(nb, m.buf)
	m.buf = nb
	return m.buf
}

func (m *cappedMemory) Free() { m.buf = nil }
