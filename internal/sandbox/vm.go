package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"unsafe"

	"github.com/fastschema/qjs"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/experimental"
	"github.com/tetratelabs/wazero/sys"
)

// The JavaScript half of the sandbox. The files share one function scope, in
// this order; main.js ends by returning the entry point.
//
//go:embed js/*.js
var jsFiles embed.FS

var preludeFiles = []string{"globals", "encoding", "host", "crypto", "sql", "http", "main"}

func preludeSource() string {
	var b strings.Builder
	b.WriteString("(function () {\n\"use strict\";\n")
	for _, name := range preludeFiles {
		src, err := jsFiles.ReadFile("js/" + name + ".js")
		if err != nil {
			panic(err) // embedded at build time
		}
		b.Write(src)
	}
	b.WriteString("\n})()")
	return b.String()
}

// Module names inside the VM. An adapter's own file name always ends in .js.
const (
	preludeName = "bridgerr:prelude"
	sdkName     = "bridgerr"
	entryName   = "bridgerr:entry"
)

// noFS is mounted as the WASI root. Nothing can exist below a character
// device, so every filesystem call inside the sandbox traps.
var noFS = filepath.Join(os.DevNull, "bridgerr-sandbox")

// boot holds what every sandbox starts from, as QuickJS bytecode: parsing the
// prelude takes longer than everything else a trivial hook does.
var boot struct {
	once    sync.Once
	prelude []byte
	sdk     []byte
	err     error
}

// warm compiles the QuickJS WebAssembly module and the prelude once per
// process. That takes a few hundred milliseconds, and seconds on a small
// machine, so it happens here and not inside a hook's deadline.
func warm() error {
	boot.once.Do(func() {
		defer func() {
			if p := recover(); p != nil {
				boot.err = fmt.Errorf("%v", p)
			}
		}()
		vm, err := newVM(context.Background(), 64<<20)
		if err != nil {
			boot.err = err
			return
		}
		defer vm.close()
		if boot.prelude, boot.err = vm.Compile(preludeName, qjs.Code(preludeSource())); boot.err != nil {
			return
		}
		sdk, err := jsFiles.ReadFile("js/sdk.js")
		if err != nil {
			panic(err) // embedded at build time
		}
		boot.sdk, boot.err = vm.Compile(sdkName, qjs.Code(string(sdk)), qjs.TypeModule())
	})
	return boot.err
}

// vm is one QuickJS instance. It serves a single run and is thrown away.
type vm struct {
	*qjs.Context
	rt     *qjs.Runtime
	memory *cappedAllocator
}

func newVM(ctx context.Context, memoryLimit uint64) (*vm, error) {
	memory := &cappedAllocator{limit: memoryLimit}
	ctx = experimental.WithMemoryAllocator(ctx, memory)
	// The library builds its process-wide configuration from the first call
	// it sees, so every call must agree. CloseOnContextDone matters most:
	// without it no deadline could stop a script.
	rt, err := qjs.New(qjs.Option{
		Context:            ctx,
		CloseOnContextDone: true,
		CWD:                noFS,
		Stdout:             io.Discard,
		Stderr:             io.Discard,
	})
	if err != nil {
		return nil, err
	}
	v := &vm{Context: rt.Context(), rt: rt, memory: memory}
	if err := v.lockDown(); err != nil {
		v.close()
		return nil, err
	}
	return v, nil
}

// field reads an unexported field of the library. Its API offers no way to do
// what the callers need; each fails in a test when a new version of the library
// renames the field.
func field[T any](of reflect.Value, name string) (*T, bool) {
	for of.Kind() == reflect.Pointer || of.Kind() == reflect.Interface {
		of = of.Elem()
	}
	if of.Kind() != reflect.Struct {
		return nil, false
	}
	f := of.FieldByName(name)
	if !f.IsValid() || !f.CanAddr() || f.Type() != reflect.TypeFor[T]() {
		return nil, false
	}
	return (*T)(unsafe.Pointer(f.UnsafeAddr())), true
}

// close releases the instance. The library closes only the QuickJS module and
// leaves two host modules per instance registered in the process-wide engine,
// about 24 KiB of heap each time plus their machine code. Closing the wazero
// runtime they live in frees all of it, and the VM's memory needs no tidying
// first because nothing will read it again.
func (v *vm) close() {
	defer func() { _ = recover() }()
	if wrt, ok := field[wazero.Runtime](reflect.ValueOf(v.rt), "wrt"); ok {
		_ = (*wrt).Close(context.Background())
		return
	}
	v.rt.Close()
}

// lockDown takes away what the engine brings along and a hook must not have. It
// runs before any script and reaches into two libraries, so it fails instead of
// doing nothing when a new version of one of them looks different.
func (v *vm) lockDown() error {
	module, ok := field[api.Module](reflect.ValueOf(v.rt), "module")
	if !ok || !hideModules((*module).Memory()) || !forbidSleep(*module) {
		return errors.New("this version of the JavaScript engine cannot be locked down")
	}
	return nil
}

// hideModules makes QuickJS's own modules impossible to import. bjson.read()
// loads bytecode, which QuickJS trusts: a damaged one corrupts its memory. The
// prelude deletes the globals, but import() would still find the modules, and a
// script can compute the name. The engine finds a module by comparing names in
// its table of strings, so the names go.
func hideModules(memory api.Memory) bool {
	all, ok := memory.Read(0, memory.Size())
	for _, name := range []string{"qjs:std", "qjs:os", "qjs:bjson"} {
		at := bytes.Index(all, []byte(name))
		ok = ok && at >= 0
		for at >= 0 {
			clear(all[at : at+len(name)])
			at = bytes.Index(all, []byte(name))
		}
	}
	return ok
}

const sleepMessage = "sandbox: the script tried to sleep"

// forbidSleep replaces the clock call behind every way to wait. wazero
// implements it as an uninterruptible time.Sleep on the host: a hook that got
// hold of os.sleep() would keep its slot for as long as it likes, whatever its
// deadline.
func forbidSleep(module api.Module) bool {
	instance := reflect.ValueOf(module)
	for instance.Kind() == reflect.Pointer {
		instance = instance.Elem()
	}
	system := instance.FieldByName("Sys")
	if !system.IsValid() {
		return false
	}
	sleep, ok := field[sys.Nanosleep](system, "nanosleep")
	if ok {
		*sleep = func(int64) { panic(sleepMessage) }
	}
	return ok
}

// text reads a string value. The library's Value.String leaks a copy of the
// string in the sandbox's memory each time.
func text(v *qjs.Value) string {
	c := v.Context()
	packed := c.Call("QJS_ToCString", c.Raw(), v.Raw())
	if packed.Raw() == 0 {
		return ""
	}
	defer c.FreeHandle(packed.Raw())
	word := binary.LittleEndian.Uint64(c.MemRead(uint32(packed.Raw()), 8))
	at, size := uint32(word>>32), uint64(uint32(word))
	defer c.Call("JS_FreeCString", c.Raw(), uint64(at))
	if size == 0 {
		return ""
	}
	return string(c.MemRead(at, size))
}

// take calls the function main() returned; "" means the hook has no outcome.
func (v *vm) take(fn *qjs.Value) (string, error) {
	res, err := v.Invoke(fn, v.NewUndefined())
	if err != nil {
		return "", err
	}
	if !res.IsString() {
		return "", nil
	}
	return text(res), nil
}

// compile parses a script into bytecode, once per version of the script. A
// throwaway instance does the work: it runs no code of the script, so what
// comes out is QuickJS's own output and safe to load later.
func (rt *Runtime) compile(ctx context.Context, name, source string) (code []byte, rerr *Error) {
	key := sha256.Sum256([]byte(name + "\x00" + source))
	if code, ok := rt.scripts.get(key); ok {
		return code, nil
	}
	defer func() {
		if p := recover(); p != nil {
			rerr = classifyPanic(ctx, p, rt.memoryLimit)
			if rerr.Message == filesystemMessage {
				rerr = importError(name, source)
			}
		}
	}()
	if i := strings.IndexByte(source, 0); i >= 0 {
		// QuickJS would stop reading here and silently ignore the rest.
		return nil, &Error{Kind: KindLoad, Message: fmt.Sprintf("the script contains a NUL character on line %d", strings.Count(source[:i], "\n")+1)}
	}
	if source == "" {
		source = "\n" // the library treats an empty source as a missing one
	}
	vm, err := newVM(ctx, uint64(rt.memoryLimit))
	if err != nil {
		return nil, startError(ctx, err)
	}
	defer vm.close()
	if _, err := vm.Load(sdkName, qjs.Bytecode(boot.sdk)); err != nil {
		return nil, startError(ctx, err)
	}
	code, err = vm.Compile(name, qjs.Code(source), qjs.TypeModule())
	if err != nil {
		return nil, loadError(err, name, source)
	}
	rt.scripts.put(key, code)
	return code, nil
}

func startError(ctx context.Context, err error) *Error {
	if ctx.Err() != nil {
		return &Error{Kind: KindTimeout, Message: "timed out before the sandbox started"}
	}
	return &Error{Kind: KindInternal, Message: "cannot start sandbox: " + firstLine(err.Error())}
}

// filesystemMessage describes a trap caused by touching the filesystem, which
// is also how an import that does not resolve ends.
const filesystemMessage = "the script tried to use the filesystem or import another file, which the sandbox does not allow"

func classifyPanic(ctx context.Context, p any, memoryLimit int64) *Error {
	msg := fmt.Sprint(p)
	switch {
	case strings.Contains(msg, sleepMessage):
		return &Error{Kind: KindCrash, Message: "the script tried to wait: a hook has no event loop, and sleeping would hold a sandbox slot"}
	case ctx.Err() != nil || strings.Contains(msg, "context deadline exceeded") || strings.Contains(msg, "context canceled"):
		return &Error{Kind: KindTimeout, Message: "timed out"}
	case strings.Contains(msg, "fd_prestat") || strings.Contains(msg, "not a directory"):
		return &Error{Kind: KindCrash, Message: filesystemMessage}
	case strings.Contains(msg, "out of memory"):
		return memoryError(memoryLimit)
	case strings.Contains(msg, "out of bounds memory access") || strings.Contains(msg, "unreachable") || strings.Contains(msg, "stack overflow"):
		return &Error{Kind: KindCrash, Message: "the script crashed the sandbox (most likely unbounded recursion or memory exhaustion)"}
	case strings.Contains(msg, "exit_code") || strings.Contains(msg, "module closed"):
		return &Error{Kind: KindCrash, Message: "the script terminated the sandbox"}
	}
	return &Error{Kind: KindInternal, Message: "sandbox failure: " + firstLine(msg)}
}

func memoryError(limit int64) *Error {
	return &Error{Kind: KindMemory, Message: fmt.Sprintf("memory limit exceeded (%s)", fmtBytes(limit))}
}

// ---------------------------------------------------------------------------
// memory ceiling
// ---------------------------------------------------------------------------

// cappedAllocator backs the sandbox's linear memory with a Go slice that
// refuses to grow beyond limit. wazero then fails memory.grow, malloc
// returns NULL and QuickJS raises "out of memory".
type cappedAllocator struct {
	limit uint64
	// refused reports that a script wanted more. What it gets to see of that
	// varies, and it can hide it.
	refused bool
}

func (a *cappedAllocator) Allocate(capacity, _ uint64) experimental.LinearMemory {
	return &cappedMemory{cappedAllocator: a, buf: make([]byte, 0, min(capacity, a.limit))}
}

type cappedMemory struct {
	*cappedAllocator
	buf []byte
}

func (m *cappedMemory) Reallocate(size uint64) []byte {
	if size > m.limit {
		m.refused = true
		return nil
	}
	if size <= uint64(cap(m.buf)) {
		m.buf = m.buf[:size]
		return m.buf
	}
	// Grow geometrically to keep repeated memory.grow calls cheap, but never
	// reserve more than the limit.
	next := min(max(uint64(cap(m.buf))*2, size), m.limit)
	nb := make([]byte, size, next)
	copy(nb, m.buf)
	m.buf = nb
	return m.buf
}

func (m *cappedMemory) Free() { m.buf = nil }
