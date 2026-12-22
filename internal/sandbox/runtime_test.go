package sandbox

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const trivialAdapter = `export function options(u) { return { name: u.username }; } export function register() { return { externalId: "x" }; }`

// occupy takes every sandbox slot until the returned function is called.
func occupy(rt *Runtime) (release func()) {
	for range cap(rt.sem) {
		rt.sem <- struct{}{}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			for range cap(rt.sem) {
				<-rt.sem
			}
		})
	}
}

func TestWaitingForASlotIsNotHookTime(t *testing.T) {
	rt := newRT()
	exec(t, rt, HookRegister, trivialAdapter, nil) // the first run compiles the engine
	release := occupy(rt)
	defer release()
	time.AfterFunc(400*time.Millisecond, release)
	out := exec(t, rt, HookRegister, trivialAdapter, func(inv *Invocation) { inv.Timeout = 250 * time.Millisecond })
	if out.Err != nil {
		t.Fatalf("the wait was charged to the hook: %v", out.Err)
	}
	if out.Waited < 350*time.Millisecond || out.Duration > 250*time.Millisecond {
		t.Errorf("waited %s, ran %s", out.Waited, out.Duration)
	}
}

func TestWaitingForASlotEnds(t *testing.T) {
	rt := newRT()
	rt.slotWait = 50 * time.Millisecond
	defer occupy(rt)()
	out := exec(t, rt, HookRegister, trivialAdapter, nil)
	if out.Err == nil || out.Err.Kind != KindBusy || !strings.Contains(out.Err.Message, "all 8 sandbox slots stayed busy") {
		t.Fatalf("error = %+v", out.Err)
	}
	if msg := out.Err.UserMessage(); !strings.Contains(msg, "busy") {
		t.Errorf("user message = %q", msg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rt.slotWait = time.Minute
	out = rt.Run(ctx, &Invocation{ScriptName: "a.js", Source: trivialAdapter, Hook: HookRegister})
	if out.Err == nil || out.Err.Kind != KindCanceled {
		t.Errorf("error = %+v", out.Err)
	}
}

// options() is remembered by script, user and settings, and by nothing less.
func TestOptionsAreRemembered(t *testing.T) {
	rt := newRT()
	src := `let n = 0; export function options(u) { return { n: Math.random(), name: u.username, a: u.claims.a ?? null }; } export function register() {}`
	ask := func(mod func(*Invocation)) string {
		out := exec(t, rt, HookOptions, src, mod)
		if out.Err != nil {
			t.Fatal(out.Err)
		}
		return string(out.Result)
	}
	first := ask(nil)
	if again := ask(nil); again != first {
		t.Errorf("ran twice: %s, %s", first, again)
	}
	for name, mod := range map[string]func(*Invocation){
		"username": func(inv *Invocation) { inv.User.Username = "bob" },
		"group":    func(inv *Invocation) { inv.User.Groups = []string{"admins"} },
		"claim":    func(inv *Invocation) { inv.User.Claims = map[string]any{"a": 1} },
		"active":   func(inv *Invocation) { inv.User.Active = false },
		"script":   func(inv *Invocation) { inv.Source += "\n" },
		"setting":  func(inv *Invocation) { inv.Service.Settings = map[string]any{"admins": "ops"} },
	} {
		if ask(mod) == first {
			t.Errorf("a different %s got a remembered result", name)
		}
	}
	// What a caller does with its copy stays with the caller.
	out := exec(t, rt, HookOptions, src, nil)
	out.Result[0] = 'X'
	if ask(nil) != first {
		t.Error("the remembered result was changed through a copy")
	}

	// Failures and logs are not remembered: the next run has to show them.
	for _, body := range []string{`throw new Error("x")`, `console.log("hi"); return {}`} {
		s := `export function options() { ` + body + ` } export function register() {}`
		for range 2 {
			out := exec(t, rt, HookOptions, s, nil)
			if out.Err == nil && len(out.Logs) != 1 || out.Duration == 0 {
				t.Errorf("%s: remembered", body)
			}
		}
	}
	for i := range maxOptions + 10 {
		rt.options.put([32]byte{byte(i), byte(i >> 8), 1}, &Outcome{})
	}
	if n := rt.options.len(); n != maxOptions {
		t.Errorf("%d results kept, want %d", n, maxOptions)
	}
}

func TestConcurrentRuns(t *testing.T) {
	rt := newRT()
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			name := fmt.Sprintf("u%d", i%5)
			hook := []string{HookOptions, HookRegister}[i%2]
			out := exec(t, rt, hook, `export function options(u) { return { v: u.username }; } export function register(ctx) { return { v: ctx.user.username }; }`,
				func(inv *Invocation) { inv.User.Username = name })
			if out.Err != nil || string(out.Result) != `{"v":"`+name+`"}` {
				t.Errorf("%s %s: %s %v", hook, name, out.Result, out.Err)
			}
		})
	}
	wg.Wait()
}

// Every run used to leave about 24 KiB behind in the WebAssembly engine.
func TestRunsLeaveNothingBehind(t *testing.T) {
	rt := newRT()
	heap := func() uint64 {
		for range 3 {
			runtime.GC()
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	run := func(n int) {
		for range n {
			if out := exec(t, rt, HookRegister, trivialAdapter, nil); out.Err != nil {
				t.Fatal(out.Err)
			}
		}
	}
	run(20)
	before := heap()
	const n = 100
	run(n)
	if after := heap(); after > before && (after-before)/n > 3<<10 {
		t.Errorf("%d bytes of heap left per run", (after-before)/n)
	}
}

// Large host replies and payloads must not pile up in the sandbox's memory.
func TestHostCallsFreeTheirMemory(t *testing.T) {
	api := &fakeAPI{status: 200, body: strings.Repeat("x", 512<<10)}
	src := `export function register(ctx) {
		const big = "y".repeat(512 << 10);
		for (let i = 0; i < 24; i++) ctx.conn.api.post("/x", { body: big, expect: 200 });
		return { externalId: "x" };
	}`
	out := exec(t, New(16<<20, 20*time.Second), HookRegister, src, withConns(api))
	if out.Err != nil || api.calls != 24 {
		t.Errorf("%d calls, %v", api.calls, out.Err)
	}
}

func TestOptionsSeeSettings(t *testing.T) {
	src := `import { defineAdapter } from "bridgerr";
export default defineAdapter({
	requires: { settings: { admins: { type: "string" }, quota: { type: "number", default: 5 } } },
	options(user, { settings, ...rest }) {
		return { admin: user.groups.includes(settings.admins), quota: settings.quota, frozen: Object.isFrozen(settings), rest: Object.keys(rest) };
	},
	register() {},
});`
	out := exec(t, newRT(), HookOptions, src, func(inv *Invocation) {
		inv.User.Groups = []string{"ops"}
		inv.Service.Settings = map[string]any{"admins": "ops"}
	})
	if out.Err != nil || string(out.Result) != `{"admin":true,"quota":5,"frozen":true,"rest":[]}` {
		t.Errorf("result %s, error %v", out.Result, out.Err)
	}
}

// An app that hangs holds every slot its service can get. Closing accounts in
// other apps must not wait for that.
func TestHangingServiceLeavesSlotsToOthers(t *testing.T) {
	rt := newRT()
	rt.slotWait = 500 * time.Millisecond
	hook := func(service, body string) *Outcome {
		return rt.Run(t.Context(), &Invocation{
			ScriptName: "a.js", Source: "export function register() { " + body + " }", Hook: HookRegister,
			Service: ServiceData{ID: service}, Timeout: 3 * time.Second,
		})
	}
	hook("fine", "") // compiles what all of them need
	hung := make(chan *Outcome, 3*maxServiceSlots)
	for range cap(hung) {
		go func() { hung <- hook("hangs", "for (;;);") }()
	}
	for deadline := time.Now().Add(5 * time.Second); len(rt.sem) < maxServiceSlots; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d slots in use", len(rt.sem))
		}
	}
	for range 3 {
		if out := hook("fine", ""); out.Err != nil || out.Waited > 250*time.Millisecond {
			t.Errorf("a healthy service waited %s: %v", out.Waited, out.Err)
		}
	}
	kinds := map[string]int{}
	for range cap(hung) {
		out := <-hung
		kinds[out.Err.Kind]++
		if out.Err.Kind == KindBusy && !strings.Contains(out.Err.Message, "the hook did not run: 4 others of this service") {
			t.Errorf("message = %q", out.Err.Message)
		}
	}
	if kinds[KindTimeout] != maxServiceSlots || kinds[KindBusy] != 2*maxServiceSlots {
		t.Errorf("outcomes: %v", kinds)
	}
	if n := len(rt.sem); n != 0 {
		t.Errorf("%d slots are still taken", n)
	}
}
