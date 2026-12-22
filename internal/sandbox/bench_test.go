package sandbox

import (
	"context"
	"strconv"
	"testing"
	"time"
)

const benchAdapter = `
	export function options(user) { return { username: user.username.toLowerCase(), email: user.email }; }
	export function register(ctx) { return { externalId: ctx.options.username }; }`

func benchInvocation(hook string) *Invocation {
	return &Invocation{
		ScriptName: "bench.js", Source: benchAdapter, Hook: hook,
		User: UserData{Sub: "u1", Username: "Ada", Email: "ada@example.com", Name: "Ada", Groups: []string{"users"}, Active: true},
	}
}

// BenchmarkOptions is the cost the pure options(user) hook adds to every
// reconcile step: one per user and service in a sweep. The result is
// remembered, so this measures every sweep after the first.
func BenchmarkOptions(b *testing.B) {
	rt := New(32<<20, 5*time.Second)
	inv := benchInvocation(HookOptions)
	rt.Run(context.Background(), inv) // compile the engine outside the timer
	for b.Loop() {
		if out := rt.Run(context.Background(), inv); out.Err != nil {
			b.Fatal(out.Err)
		}
	}
}

// BenchmarkOptionsNewUser is the first time: a user the cache does not know.
func BenchmarkOptionsNewUser(b *testing.B) {
	rt := New(32<<20, 5*time.Second)
	inv := benchInvocation(HookOptions)
	rt.Run(context.Background(), inv)
	n := 0
	for b.Loop() {
		n++
		inv.User.Sub = strconv.Itoa(n)
		if out := rt.Run(context.Background(), inv); out.Err != nil {
			b.Fatal(out.Err)
		}
	}
}

// BenchmarkRegister is a full boot plus a trivial hook. It is never cached.
func BenchmarkRegister(b *testing.B) {
	rt := New(32<<20, 5*time.Second)
	inv := benchInvocation(HookRegister)
	rt.Run(context.Background(), inv)
	for b.Loop() {
		if out := rt.Run(context.Background(), inv); out.Err != nil {
			b.Fatal(out.Err)
		}
	}
}
