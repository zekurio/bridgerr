package engine

import (
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/store"
)

// Somebody who signs in over and over must not build a queue that an admin
// has to wait behind. Nothing may get lost by that either.
func TestOneSignInWaitsForAll(t *testing.T) {
	f := newFixture(t, auto, multiScript)
	f.user("u1", "ada", "a@example.com", "users")
	signIn := func() chan error {
		done := make(chan error, 1)
		go func() {
			_, err := f.e.Reconcile(f.ctx, ada, "u1", "demo", Mode{Login: true})
			done <- err
		}()
		return done
	}
	atOnce := func(done chan error) {
		t.Helper()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the sign-in waits")
		}
	}

	unlock := f.e.lock("u1", "demo")
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	first := signIn()
	f.eventually("the first sign-in does not wait", func() bool {
		f.e.locks.mu.Lock()
		defer f.e.locks.mu.Unlock()
		return f.e.locks.m[lockKey("u1", "demo")].queued
	})
	for range 5 {
		atOnce(signIn())
	}
	// The last of them has news, and the first acts on it.
	f.setUser("u1", func(u *store.User) { u.Groups, u.Claims = []string{"users"}, map[string]any{"slow": 600} })
	atOnce(signIn())
	unlock()
	f.eventually("no account", func() bool { return f.accounts() == 1 })

	// The first runs by now with what it read. News from here on needs
	// another run, which waits.
	f.setUser("u1", func(u *store.User) { u.Groups = nil })
	next := signIn()
	select {
	case <-next:
		t.Fatal("the sign-in did not wait for the running one")
	case <-time.After(100 * time.Millisecond):
	}
	atOnce(first)
	atOnce(next)
	if l := f.link("u1"); l == nil || l.Status != store.StatusSuspended {
		t.Fatalf("the last change was lost: %+v", l)
	}
}
