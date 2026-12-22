package engine

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/store"
)

// crowd sets up n accounts whose suspend() hangs, and takes their access away.
func (f *fixture) crowd(n int) {
	f.t.Helper()
	for i := range n {
		sub := fmt.Sprintf("a%02d", i)
		f.user(sub, sub, "x@example.com", "users")
		if _, err := f.e.Activate(f.ctx, Actor{Type: ActorUser}, sub, "demo"); err != nil {
			f.t.Fatal(err)
		}
		f.setUser(sub, func(u *store.User) { u.Groups, u.Claims = nil, map[string]any{"hang": true} })
	}
}

func (f *fixture) sweepFor(d time.Duration) {
	ctx, cancel := context.WithTimeout(f.ctx, d)
	defer cancel()
	f.e.ReconcileAll(ctx, System)
}

func TestSweepGoesOnWhereTheLastOneStopped(t *testing.T) {
	f := newFixture(t, short, multiScript)
	f.crowd(6)
	f.user("zoe", "zoe", "z@example.com", "users")
	if _, err := f.e.Activate(f.ctx, Actor{Type: ActorUser}, "zoe", "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser("zoe", func(u *store.User) { u.Groups = nil })
	// Each sweep has time for about three of the six that hang.
	for range 4 {
		f.sweepFor(800 * time.Millisecond)
		if at, err := f.e.LastSweep(f.ctx); err != nil || at != nil {
			t.Fatalf("a sweep that was cut short counts: %v, %v", at, err)
		}
	}
	if l := f.link("zoe"); l.Status != store.StatusSuspended {
		t.Fatalf("zoe was never reached: %+v", l)
	}
}

func TestRevocationsComeFirst(t *testing.T) {
	f := newFixture(t, auto, multiScript)
	f.user("zoe", "zoe", "z@example.com", "users")
	f.user("yan", "yan", "y@example.com", "users")
	f.e.ReconcileAll(f.ctx, System)
	f.setUser("zoe", func(u *store.User) { u.Groups = nil })
	l := f.link("yan") // an admin's suspend that failed
	l.Held = true
	if err := f.st.PutLink(f.ctx, l); err != nil {
		t.Fatal(err)
	}
	var subs []string
	for i := range 5 {
		sub := fmt.Sprintf("a%d", i)
		f.user(sub, sub, "x@example.com", "users")
		subs = append(subs, sub)
	}
	seen := len(f.audit())
	if left := f.e.ReconcileUsers(f.ctx, SCIM, append(subs, "yan", "zoe", "zoe", "nobody"), Mode{}); len(left) != 0 {
		t.Fatalf("left: %v", left)
	}
	var got []string
	entries := f.audit()
	for _, a := range slices.Backward(entries[:len(entries)-seen]) {
		got = append(got, a.Event+" "+a.UserSub)
	}
	want := []string{"suspend yan", "suspend zoe", "register a0", "register a1", "register a2", "register a3", "register a4"}
	if !slices.Equal(got, want) {
		t.Fatalf("order: %v", got)
	}
}

func TestAHangingAppHoldsUpOnlyItself(t *testing.T) {
	f := newFixture(t, func(sc *config.Service) { sc.Timeout = config.Duration(time.Second) }, multiScript)
	good := *f.cfg.Services[0]
	good.ID = "good"
	f.cfg.Services = append(f.cfg.Services, &good)
	f.e = f.second()
	f.crowd(5)
	f.user("u1", "ada", "a@example.com", "users")
	if _, err := f.e.Activate(f.ctx, ada, "u1", "good"); err != nil {
		t.Fatal(err)
	}
	f.setUser("u1", func(u *store.User) { u.Groups = nil })

	ctx, cancel := context.WithTimeout(f.ctx, 1500*time.Millisecond)
	defer cancel()
	done := make(chan []string, 1)
	go func() {
		done <- f.e.ReconcileUsers(ctx, SCIM, []string{"a00", "a01", "a02", "a03", "a04", "u1"}, Mode{})
	}()
	start := time.Now()
	f.eventually("the healthy app waits", func() bool {
		l, err := f.e.Link(f.ctx, "u1", "good")
		return err == nil && l.Status == store.StatusSuspended
	})
	if took := time.Since(start); took > 900*time.Millisecond {
		t.Errorf("the healthy app waited %v", took)
	}
	if left := <-done; len(left) == 0 || slices.Contains(left, "a00") || !slices.Contains(left, "a04") {
		t.Errorf("left: %v", left)
	}
}
