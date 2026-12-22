package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zekurio/bridgerr/internal/store"
)

// ReconcileUser reconciles every service for one user. Errors of individual
// services are recorded on their links and in the audit log; the returned
// error is only for failures to read the user.
func (e *Engine) ReconcileUser(ctx context.Context, actor Actor, sub string, mode Mode) error {
	_, err := e.reconcileUser(ctx, actor, sub, mode)
	return err
}

// CheckUser is ReconcileUser for an admin who wants everything looked at now,
// without waiting times. It returns the services it left alone because nobody
// knows how the last setup there ended: only Sync on that one account may run
// it again.
func (e *Engine) CheckUser(ctx context.Context, actor Actor, sub string) (unfinished []string, err error) {
	return e.reconcileUser(ctx, actor, sub, Mode{Force: true})
}

func (e *Engine) reconcileUser(ctx context.Context, actor Actor, sub string, mode Mode) (unfinished []string, err error) {
	u, err := e.store.GetUser(ctx, sub)
	if err != nil {
		return nil, err
	}
	for _, svc := range e.Services() {
		if ctx.Err() != nil {
			return unfinished, ctx.Err()
		}
		if res := e.reconcileOne(ctx, actor, sub, svc.Cfg.ID, mode); res != nil && res.LeftAlone {
			unfinished = append(unfinished, svc.Cfg.ID)
		}
	}
	e.gcUser(ctx, u)
	return unfinished, nil
}

// reconcileOne is Reconcile for a caller with more to do. Adapter errors are
// on the link and in the audit log already.
func (e *Engine) reconcileOne(ctx context.Context, actor Actor, sub, service string, mode Mode) *Result {
	res, err := e.Reconcile(ctx, actor, sub, service, mode)
	if oe := (*OpError)(nil); err != nil && !errors.As(err, &oe) {
		e.log.Error("reconcile failed", "user", sub, "service", service, "error", err)
	}
	return res
}

// ReconcileUsers reconciles several users, for example everyone affected by a
// group change. It returns those it did not get to before ctx ended.
func (e *Engine) ReconcileUsers(ctx context.Context, actor Actor, subs []string, mode Mode) (left []string) {
	subs = slices.Compact(slices.Sorted(slices.Values(subs)))
	users := make([]*store.User, 0, len(subs))
	for _, sub := range subs {
		u, err := e.store.GetUser(ctx, sub)
		switch {
		case err == nil:
			users = append(users, u)
		case !errors.Is(err, store.ErrNotFound):
			e.log.Error("reconcile failed", "user", sub, "error", err)
			left = append(left, sub)
		}
	}
	for _, missed := range e.bulk(ctx, actor, users, mode, nil) {
		left = append(left, missed...)
	}
	return slices.Compact(slices.Sorted(slices.Values(left)))
}

// metaLastSweep holds when a sweep last got through every user.
const metaLastSweep = "last_sweep_at"

// LastSweep returns when a sweep last got through every user, or nil.
func (e *Engine) LastSweep(ctx context.Context) (*time.Time, error) {
	v, err := e.store.GetMeta(ctx, metaLastSweep)
	if err != nil || v == "" {
		return nil, err
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// cursors remembers, by service, the sub a sweep that ran out of time would
// have looked at next.
type cursors struct {
	mu sync.Mutex
	m  map[string]string
}

func (c *cursors) get(service string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[service]
}

func (c *cursors) set(service, sub string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]string{}
	}
	c.m[service] = sub
}

// ReconcileAll sweeps every known user. It heals transient failures and
// applies policy changes made in YAML (access groups, provision mode).
func (e *Engine) ReconcileAll(ctx context.Context, actor Actor) {
	users, err := e.store.ListUsers(ctx, true)
	if err != nil {
		e.log.Error("sweep: cannot list users", "error", err)
		return
	}
	slices.SortFunc(users, func(a, b *store.User) int { return strings.Compare(a.Sub, b.Sub) })
	missed := e.bulk(ctx, actor, users, Mode{}, &e.sweep)
	// A sweep that was cut short is not one an admin can rely on.
	if len(missed) > 0 {
		for service, subs := range missed {
			e.log.Warn("sweep did not finish; the next one goes on from there", "service", service, "users", len(users), "left", len(subs))
		}
		return
	}
	if err := e.store.SetMeta(ctx, metaLastSweep, e.store.Now().Format(time.RFC3339)); err != nil {
		e.log.Error("cannot record the sweep", "error", err)
	}
}

// bulk reconciles users, sorted by sub, with every service. Each service has
// its own goroutine, so an app that hangs only holds up itself. It returns, by
// service, the subs it did not get to before ctx ended.
//
// With from, a service starts where it stopped last time.
func (e *Engine) bulk(ctx context.Context, actor Actor, users []*store.User, mode Mode, from *cursors) map[string][]string {
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		missed = map[string][]string{}
	)
	for _, svc := range e.Services() {
		id := svc.Cfg.ID
		wg.Go(func() {
			// A sweep and SCIM batches can be under way at once. One at a time
			// per service, or a hanging app would take all sandbox slots.
			defer e.bulkLocks.lock(id)()
			order := e.revocationsFirst(ctx, svc, users, from)
			for i, u := range order {
				if ctx.Err() != nil {
					left := make([]string, 0, len(order)-i)
					for _, u := range order[i:] {
						left = append(left, u.Sub)
					}
					if from != nil {
						from.set(id, left[0])
					}
					mu.Lock()
					missed[id] = left
					mu.Unlock()
					return
				}
				e.reconcileOne(ctx, actor, u.Sub, id, mode)
			}
			if from != nil {
				from.set(id, "")
			}
		})
	}
	wg.Wait()
	for _, u := range users {
		e.gcUser(context.WithoutCancel(ctx), u)
	}
	return missed
}

// revocationsFirst orders users for one service. Whoever should no longer have
// a usable account must not wait behind anybody else.
func (e *Engine) revocationsFirst(ctx context.Context, svc *Service, users []*store.User, from *cursors) []*store.User {
	order := slices.Clone(users)
	if from != nil {
		start, _ := slices.BinarySearchFunc(users, from.get(svc.Cfg.ID), func(u *store.User, sub string) int { return strings.Compare(u.Sub, sub) })
		order = slices.Concat(users[start:], users[:start])
	}
	links, err := e.store.ListLinks(ctx, store.LinkFilter{ServiceID: svc.Cfg.ID})
	if err != nil {
		e.log.Error("cannot put revocations first", "service", svc.Cfg.ID, "error", err)
		return order
	}
	usable := make(map[string]*store.Link, len(links))
	for _, l := range links {
		if l.Linked() && !suspended(l) {
			usable[l.UserSub] = l
		}
	}
	var first, rest []*store.User
	for _, u := range order {
		if l := usable[u.Sub]; l != nil && (l.Held || !Eligible(u, svc)) {
			first = append(first, u)
		} else {
			rest = append(rest, u)
		}
	}
	return append(first, rest...)
}

// gcUser removes the tombstone of a user the IdP deleted once nothing is left
// that still needs the row.
func (e *Engine) gcUser(ctx context.Context, u *store.User) {
	if !u.Deleted() {
		return
	}
	if err := e.store.DeleteTombstone(ctx, u.Sub); err != nil {
		e.log.Error("cannot remove deleted user", "user", u.Sub, "error", err)
	}
}
