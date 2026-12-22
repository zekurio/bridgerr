package engine

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/zekurio/bridgerr/internal/store"
)

// PendingItem is what one hook run produced for the owner of an account. It
// waits until they say that they have it: an answer can get lost, and nothing
// can show these values again.
type PendingItem struct {
	ID        string
	ServiceID string
	Secrets   []Secret
	from      origin
	expires   time.Time
}

const (
	// AwaySecretTTL is for an owner who has not seen the secrets yet, and may
	// not know that there are any.
	AwaySecretTTL = 7 * 24 * time.Hour
	// shownSecretTTL starts when they were handed out. Whoever uses the
	// browser later has no business with them.
	shownSecretTTL = time.Hour
	// maxPending is per person. Somebody who keeps resetting a password must
	// not fill the memory.
	maxPending = 50
)

// origin is the step that produced secrets: an action with what was typed
// into its form, empty for register() and resume().
type origin struct{ action, input string }

func actionOrigin(id string, input map[string]any) origin {
	b, _ := json.Marshal(input)
	return origin{action: id, input: HashOptions(b)} // the form may hold a password
}

// outdates reports whether a new secret takes the place of an older one with
// the same label: a password that was reset twice has one value. The same
// form filled in differently is about something else, like a second device.
func (o origin) outdates(old origin) bool {
	return o.action == "" || o.action != old.action || o.input == old.input
}

// pendingSecrets holds secrets in process memory only, for a limited time.
// They are never written to disk.
type pendingSecrets struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string][]PendingItem
}

// add returns the id that confirm takes, empty when there is nothing to keep.
func (p *pendingSecrets) add(sub, service string, from origin, secrets []Secret) string {
	if len(secrets) == 0 {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gc()
	var items []PendingItem
	for _, it := range p.m[sub] {
		if it.ServiceID == service && from.outdates(it.from) {
			// A new slice: the old one may be on its way to the browser.
			var kept []Secret
			for _, s := range it.Secrets {
				if !slices.ContainsFunc(secrets, func(n Secret) bool { return n.Label == s.Label }) {
					kept = append(kept, s)
				}
			}
			it.Secrets = kept
		}
		if len(it.Secrets) > 0 {
			items = append(items, it)
		}
	}
	it := PendingItem{ID: rand.Text(), ServiceID: service, Secrets: secrets, from: from, expires: p.now().Add(AwaySecretTTL)}
	items = append(items, it)
	p.m[sub] = items[max(0, len(items)-maxPending):]
	return it.ID
}

// keep lets the secrets of register() and resume() wait for their owner. After
// a SCIM push or a sweep it throws them away and returns no id: the owner may
// not know that there is an account.
func (e *Engine) keep(actor Actor, u *store.User, svc *Service, secrets []Secret) (id string) {
	id = e.pending.add(u.Sub, svc.Cfg.ID, origin{}, secrets)
	if actor.Type == ActorSCIM || actor.Type == ActorSystem {
		e.ConfirmSecrets(u.Sub, []string{id}) // the older ones they replaced are outdated all the same
		return ""
	}
	return id
}

// drop forgets the secrets of an account that is gone.
func (p *pendingSecrets) drop(sub, service string) {
	p.remove(sub, func(it PendingItem) bool { return it.ServiceID == service })
}

func (p *pendingSecrets) remove(sub string, which func(PendingItem) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[sub] = slices.DeleteFunc(p.m[sub], which)
	p.gc()
}

// handOut returns the items that which selects, oldest first, and starts their
// last hour.
func (p *pendingSecrets) handOut(sub string, which func(PendingItem) bool) (out []PendingItem) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gc()
	for i, it := range p.m[sub] {
		if which(it) {
			p.m[sub][i].expires = p.now().Add(shownSecretTTL)
			out = append(out, it)
		}
	}
	return out
}

func (p *pendingSecrets) gc() {
	now := p.now()
	for sub, items := range p.m {
		items = slices.DeleteFunc(items, func(it PendingItem) bool { return !it.expires.After(now) })
		if len(items) == 0 {
			delete(p.m, sub)
		} else {
			p.m[sub] = items
		}
	}
}

// PendingSecrets returns the secrets waiting for a user. They keep waiting
// until ConfirmSecrets, but not for long.
func (e *Engine) PendingSecrets(sub string) []PendingItem {
	return e.pending.handOut(sub, func(PendingItem) bool { return true })
}

// SecretsShown is for the caller who puts the Secrets of a Result into an
// answer to their owner.
func (e *Engine) SecretsShown(sub, id string) {
	e.pending.handOut(sub, func(it PendingItem) bool { return it.ID == id })
}

// ConfirmSecrets forgets secrets that their owner has saved. It ignores ids
// it does not know.
func (e *Engine) ConfirmSecrets(sub string, ids []string) {
	e.pending.remove(sub, func(it PendingItem) bool { return slices.Contains(ids, it.ID) })
}

// withheld is for the audit log when a hook returned an account that belongs
// to somebody else. Its secrets may open that account, so nobody gets them.
func withheld(hr *hookResult) string {
	if hr == nil || len(hr.Secrets) == 0 {
		return ""
	}
	return fmt.Sprintf("%d one-time secret(s) withheld: they may be for the account of that person", len(hr.Secrets))
}
