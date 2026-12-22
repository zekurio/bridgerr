package scim

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Refusal is a request to write a user or group that got a 4xx answer.
type Refusal struct {
	Kind   string // "user" or "group"
	Action string // "create", "update" or "delete"
	// ID and Name are what the client called it. A new user goes by its
	// externalId. Both can be empty or nonsense.
	ID, Name string
	Status   int
	Reason   string
}

// shorten keeps a client from filling the log with one request.
func (r *Refusal) shorten() {
	cut := func(s *string, max int) {
		if len(*s) > max {
			*s = strings.ToValidUTF8((*s)[:max], "") + "…"
		}
	}
	cut(&r.ID, 255)
	cut(&r.Name, 100)
	cut(&r.Reason, 500)
}

// push is a request that writes a user or group.
type push struct {
	Refusal
	// body is nil until it could be read.
	body map[string]any
}

// read notes what the body says about the target of the request.
func (p *push) read(body map[string]any) {
	p.body = body
	key := "displayname"
	if p.Kind == "user" {
		key = "username"
	}
	p.Name, _ = body[key].(string)
	if p.Action == "create" {
		p.ID, _ = body["externalid"].(string)
	}
}

// deactivates reports whether the request, as far as it can be read, says that
// the user is inactive.
func (p *push) deactivates() bool {
	if p.Kind != "user" || p.ID == "" {
		return false
	}
	if ops, ok := p.body["operations"]; ok {
		return patchDeactivates(ops)
	}
	active, ok := boolValue(p.body["active"])
	return ok && !active
}

// patchDeactivates applies one operation after the other to active and skips
// what applyPatch would refuse.
func patchDeactivates(operations any) (off bool) {
	info := &schemaInfo{writable: map[string]bool{"active": true}}
	for _, el := range asList(operations) {
		ops, err := decodePatch(map[string]any{"operations": []any{el}})
		if err != nil {
			continue
		}
		type untouched struct{}
		res := map[string]any{"active": untouched{}}
		if applyPatch(res, ops, info) != nil {
			continue
		}
		v, ok := res["active"]
		if !ok {
			off = false // taken away, so the value from before counts
		} else if active, ok := boolValue(v); ok {
			off = !active
		}
	}
	return off
}

// refuse answers a push that failed. The identity provider may never repeat
// the rest of it correctly, so somebody it says is inactive loses access all
// the same.
func (h *handler) refuse(w http.ResponseWriter, r *http.Request, p *push, err error) {
	he := h.asHTTPError(r.Context(), err)
	if he.status/100 == 4 && p.deactivates() {
		switch done, err := h.deactivate(r, p.ID); {
		case err != nil:
			he = h.asHTTPError(r.Context(), err)
		case done:
			he = &httpError{status: he.status, scimType: he.scimType, detail: he.detail + "; the user is inactive now"}
		}
	}
	if he.status/100 == 4 && h.onRefusal != nil {
		p.Status, p.Reason = he.status, he.detail
		p.shorten()
		if h.refusals.isNew(p.Refusal, h.now()) {
			h.onRefusal(r.Context(), p.Refusal)
		}
	}
	h.writeError(w, he)
}

// deactivate reports whether there is such a user. An If-Match for an older
// version of it asks for all or nothing, so nothing happens then.
func (h *handler) deactivate(r *http.Request, id string) (bool, error) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	cur, err := h.backend.GetUser(r.Context(), id)
	if errors.Is(err, ErrNotFound) || err == nil && checkIfMatch(r, userVersion(cur)) != nil {
		return false, nil
	}
	if err == nil {
		err = h.backend.DeactivateUser(r.Context(), id)
	}
	return err == nil, err
}

const (
	// refusalPeriod is how long the same refusal is no news. An identity
	// provider may repeat a push every minute until somebody steps in.
	refusalPeriod = 24 * time.Hour
	maxRefusals   = 10_000
)

// refusals remembers what was reported, and when.
type refusals struct {
	mu   sync.Mutex
	seen map[target]map[Refusal]time.Time
	n    int
}

type target struct{ kind, id string }

func (s *refusals) isNew(r Refusal, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := target{r.Kind, r.ID}
	if at, ok := s.seen[t][r]; ok && now.Sub(at) < refusalPeriod {
		return false
	}
	if s.seen == nil || s.n >= maxRefusals {
		s.seen, s.n = map[target]map[Refusal]time.Time{}, 0 // rather a longer log than more memory
	}
	if s.seen[t] == nil {
		s.seen[t] = map[Refusal]time.Time{}
	}
	s.seen[t][r] = now
	s.n++
	return true
}

// forget is for a push that worked. If the next one is refused, that is news.
func (s *refusals) forget(kind, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.seen, target{kind, id})
}
