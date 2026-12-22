// Package scimtest provides an in-memory scim.Backend for tests.
package scimtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zekurio/bridgerr/internal/scim"
)

// MemoryBackend is a scim.Backend that keeps everything in memory. It
// implements the documented semantics of the interface:
//
//   - a user's ID is its ExternalID (as bridgerr does: the IdP's externalId
//     is the OIDC sub), so CreateUser without ExternalID fails with
//     scim.ErrInvalid; groups get a random ID;
//   - ErrConflict for a duplicate live ExternalID or (case-insensitively)
//     UserName, and for a duplicate group DisplayName;
//   - ErrInvalid for missing required attributes, for unknown member IDs, and
//     for an attempt to change a user's ID or ExternalID through ReplaceUser;
//   - User.Groups is computed from group memberships;
//   - deleting a user removes it from every group;
//   - Created/Updated timestamps are strictly increasing.
//
// It is safe for concurrent use.
type MemoryBackend struct {
	mu     sync.Mutex
	now    func() time.Time
	last   time.Time
	users  map[string]scim.User
	groups map[string]scim.Group
}

var _ scim.Backend = (*MemoryBackend)(nil)

// NewMemoryBackend returns an empty backend using the wall clock.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		now:    time.Now,
		users:  map[string]scim.User{},
		groups: map[string]scim.Group{},
	}
}

// SetClock replaces the time source. Timestamps stay strictly increasing
// even when the clock does not advance.
func (b *MemoryBackend) SetClock(now func() time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.now = now
}

func (b *MemoryBackend) tick() time.Time {
	t := b.now().UTC()
	if !t.After(b.last) {
		t = b.last.Add(time.Microsecond)
	}
	b.last = t
	return t
}

// withGroups returns a copy of u with Groups computed. Callers hold mu.
func (b *MemoryBackend) withGroups(u scim.User) scim.User {
	u.Groups = nil
	for _, g := range b.sortedGroups() {
		if slices.Contains(g.MemberIDs, u.ID) {
			u.Groups = append(u.Groups, scim.GroupRef{ID: g.ID, DisplayName: g.DisplayName})
		}
	}
	return u
}

func (b *MemoryBackend) sortedGroups() []scim.Group {
	out := make([]scim.Group, 0, len(b.groups))
	for _, g := range b.groups {
		out = append(out, g)
	}
	slices.SortFunc(out, func(x, y scim.Group) int {
		if c := x.Created.Compare(y.Created); c != 0 {
			return c
		}
		return strings.Compare(x.ID, y.ID)
	})
	return out
}

func copyGroup(g scim.Group) scim.Group {
	g.MemberIDs = slices.Clone(g.MemberIDs)
	if g.MemberIDs == nil {
		g.MemberIDs = []string{}
	}
	return g
}

// ListUsers returns all users ordered by creation.
func (b *MemoryBackend) ListUsers(context.Context) ([]scim.User, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]scim.User, 0, len(b.users))
	for _, u := range b.users {
		out = append(out, b.withGroups(u))
	}
	slices.SortFunc(out, func(x, y scim.User) int {
		if c := x.Created.Compare(y.Created); c != 0 {
			return c
		}
		return strings.Compare(x.ID, y.ID)
	})
	return out, nil
}

// GetUser returns the user with the given ID.
func (b *MemoryBackend) GetUser(_ context.Context, id string) (scim.User, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	u, ok := b.users[id]
	if !ok {
		return scim.User{}, scim.ErrNotFound
	}
	return b.withGroups(u), nil
}

func (b *MemoryBackend) userConflict(u scim.User, self string) error {
	for id, o := range b.users {
		if id == self {
			continue
		}
		if o.ExternalID == u.ExternalID {
			return fmt.Errorf("%w: externalId %q is taken", scim.ErrConflict, u.ExternalID)
		}
		if strings.EqualFold(o.UserName, u.UserName) {
			return fmt.Errorf("%w: userName %q is taken", scim.ErrConflict, u.UserName)
		}
	}
	return nil
}

// CreateUser stores u with ID = ExternalID.
func (b *MemoryBackend) CreateUser(_ context.Context, u scim.User) (scim.User, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if u.ExternalID == "" {
		return scim.User{}, fmt.Errorf("%w: externalId is required", scim.ErrInvalid)
	}
	if u.UserName == "" {
		return scim.User{}, fmt.Errorf("%w: userName is required", scim.ErrInvalid)
	}
	if err := b.userConflict(u, ""); err != nil {
		return scim.User{}, err
	}
	u.ID = u.ExternalID
	u.Groups = nil
	u.Created = b.tick()
	u.Updated = u.Created
	b.users[u.ID] = u
	return b.withGroups(u), nil
}

// ReplaceUser overwrites the mutable attributes of user id. An empty
// u.ID/u.ExternalID keeps the stored value; a different one is ErrInvalid.
func (b *MemoryBackend) ReplaceUser(_ context.Context, id string, u scim.User) (scim.User, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.users[id]
	if !ok {
		return scim.User{}, scim.ErrNotFound
	}
	if u.ID != "" && u.ID != cur.ID {
		return scim.User{}, fmt.Errorf("%w: id is immutable", scim.ErrInvalid)
	}
	if u.ExternalID != "" && u.ExternalID != cur.ExternalID {
		return scim.User{}, fmt.Errorf("%w: externalId is immutable", scim.ErrInvalid)
	}
	if u.UserName == "" {
		return scim.User{}, fmt.Errorf("%w: userName is required", scim.ErrInvalid)
	}
	u.ID, u.ExternalID = cur.ID, cur.ExternalID
	if err := b.userConflict(u, id); err != nil {
		return scim.User{}, err
	}
	u.Groups = nil
	u.Created = cur.Created
	u.Updated = b.tick()
	b.users[id] = u
	return b.withGroups(u), nil
}

// DeactivateUser sets Active to false.
func (b *MemoryBackend) DeactivateUser(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	u, ok := b.users[id]
	if !ok {
		return scim.ErrNotFound
	}
	if u.Active {
		u.Active, u.Updated = false, b.tick()
		b.users[id] = u
	}
	return nil
}

// DeleteUser removes the user and its group memberships.
func (b *MemoryBackend) DeleteUser(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.users[id]; !ok {
		return scim.ErrNotFound
	}
	delete(b.users, id)
	for gid, g := range b.groups {
		if i := slices.Index(g.MemberIDs, id); i >= 0 {
			g.MemberIDs = slices.Delete(slices.Clone(g.MemberIDs), i, i+1)
			g.Updated = b.tick()
			b.groups[gid] = g
		}
	}
	return nil
}

// ListGroups returns all groups ordered by creation.
func (b *MemoryBackend) ListGroups(context.Context) ([]scim.Group, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	groups := b.sortedGroups()
	for i := range groups {
		groups[i] = copyGroup(groups[i])
	}
	return groups, nil
}

// GetGroup returns the group with the given ID.
func (b *MemoryBackend) GetGroup(_ context.Context, id string) (scim.Group, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	g, ok := b.groups[id]
	if !ok {
		return scim.Group{}, scim.ErrNotFound
	}
	return copyGroup(g), nil
}

// validateGroup checks g and returns its deduplicated member IDs.
func (b *MemoryBackend) validateGroup(g scim.Group, self string) ([]string, error) {
	if g.DisplayName == "" {
		return nil, fmt.Errorf("%w: displayName is required", scim.ErrInvalid)
	}
	for id, o := range b.groups {
		if id != self && strings.EqualFold(o.DisplayName, g.DisplayName) {
			return nil, fmt.Errorf("%w: displayName %q is taken", scim.ErrConflict, g.DisplayName)
		}
	}
	members := []string{}
	for _, m := range g.MemberIDs {
		if _, ok := b.users[m]; !ok {
			return nil, fmt.Errorf("%w: unknown member %q", scim.ErrInvalid, m)
		}
		if !slices.Contains(members, m) {
			members = append(members, m)
		}
	}
	return members, nil
}

// CreateGroup stores g under a new random ID.
func (b *MemoryBackend) CreateGroup(_ context.Context, g scim.Group) (scim.Group, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	members, err := b.validateGroup(g, "")
	if err != nil {
		return scim.Group{}, err
	}
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	g.ID = hex.EncodeToString(raw[:])
	g.MemberIDs = members
	g.Created = b.tick()
	g.Updated = g.Created
	b.groups[g.ID] = g
	return copyGroup(g), nil
}

// ReplaceGroup overwrites DisplayName, ExternalID and the member list.
func (b *MemoryBackend) ReplaceGroup(_ context.Context, id string, g scim.Group) (scim.Group, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.groups[id]
	if !ok {
		return scim.Group{}, scim.ErrNotFound
	}
	if g.ID != "" && g.ID != id {
		return scim.Group{}, fmt.Errorf("%w: id is immutable", scim.ErrInvalid)
	}
	members, err := b.validateGroup(g, id)
	if err != nil {
		return scim.Group{}, err
	}
	g.ID = id
	g.MemberIDs = members
	g.Created = cur.Created
	g.Updated = b.tick()
	b.groups[id] = g
	return copyGroup(g), nil
}

// DeleteGroup removes the group.
func (b *MemoryBackend) DeleteGroup(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.groups[id]; !ok {
		return scim.ErrNotFound
	}
	delete(b.groups, id)
	return nil
}
