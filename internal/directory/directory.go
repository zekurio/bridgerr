// Package directory is bridgerr's SCIM backend: it stores what the identity
// provider pushes and schedules reconciliation for the users it affects.
package directory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/scim"
	"github.com/zekurio/bridgerr/internal/store"
)

// MetaLastPush is the meta key holding the time of the last SCIM request.
const MetaLastPush = "last_scim_push_at"

// Reconciler is the part of the engine the directory needs.
type Reconciler interface {
	ReconcileUsers(ctx context.Context, actor engine.Actor, subs []string, mode engine.Mode)
	Audit(ctx context.Context, actor engine.Actor, sub, service, event, outcome, message string, dur time.Duration, logs []sandbox.LogLine) int64
}

// Backend implements scim.Backend on top of the store.
//
// A user's SCIM id is the externalId the IdP sends, which for Pocket ID is
// the OIDC sub: the same person arriving over SCIM and over OIDC is one row.
type Backend struct {
	store *store.Store
	rec   Reconciler
	log   *slog.Logger
	queue *Queue

	touchMu   sync.Mutex
	lastTouch time.Time
}

var _ scim.Backend = (*Backend)(nil)

// New creates the backend. Reconciliation runs through queue, which the
// caller owns (and flushes or stops on shutdown).
func New(st *store.Store, rec Reconciler, queue *Queue, log *slog.Logger) *Backend {
	if log == nil {
		log = slog.Default()
	}
	return &Backend{store: st, rec: rec, queue: queue, log: log}
}

// touch records that the IdP talked to us, at most every few seconds.
func (b *Backend) touch(ctx context.Context) {
	b.touchMu.Lock()
	now := time.Now()
	stale := now.Sub(b.lastTouch) > 5*time.Second
	if stale {
		b.lastTouch = now
	}
	b.touchMu.Unlock()
	if stale {
		if err := b.store.SetMeta(ctx, MetaLastPush, now.UTC().Format(time.RFC3339)); err != nil {
			b.log.Warn("cannot record SCIM activity", "error", err)
		}
	}
}

func (b *Backend) audit(ctx context.Context, sub, event, message string) {
	b.rec.Audit(ctx, engine.SCIM, sub, "", event, "ok", message, 0, nil)
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", scim.ErrInvalid, fmt.Sprintf(format, a...))
}

func conflict(format string, a ...any) error {
	return fmt.Errorf("%w: %s", scim.ErrConflict, fmt.Sprintf(format, a...))
}

// checkID validates an identifier that becomes a primary key.
func checkID(what, id string) error {
	if id == "" {
		return invalid("%s is required", what)
	}
	if len(id) > 255 {
		return invalid("%s is longer than 255 bytes", what)
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return invalid("%s contains control characters", what)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

func attrsOf(u *store.User) store.SCIMAttrs {
	if u.SCIM != nil {
		return *u.SCIM
	}
	// Never pushed over SCIM (the user only signed in): describe what we
	// know, so the IdP can adopt the row with a PUT.
	return store.SCIMAttrs{
		UserName: u.Username, DisplayName: u.Name, GivenName: u.GivenName,
		FamilyName: u.FamilyName, Email: u.Email, Active: u.Active,
	}
}

func toSCIMUser(u *store.User, groups []scim.GroupRef) scim.User {
	a := attrsOf(u)
	return scim.User{
		ID: u.Sub, ExternalID: u.Sub,
		UserName: a.UserName, DisplayName: a.DisplayName, GivenName: a.GivenName,
		FamilyName: a.FamilyName, Email: a.Email, Active: a.Active,
		Groups: groups, Created: u.CreatedAt, Updated: u.UpdatedAt,
	}
}

func attrsFrom(in scim.User) store.SCIMAttrs {
	return store.SCIMAttrs{
		UserName: in.UserName, DisplayName: in.DisplayName, GivenName: in.GivenName,
		FamilyName: in.FamilyName, Email: in.Email, Active: in.Active,
	}
}

// apply copies pushed attributes onto the user record.
func apply(u *store.User, a store.SCIMAttrs) {
	u.SCIM = &a
	u.Username = a.UserName
	u.Email = a.Email
	u.GivenName, u.FamilyName = a.GivenName, a.FamilyName
	u.Name = a.DisplayName
	if u.Name == "" {
		u.Name = strings.TrimSpace(a.GivenName + " " + a.FamilyName)
	}
	if u.Name == "" {
		u.Name = a.UserName
	}
	u.Active = a.Active
	u.Source = store.SourceSCIM
}

// memberships maps user subs to the SCIM groups they are in.
func (b *Backend) memberships(ctx context.Context) (map[string][]scim.GroupRef, error) {
	groups, err := b.store.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]scim.GroupRef{}
	for _, g := range groups {
		for _, sub := range g.Members {
			out[sub] = append(out[sub], scim.GroupRef{ID: g.ID, DisplayName: g.DisplayName})
		}
	}
	return out, nil
}

func (b *Backend) userGroups(ctx context.Context, sub string) ([]scim.GroupRef, error) {
	groups, err := b.store.GroupsOfUser(ctx, sub)
	if err != nil {
		return nil, err
	}
	refs := make([]scim.GroupRef, 0, len(groups))
	for _, g := range groups {
		refs = append(refs, scim.GroupRef{ID: g.ID, DisplayName: g.DisplayName})
	}
	return refs, nil
}

// ListUsers returns every live user, including those who so far only
// signed in: the IdP then updates them instead of creating duplicates.
func (b *Backend) ListUsers(ctx context.Context) ([]scim.User, error) {
	b.touch(ctx)
	users, err := b.store.ListUsers(ctx, false)
	if err != nil {
		return nil, err
	}
	member, err := b.memberships(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]scim.User, 0, len(users))
	for _, u := range users {
		out = append(out, toSCIMUser(u, member[u.Sub]))
	}
	return out, nil
}

// GetUser returns one live user.
func (b *Backend) GetUser(ctx context.Context, id string) (scim.User, error) {
	b.touch(ctx)
	u, err := b.store.GetUser(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && u.Deleted()) {
		return scim.User{}, scim.ErrNotFound
	}
	if err != nil {
		return scim.User{}, err
	}
	groups, err := b.userGroups(ctx, id)
	if err != nil {
		return scim.User{}, err
	}
	return toSCIMUser(u, groups), nil
}

func (b *Backend) checkUsername(ctx context.Context, username, sub string) error {
	taken, err := b.store.UsernameTaken(ctx, username, sub)
	if err != nil {
		return err
	}
	if taken {
		// Two live people with one username would map to the same app
		// account. The IdP retries on its next sync, by which time the
		// other user has been renamed or removed.
		return conflict("userName %q belongs to another user", username)
	}
	return nil
}

// CreateUser stores a new user under the IdP's externalId.
func (b *Backend) CreateUser(ctx context.Context, in scim.User) (scim.User, error) {
	b.touch(ctx)
	sub := in.ExternalID
	if err := checkID("externalId", sub); err != nil {
		return scim.User{}, fmt.Errorf("%w (bridgerr keys users by the IdP's immutable user id, the OIDC sub)", err)
	}
	if err := b.checkUsername(ctx, in.UserName, sub); err != nil {
		return scim.User{}, err
	}
	revived := false
	u, _, err := b.store.MutateUser(ctx, sub, func(u *store.User, exists bool) error {
		if exists && !u.Deleted() {
			return conflict("a user with externalId %q already exists", sub)
		}
		revived = exists
		apply(u, attrsFrom(in))
		u.DeletedAt = nil
		return nil
	})
	if err != nil {
		return scim.User{}, err
	}
	msg := "user " + in.UserName
	if revived {
		msg += " (restored)"
	}
	if !in.Active {
		msg += ", inactive"
	}
	b.audit(ctx, sub, "scim.user.create", msg)
	b.queue.Add(sub)
	groups, err := b.userGroups(ctx, sub)
	if err != nil {
		return scim.User{}, err
	}
	return toSCIMUser(u, groups), nil
}

func describeChange(old, new store.SCIMAttrs) string {
	var parts []string
	add := func(name, a, b string) {
		if a != b {
			parts = append(parts, fmt.Sprintf("%s: %q → %q", name, a, b))
		}
	}
	add("userName", old.UserName, new.UserName)
	add("displayName", old.DisplayName, new.DisplayName)
	add("givenName", old.GivenName, new.GivenName)
	add("familyName", old.FamilyName, new.FamilyName)
	add("email", old.Email, new.Email)
	if old.Active != new.Active {
		parts = append(parts, fmt.Sprintf("active: %t → %t", old.Active, new.Active))
	}
	return strings.Join(parts, ", ")
}

// ReplaceUser overwrites a user's attributes.
func (b *Backend) ReplaceUser(ctx context.Context, id string, in scim.User) (scim.User, error) {
	b.touch(ctx)
	if in.ID != id || in.ExternalID != id {
		return scim.User{}, invalid("id and externalId are immutable")
	}
	if err := b.checkUsername(ctx, in.UserName, id); err != nil {
		return scim.User{}, err
	}
	next := attrsFrom(in)
	var change string
	var deactivated bool
	u, _, err := b.store.MutateUser(ctx, id, func(u *store.User, exists bool) error {
		if !exists || u.Deleted() {
			return scim.ErrNotFound
		}
		before, wasActive := attrsOf(u), u.Active
		fresh := u.SCIM == nil
		apply(u, next)
		change = describeChange(before, next)
		if change == "" && fresh {
			change = "now managed over SCIM"
		}
		deactivated = wasActive && !u.Active
		return nil
	})
	if err != nil {
		return scim.User{}, err
	}
	if change != "" {
		b.audit(ctx, id, "scim.user.update", change)
		if deactivated {
			if err := b.store.DeleteSessionsOf(ctx, id); err != nil {
				b.log.Error("cannot end sessions of deactivated user", "user", id, "error", err)
			}
		}
		b.queue.Add(id)
	}
	groups, err := b.userGroups(ctx, id)
	if err != nil {
		return scim.User{}, err
	}
	return toSCIMUser(u, groups), nil
}

// DeleteUser marks the user as removed at the IdP. The row stays as a
// tombstone until reconciliation has revoked or released every link.
func (b *Backend) DeleteUser(ctx context.Context, id string) error {
	b.touch(ctx)
	cur, err := b.store.GetUser(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && cur.Deleted()) {
		return scim.ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := b.store.RemoveUserFromGroups(ctx, id); err != nil {
		return err
	}
	username := cur.Username
	_, _, err = b.store.MutateUser(ctx, id, func(u *store.User, exists bool) error {
		if !exists || u.Deleted() {
			return scim.ErrNotFound
		}
		now := time.Now().UTC()
		u.DeletedAt = &now
		u.SCIM = nil
		u.Source = store.SourceSCIM
		return nil
	})
	if err != nil {
		return err
	}
	if err := b.store.DeleteSessionsOf(ctx, id); err != nil {
		b.log.Error("cannot end sessions of deleted user", "user", id, "error", err)
	}
	b.audit(ctx, id, "scim.user.delete", "user "+username)
	b.queue.Add(id)
	return nil
}

// ---------------------------------------------------------------------------
// groups
// ---------------------------------------------------------------------------

func toSCIMGroup(g *store.Group) scim.Group {
	members := append([]string{}, g.Members...)
	sort.Strings(members)
	return scim.Group{
		ID: g.ID, ExternalID: g.ExternalID, DisplayName: g.DisplayName,
		MemberIDs: members, Created: g.CreatedAt, Updated: g.UpdatedAt,
	}
}

// ListGroups returns every group.
func (b *Backend) ListGroups(ctx context.Context) ([]scim.Group, error) {
	b.touch(ctx)
	groups, err := b.store.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]scim.Group, 0, len(groups))
	for _, g := range groups {
		out = append(out, toSCIMGroup(g))
	}
	return out, nil
}

// GetGroup returns one group.
func (b *Backend) GetGroup(ctx context.Context, id string) (scim.Group, error) {
	b.touch(ctx)
	g, err := b.store.GetGroup(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return scim.Group{}, scim.ErrNotFound
	}
	if err != nil {
		return scim.Group{}, err
	}
	return toSCIMGroup(g), nil
}

func newGroupID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func groupError(err error) error {
	switch {
	case errors.Is(err, store.ErrConflict):
		return conflict("a group with this displayName already exists")
	case errors.Is(err, store.ErrNotFound):
		// The group itself was checked before: this is an unknown member.
		return invalid("%s", strings.TrimPrefix(err.Error(), store.ErrNotFound.Error()+": "))
	}
	return err
}

// CreateGroup stores a new group and its members.
func (b *Backend) CreateGroup(ctx context.Context, in scim.Group) (scim.Group, error) {
	b.touch(ctx)
	id := in.ExternalID
	if id == "" {
		var err error
		if id, err = newGroupID(); err != nil {
			return scim.Group{}, err
		}
	} else if err := checkID("externalId", id); err != nil {
		return scim.Group{}, err
	}
	g := &store.Group{ID: id, ExternalID: in.ExternalID, DisplayName: in.DisplayName, Members: in.MemberIDs}
	changed, err := b.store.CreateGroup(ctx, g)
	if err != nil {
		return scim.Group{}, groupError(err)
	}
	b.audit(ctx, "", "scim.group.create", fmt.Sprintf("group %q with %d member(s)", in.DisplayName, len(in.MemberIDs)))
	b.queue.Add(changed...)
	return b.GetGroup(ctx, id)
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]bool, len(a))
	for _, x := range a {
		seen[x] = true
	}
	for _, x := range b {
		if !seen[x] {
			return false
		}
	}
	return true
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, x := range in {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// ReplaceGroup overwrites a group's name and members.
func (b *Backend) ReplaceGroup(ctx context.Context, id string, in scim.Group) (scim.Group, error) {
	b.touch(ctx)
	if in.ID != id {
		return scim.Group{}, invalid("id is immutable")
	}
	cur, err := b.store.GetGroup(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return scim.Group{}, scim.ErrNotFound
	}
	if err != nil {
		return scim.Group{}, err
	}
	members := dedupe(in.MemberIDs)
	if cur.DisplayName == in.DisplayName && cur.ExternalID == in.ExternalID && sameSet(cur.Members, members) {
		return toSCIMGroup(cur), nil
	}
	g := &store.Group{ID: id, ExternalID: in.ExternalID, DisplayName: in.DisplayName, Members: members}
	changed, err := b.store.ReplaceGroup(ctx, g)
	if err != nil {
		return scim.Group{}, groupError(err)
	}
	msg := fmt.Sprintf("group %q: %d → %d member(s)", in.DisplayName, len(cur.Members), len(members))
	if cur.DisplayName != in.DisplayName {
		msg = fmt.Sprintf("group %q renamed to %q, %d member(s)", cur.DisplayName, in.DisplayName, len(members))
	}
	b.audit(ctx, "", "scim.group.update", msg)
	b.queue.Add(changed...)
	return b.GetGroup(ctx, id)
}

// DeleteGroup removes a group.
func (b *Backend) DeleteGroup(ctx context.Context, id string) error {
	b.touch(ctx)
	cur, err := b.store.GetGroup(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return scim.ErrNotFound
	}
	if err != nil {
		return err
	}
	changed, err := b.store.DeleteGroup(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return scim.ErrNotFound
	}
	if err != nil {
		return err
	}
	b.audit(ctx, "", "scim.group.delete", fmt.Sprintf("group %q", cur.DisplayName))
	b.queue.Add(changed...)
	return nil
}
