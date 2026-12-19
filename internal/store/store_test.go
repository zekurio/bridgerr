package store

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func login(t *testing.T, s *Store, sub string, claimGroups ...string) *User {
	t.Helper()
	u, _, err := s.MutateUser(context.Background(), sub, func(u *User, _ bool) error {
		u.Username, u.Active, u.Source = sub, true, SourceOIDC
		u.ClaimGroups = NormalizeGroups(claimGroups)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func groupsOf(t *testing.T, s *Store, sub string) string {
	t.Helper()
	u, err := s.GetUser(context.Background(), sub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(u.Groups, ",")
}

// TestGroupSource pins down which source decides a user's groups. The IdP's
// OIDC claim and its SCIM pushes may name the same group differently (Pocket
// ID sends the group name in one and the friendly name in the other), so the
// two are never mixed.
func TestGroupSource(t *testing.T) {
	ctx := context.Background()
	s := open(t)

	// Until the IdP pushes a group, login claims decide.
	if u := login(t, s, "alice", "media", "admins"); strings.Join(u.Groups, ",") != "admins,media" {
		t.Fatalf("claims before SCIM: %v", u.Groups)
	}
	login(t, s, "bob", "media")
	if auth, _ := s.SCIMGroupsAuthoritative(ctx); auth {
		t.Fatal("SCIM authoritative before any group was pushed")
	}

	// The first pushed group switches everyone to SCIM memberships, also
	// users who are in no SCIM group at all.
	changed, err := s.CreateGroup(ctx, &Group{ID: "g1", DisplayName: "Media Users", Members: []string{"alice"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(changed, ",") != "alice,bob" {
		t.Fatalf("users affected by the switch: %v", changed)
	}
	if got := groupsOf(t, s, "alice"); got != "Media Users" {
		t.Fatalf("alice after switch: %s", got)
	}
	if got := groupsOf(t, s, "bob"); got != "" {
		t.Fatalf("bob after switch: %s", got)
	}

	// A later login no longer changes the groups; the claim is only kept.
	if u := login(t, s, "alice", "media", "admins", "extra"); strings.Join(u.Groups, ",") != "Media Users" ||
		strings.Join(u.ClaimGroups, ",") != "admins,extra,media" {
		t.Fatalf("login after switch: groups %v, claim %v", u.Groups, u.ClaimGroups)
	}

	// Membership changes report exactly the users whose groups changed.
	changed, err = s.ReplaceGroup(ctx, &Group{ID: "g1", DisplayName: "Media Users", Members: []string{"bob"}})
	if err != nil || strings.Join(changed, ",") != "alice,bob" {
		t.Fatalf("replace: %v %v", changed, err)
	}
	changed, err = s.ReplaceGroup(ctx, &Group{ID: "g1", DisplayName: "Media Users", Members: []string{"bob"}})
	if err != nil || len(changed) != 0 {
		t.Fatalf("no-op replace reported changes: %v %v", changed, err)
	}
	changed, err = s.ReplaceGroup(ctx, &Group{ID: "g1", DisplayName: "Media", Members: []string{"bob"}})
	if err != nil || strings.Join(changed, ",") != "bob" || groupsOf(t, s, "bob") != "Media" {
		t.Fatalf("rename: %v %v", changed, err)
	}

	// Unknown members and duplicate names are refused.
	if _, err := s.ReplaceGroup(ctx, &Group{ID: "g1", DisplayName: "Media", Members: []string{"ghost"}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown member: %v", err)
	}
	if groupsOf(t, s, "bob") != "Media" {
		t.Fatal("a refused update still changed memberships")
	}
	if _, err := s.CreateGroup(ctx, &Group{ID: "g2", DisplayName: "Media"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}

	// Deleting the last group does not fall back to stale login claims.
	changed, err = s.DeleteGroup(ctx, "g1")
	if err != nil || strings.Join(changed, ",") != "bob" {
		t.Fatalf("delete: %v %v", changed, err)
	}
	if got := groupsOf(t, s, "alice"); got != "" {
		t.Fatalf("stale claim groups came back: %s", got)
	}

	// The source can be forced either way.
	s.SetGroupsSource(GroupsOIDC)
	changed, err = s.RecomputeAllGroups(ctx)
	if err != nil || strings.Join(changed, ",") != "alice,bob" || groupsOf(t, s, "alice") != "admins,extra,media" {
		t.Fatalf("forced oidc: %v %v %s", changed, err, groupsOf(t, s, "alice"))
	}
	s.SetGroupsSource(GroupsSCIM)
	if _, err := s.RecomputeAllGroups(ctx); err != nil || groupsOf(t, s, "alice") != "" {
		t.Fatalf("forced scim: %v %s", err, groupsOf(t, s, "alice"))
	}
}

func TestMutateUserAndUsernames(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	login(t, s, "a")

	// fn decides whether a missing user is created.
	if _, _, err := s.MutateUser(ctx, "ghost", func(u *User, exists bool) error {
		if !exists {
			return ErrNotFound
		}
		return nil
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("abort: %v", err)
	}
	if _, err := s.GetUser(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatal("aborted mutation created the user")
	}

	// SCIM attributes survive a later login untouched.
	if _, _, err := s.MutateUser(ctx, "a", func(u *User, _ bool) error {
		u.SCIM = &SCIMAttrs{UserName: "a", DisplayName: "Pushed Name", Active: true}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	u := login(t, s, "a")
	if u.SCIM == nil || u.SCIM.DisplayName != "Pushed Name" {
		t.Fatalf("SCIM attributes after login: %+v", u.SCIM)
	}

	// Usernames are compared case-insensitively among live users only.
	if taken, _ := s.UsernameTaken(ctx, "A", "other"); !taken {
		t.Error("username in use was reported free")
	}
	if taken, _ := s.UsernameTaken(ctx, "a", "a"); taken {
		t.Error("a user's own name was reported taken")
	}
	if _, _, err := s.MutateUser(ctx, "a", func(u *User, _ bool) error {
		now := u.UpdatedAt
		u.DeletedAt = &now
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if taken, _ := s.UsernameTaken(ctx, "a", "other"); taken {
		t.Error("a deleted user's name was reported taken")
	}
}
