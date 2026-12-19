package scimtest

import (
	"errors"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/scim"
)

func TestMemoryBackend(t *testing.T) {
	ctx := t.Context()
	b := NewMemoryBackend()
	fixed := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	b.SetClock(func() time.Time { return fixed })

	if _, err := b.CreateUser(ctx, scim.User{UserName: "a"}); !errors.Is(err, scim.ErrInvalid) {
		t.Errorf("create without externalId: %v", err)
	}
	if _, err := b.CreateUser(ctx, scim.User{ExternalID: "x"}); !errors.Is(err, scim.ErrInvalid) {
		t.Errorf("create without userName: %v", err)
	}
	a, err := b.CreateUser(ctx, scim.User{ID: "ignored", ExternalID: "sub-a", UserName: "Alice", Active: true,
		Groups: []scim.GroupRef{{ID: "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != "sub-a" || len(a.Groups) != 0 || a.Created.IsZero() || !a.Updated.Equal(a.Created) {
		t.Errorf("created = %+v", a)
	}
	if _, err := b.CreateUser(ctx, scim.User{ExternalID: "sub-a", UserName: "other"}); !errors.Is(err, scim.ErrConflict) {
		t.Errorf("duplicate externalId: %v", err)
	}
	if _, err := b.CreateUser(ctx, scim.User{ExternalID: "sub-x", UserName: "ALICE"}); !errors.Is(err, scim.ErrConflict) {
		t.Errorf("duplicate userName: %v", err)
	}
	bob, _ := b.CreateUser(ctx, scim.User{ExternalID: "sub-b", UserName: "bob"})
	if !bob.Created.After(a.Created) {
		t.Errorf("timestamps not increasing with a frozen clock: %v %v", a.Created, bob.Created)
	}

	// Replace.
	if _, err := b.ReplaceUser(ctx, "nope", scim.User{UserName: "x"}); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("replace unknown: %v", err)
	}
	if _, err := b.ReplaceUser(ctx, "sub-a", scim.User{ExternalID: "changed", UserName: "a"}); !errors.Is(err, scim.ErrInvalid) {
		t.Errorf("externalId change: %v", err)
	}
	if _, err := b.ReplaceUser(ctx, "sub-a", scim.User{ID: "changed", UserName: "a"}); !errors.Is(err, scim.ErrInvalid) {
		t.Errorf("id change: %v", err)
	}
	if _, err := b.ReplaceUser(ctx, "sub-a", scim.User{UserName: "BOB"}); !errors.Is(err, scim.ErrConflict) {
		t.Errorf("userName conflict: %v", err)
	}
	a2, err := b.ReplaceUser(ctx, "sub-a", scim.User{UserName: "alice2", Email: "a@x"})
	if err != nil {
		t.Fatal(err)
	}
	if a2.ExternalID != "sub-a" || a2.Active || a2.Email != "a@x" || !a2.Created.Equal(a.Created) || !a2.Updated.After(a.Updated) {
		t.Errorf("replaced = %+v", a2)
	}

	// Groups.
	if _, err := b.CreateGroup(ctx, scim.Group{DisplayName: "G", MemberIDs: []string{"ghost"}}); !errors.Is(err, scim.ErrInvalid) {
		t.Errorf("unknown member: %v", err)
	}
	if _, err := b.CreateGroup(ctx, scim.Group{}); !errors.Is(err, scim.ErrInvalid) {
		t.Errorf("no displayName: %v", err)
	}
	g, err := b.CreateGroup(ctx, scim.Group{DisplayName: "Admins", ExternalID: "e", MemberIDs: []string{"sub-a", "sub-b", "sub-a"}})
	if err != nil {
		t.Fatal(err)
	}
	if g.ID == "" || len(g.MemberIDs) != 2 {
		t.Errorf("group = %+v", g)
	}
	if _, err := b.CreateGroup(ctx, scim.Group{DisplayName: "admins"}); !errors.Is(err, scim.ErrConflict) {
		t.Errorf("duplicate group: %v", err)
	}
	u, _ := b.GetUser(ctx, "sub-a")
	if len(u.Groups) != 1 || u.Groups[0] != (scim.GroupRef{ID: g.ID, DisplayName: "Admins"}) {
		t.Errorf("groups = %+v", u.Groups)
	}
	// Returned slices are copies.
	g.MemberIDs[0] = "mutated"
	if g2, _ := b.GetGroup(ctx, g.ID); g2.MemberIDs[0] != "sub-a" {
		t.Error("GetGroup shares memory with the caller")
	}

	if err := b.DeleteUser(ctx, "sub-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetUser(ctx, "sub-a"); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("deleted user: %v", err)
	}
	if g2, _ := b.GetGroup(ctx, g.ID); len(g2.MemberIDs) != 1 || g2.MemberIDs[0] != "sub-b" {
		t.Errorf("members after delete = %v", g2.MemberIDs)
	}
	if err := b.DeleteUser(ctx, "sub-a"); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("double delete: %v", err)
	}
	// A deleted user's externalId can be provisioned again.
	if _, err := b.CreateUser(ctx, scim.User{ExternalID: "sub-a", UserName: "alice"}); err != nil {
		t.Errorf("re-create: %v", err)
	}

	g3, err := b.ReplaceGroup(ctx, g.ID, scim.Group{DisplayName: "Renamed", ExternalID: "e2"})
	if err != nil || g3.DisplayName != "Renamed" || g3.ExternalID != "e2" || g3.MemberIDs == nil || len(g3.MemberIDs) != 0 {
		t.Errorf("replace group = %+v, %v", g3, err)
	}
	if err := b.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetGroup(ctx, g.ID); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("deleted group: %v", err)
	}
	users, _ := b.ListUsers(ctx)
	if len(users) != 2 || users[0].ID != "sub-b" {
		t.Errorf("users = %+v", users)
	}
}
