package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

	// What SCIM said does not survive the switch for somebody who has never
	// signed in.
	if _, _, err := s.MutateUser(ctx, "carol", func(u *User, _ bool) error { u.Username, u.Active = "carol", true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateGroup(ctx, &Group{ID: "g3", DisplayName: "admins", Members: []string{"carol"}}); err != nil || groupsOf(t, s, "carol") != "admins" {
		t.Fatalf("carol: %v %s", err, groupsOf(t, s, "carol"))
	}
	s.SetGroupsSource(GroupsOIDC)
	if _, err := s.RecomputeAllGroups(ctx); err != nil || groupsOf(t, s, "carol") != "" {
		t.Fatalf("carol has no claim: %v %s", err, groupsOf(t, s, "carol"))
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
	name := func(sub, username string) error {
		_, _, err := s.MutateUser(ctx, sub, func(u *User, _ bool) error { u.Username = username; return nil })
		return err
	}
	if err := name("other", "A"); !errors.Is(err, ErrConflict) {
		t.Errorf("username in use was given away: %v", err)
	}
	if err := name("a", "A"); err != nil {
		t.Errorf("a user's own name was refused: %v", err)
	}
	if _, _, err := s.MutateUser(ctx, "a", func(u *User, _ bool) error {
		now := u.UpdatedAt
		u.DeletedAt = &now
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := name("other", "a"); err != nil {
		t.Errorf("a deleted user's name was refused: %v", err)
	}
}

func TestAccountIsLinkedOnce(t *testing.T) {
	s, ctx := open(t), context.Background()
	for _, sub := range []string{"a", "b"} {
		login(t, s, sub)
	}
	put := func(sub, service, id string) error {
		return s.PutLink(ctx, &Link{UserSub: sub, ServiceID: service, ExternalID: id, Status: StatusActive})
	}
	for _, c := range [][3]string{{"a", "demo", "x"}, {"a", "demo", "x"}, {"b", "wiki", "x"}, {"a", "wiki", ""}, {"b", "demo", ""}} {
		if err := put(c[0], c[1], c[2]); err != nil {
			t.Fatalf("%v: %v", c, err)
		}
	}
	if err := put("b", "demo", "x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second link to one account: %v", err)
	}
	if l, _ := s.GetLink(ctx, "b", "demo"); l.ExternalID != "" {
		t.Fatalf("the refused link was stored: %+v", l)
	}
	// Two links from before the rule existed can still change their state.
	if _, err := s.db.Exec(`UPDATE links SET external_id = 'x' WHERE user_sub = 'b' AND service_id = 'demo'`); err != nil {
		t.Fatal(err)
	}
	if err := put("b", "demo", "x"); err != nil {
		t.Fatalf("an old duplicate cannot be updated: %v", err)
	}
}

func TestMemoryStoresAreSeparate(t *testing.T) {
	a, b := open(t), open(t)
	login(t, a, "ada")
	if _, err := b.GetUser(context.Background(), "ada"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("one in-memory store sees the other's users: %v", err)
	}
}

func TestSessionsExpire(t *testing.T) {
	s, ctx := open(t), context.Background()
	login(t, s, "ada")
	now := time.Now()
	s.SetClock(func() time.Time { return now })
	if err := s.CreateSession(ctx, "h", "ada", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	s.SetClock(func() time.Time { return now.Add(time.Hour - time.Second) })
	if sub, err := s.SessionUser(ctx, "h"); err != nil || sub != "ada" {
		t.Fatalf("a second before the end: %q %v", sub, err)
	}
	s.SetClock(func() time.Time { return now.Add(time.Hour) })
	if _, err := s.SessionUser(ctx, "h"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("at the end: %v", err)
	}
	s.SetClock(nil)
	if _, err := s.SessionUser(ctx, "h"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an expired session came back: %v", err)
	}
}

func TestUsernameBelongsToOnePerson(t *testing.T) {
	s, ctx := open(t), context.Background()
	push := func(sub, name string) error {
		_, _, err := s.MutateUser(ctx, sub, func(u *User, _ bool) error {
			u.Username, u.Active, u.SCIM = name, true, &SCIMAttrs{UserName: name, Active: true}
			return nil
		})
		return err
	}
	// Both sides see a free name before either writes.
	const n = 8
	errs := make(chan error, n)
	for i := range n {
		go func() { errs <- push("sub-"+string(rune('a'+i)), "Zoë") }()
	}
	won := 0
	for range n {
		if err := <-errs; err == nil {
			won++
		} else if !errors.Is(err, ErrConflict) {
			t.Error(err)
		}
	}
	if won != 1 {
		t.Fatalf("%d people have one username", won)
	}
	for _, name := range []string{"ZOË", "zoe\u0308", " zoë"} {
		if err := push("late", name); !errors.Is(err, ErrConflict) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := s.GetUser(ctx, "late"); !errors.Is(err, ErrNotFound) {
		t.Fatal("a refused write left a user behind")
	}
	if err := push("late", "zoe"); err != nil {
		t.Errorf("zoe is another name: %v", err)
	}

	// Two rows from before the rule: what the provider says about them, for
	// example that one is deactivated, must still be stored.
	for _, sub := range []string{"old-1", "old-2"} {
		if err := s.PutUser(ctx, &User{Sub: sub, Username: "Twin", Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	if u, _, err := s.MutateUser(ctx, "old-1", func(u *User, _ bool) error { u.Active = false; return nil }); err != nil || u.Active {
		t.Fatalf("deactivation was refused: %v", err)
	}
	// Coming back from the dead is a new claim to the name.
	now := s.Now()
	if _, _, err := s.MutateUser(ctx, "old-1", func(u *User, _ bool) error { u.DeletedAt = &now; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.MutateUser(ctx, "old-2", func(u *User, _ bool) error { u.SCIM = &SCIMAttrs{}; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.MutateUser(ctx, "old-1", func(u *User, _ bool) error { u.DeletedAt = nil; return nil }); !errors.Is(err, ErrConflict) {
		t.Fatalf("restored next to its twin: %v", err)
	}
}

// A record that only mirrors an old sign-in gives way. Anything that somebody
// else relies on does not.
func TestOnlyAnIdleRecordGivesUpItsUsername(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		tie    func(s *Store) error
		yields bool
	}{
		"nothing": {func(*Store) error { return nil }, true},
		"account": {func(s *Store) error {
			return s.PutLink(ctx, &Link{UserSub: "ada", ServiceID: "demo", ExternalID: "1", Status: StatusActive})
		}, false},
		"hold": {func(s *Store) error {
			return s.PutLink(ctx, &Link{UserSub: "ada", ServiceID: "demo", Status: StatusUnlinked, Held: true})
		}, false},
		"registration": {func(s *Store) error { return s.BeginRegistration(ctx, "ada", "demo") }, false},
		"group": {func(s *Store) error {
			_, err := s.CreateGroup(ctx, &Group{ID: "g", DisplayName: "users", Members: []string{"ada"}})
			return err
		}, false},
		"scim": {func(s *Store) error {
			_, _, err := s.MutateUser(ctx, "ada", func(u *User, _ bool) error { u.SCIM = &SCIMAttrs{UserName: "ada"}; return nil })
			return err
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			login(t, s, "ada")
			if err := c.tie(s); err != nil {
				t.Fatal(err)
			}
			// Even an idle record keeps its name from a variant or a guess.
			for _, u := range []User{{Username: "Ada"}, {Username: "ada\u200b"}, {Username: "ada", GuessedName: true}} {
				if _, _, err := s.MutateUser(ctx, "new", func(n *User, _ bool) error {
					n.Username, n.GuessedName = u.Username, u.GuessedName
					return nil
				}); !errors.Is(err, ErrConflict) {
					t.Fatalf("%q, guessed %v: %v", u.Username, u.GuessedName, err)
				}
			}
			_, _, err := s.MutateUser(ctx, "new", func(u *User, _ bool) error { u.Username = "ada"; return nil })
			_, gone := s.GetUser(ctx, "ada")
			if c.yields && (err != nil || !errors.Is(gone, ErrNotFound)) || !c.yields && (!errors.Is(err, ErrConflict) || gone != nil) {
				t.Fatalf("sign-in: %v, the old record: %v", err, gone)
			}
		})
	}
}

// The row of a deleted user is all that ties them to what is still open.
func TestDeleteTombstone(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	start := s.Now()
	at := start
	s.SetClock(func() time.Time { return at })
	login(t, s, "ada")
	if err := s.BeginRegistration(ctx, "ada", "demo"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.MutateUser(ctx, "ada", func(u *User, _ bool) error { u.DeletedAt = &at; return nil }); err != nil {
		t.Fatal(err)
	}
	remove := func() error {
		t.Helper()
		if err := s.DeleteTombstone(ctx, "ada"); err != nil {
			t.Fatal(err)
		}
		_, err := s.GetUser(ctx, "ada")
		return err
	}
	if err := remove(); err != nil {
		t.Fatalf("the note about an open registration is lost: %v", err)
	}
	if err := s.EndRegistration(ctx, "ada", "demo"); err != nil {
		t.Fatal(err)
	}
	if err := remove(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the row stays: %v", err)
	}

	// For a while it is known when they were deleted.
	deleted := func() (at *time.Time) {
		t.Helper()
		_, _, err := s.MutateUser(ctx, "ada", func(u *User, exists bool) error {
			if exists {
				t.Fatal("the row is back")
			}
			at = u.DeletedAt
			return ErrNotFound
		})
		if !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		return at
	}
	for after, known := range map[time.Duration]bool{0: true, 30 * time.Minute: true} {
		at = start.Add(after)
		if err := s.PruneSessions(ctx); err != nil {
			t.Fatal(err)
		}
		if d := deleted(); known != (d != nil && d.Equal(start)) {
			t.Fatalf("after %v: deleted at %v", after, d)
		}
	}
	at = start.Add(2 * time.Hour)
	if err := s.PruneSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if d := deleted(); d != nil {
		t.Fatalf("still remembered: %v", d)
	}
}

func TestNoSessionForAnInactiveUser(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	login(t, s, "ada")
	if _, _, err := s.MutateUser(ctx, "ada", func(u *User, _ bool) error { u.Active = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, "h", "ada", s.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := s.SessionUser(ctx, "h"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SessionUser: %v", err)
	}
}

// verifiedCases are records from before EmailVerified was stored, all with
// the address a@x.org.
var verifiedCases = []struct {
	name   string
	claims map[string]any
	scim   *SCIMAttrs
	want   bool
}{
	{"claimed", map[string]any{"email": "a@x.org", "email_verified": true}, nil, true},
	{"claimed as text", map[string]any{"email": "a@x.org", "email_verified": "true"}, nil, true},
	{"denied", map[string]any{"email": "a@x.org", "email_verified": false}, nil, false},
	{"no claim", map[string]any{"email": "a@x.org"}, nil, false},
	{"claimed for another", map[string]any{"email": "b@x.org", "email_verified": true}, nil, false},
	{"pushed", nil, &SCIMAttrs{Email: "a@x.org"}, true},
	{"pushed, no claim", map[string]any{"email": "a@x.org"}, &SCIMAttrs{Email: "a@x.org"}, true},
	{"pushed, denied", map[string]any{"email": "a@x.org", "email_verified": false}, &SCIMAttrs{Email: "a@x.org"}, false},
	{"pushed, another denied", map[string]any{"email": "b@x.org", "email_verified": false}, &SCIMAttrs{Email: "a@x.org"}, true},
	{"pushed another", map[string]any{"email": "a@x.org"}, &SCIMAttrs{Email: "b@x.org"}, false},
}

// Who comes last must not matter: a provider that sends both would switch
// EmailVerified back and forth, and with it what a script derives from it.
func TestVerifiedEmail(t *testing.T) {
	for _, tt := range verifiedCases {
		u := &User{}
		push := func() {
			if tt.scim != nil {
				u.EmailVerified, u.Email = u.VerifiedByPush(tt.scim.Email), tt.scim.Email
			}
		}
		signIn := func() {
			if email, _ := tt.claims["email"].(string); email != "" {
				u.EmailVerified, u.Email, u.Claims = u.VerifiedByClaims(email, tt.claims), email, tt.claims
			}
		}
		push()
		for range 3 {
			signIn()
			if u.Email == "a@x.org" && tt.claims != nil && u.EmailVerified != tt.want {
				t.Errorf("%s: after a sign-in: %v", tt.name, u.EmailVerified)
			}
			push()
			if u.Email == "a@x.org" && u.EmailVerified != tt.want {
				t.Errorf("%s: after a push: %v", tt.name, u.EmailVerified)
			}
		}
	}
	if (&User{}).VerifiedByPush("") {
		t.Error("no address, but verified")
	}
}

// A database written by the first release has to open, with everything in it.
func TestUpgradeFromTheFirstSchema(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	login(t, s, "u1")
	if err := s.PutLink(ctx, &Link{UserSub: "u1", ServiceID: "demo", ExternalID: "7", Status: StatusError, ErrorKind: "revoke", LastError: "user deleted, but delete() failed: boom"}); err != nil {
		t.Fatal(err)
	}
	addAudit(t, s, AuditEntry{UserSub: "u1", ServiceID: "demo", ActorType: "admin", Event: "suspend", Outcome: "ok"})
	for _, tt := range verifiedCases {
		if err := s.PutUser(ctx, &User{Sub: tt.name, Username: tt.name, Email: "a@x.org", Claims: tt.claims, SCIM: tt.scim}); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`ALTER TABLE links DROP COLUMN revoked_at`, `ALTER TABLE links DROP COLUMN resume_due`, `ALTER TABLE users DROP COLUMN email_verified`,
		`ALTER TABLE links DROP COLUMN user_error`, `ALTER TABLE audit_log DROP COLUMN cause`, `PRAGMA user_version = 1`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	for range 2 { // the second time there is nothing left to upgrade
		if s, err = Open(path); err != nil {
			t.Fatal(err)
		}
		l, err := s.GetLink(ctx, "u1", "demo")
		if err != nil || l.ExternalID != "7" || l.ErrorKind != "delete" || l.UserError != "" || l.ResumeDue || l.RevokedAt != nil {
			t.Fatalf("link: %+v, %v", l, err)
		}
		for _, tt := range verifiedCases {
			if u, err := s.GetUser(ctx, tt.name); err != nil || u.EmailVerified != tt.want {
				t.Errorf("%s: email verified = %v, want %v (%v)", tt.name, u.EmailVerified, tt.want, err)
			}
		}
		if h, err := s.AccountHistory(ctx, "u1", "demo", 5); err != nil || len(h) != 1 || h[0].Cause != "admin" {
			t.Fatalf("history: %+v, %v", h, err)
		}
		for _, words := range []string{"Ask Juno.", ""} {
			l.UserError = words
			if err := s.PutLink(ctx, l); err != nil {
				t.Fatal(err)
			}
			if got, err := s.GetLink(ctx, "u1", "demo"); err != nil || got.UserError != words {
				t.Fatalf("stored %q: %+v, %v", words, got, err)
			}
		}
		s.Close()
	}
}
