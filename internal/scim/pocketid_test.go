package scim_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/scim"
	"github.com/zekurio/bridgerr/internal/scim/scimtest"
)

// This file replays Pocket ID's SCIM client against the handler. The client
// below is a faithful, trimmed transcription of
// github.com/pocket-id/pocket-id backend/internal/scimsync/service.go and
// dto.go (main @ 442c6bf, v3.2.0): same DTOs, same listing loop, same
// "up to date" comparisons, same request sequence and accepted statuses.
// See docs/scim-and-groups.md.

type pidResourceData struct {
	ID         string   `json:"id,omitempty"`
	ExternalID string   `json:"externalId,omitempty"`
	Schemas    []string `json:"schemas"`
	Meta       *pidMeta `json:"meta,omitempty"`
}

type pidMeta struct {
	Location     string    `json:"location,omitempty"`
	ResourceType string    `json:"resourceType,omitempty"`
	Created      time.Time `json:"created"`
	LastModified time.Time `json:"lastModified,omitempty"`
	Version      string    `json:"version,omitempty"`
}

type pidScimUser struct {
	pidResourceData
	UserName string         `json:"userName"`
	Name     *pidName       `json:"name,omitempty"`
	Display  string         `json:"displayName,omitempty"`
	Active   bool           `json:"active"`
	Emails   []pidScimEmail `json:"emails,omitempty"`
}

type pidName struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type pidScimEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type pidScimGroup struct {
	pidResourceData
	Display string           `json:"displayName"`
	Members []pidGroupMember `json:"members"`
}

type pidGroupMember struct {
	Value string `json:"value"`
}

type pidList[T any] struct {
	Resources    []T `json:"Resources"`
	TotalResults int `json:"totalResults"`
	StartIndex   int `json:"startIndex"`
	ItemsPerPage int `json:"itemsPerPage"`
}

// Pocket ID's local model (the parts the sync reads).
type pidUser struct {
	ID, Username, FirstName, LastName, DisplayName string
	Email                                          *string
	Disabled                                       bool
}

type pidGroup struct {
	ID, FriendlyName string
	Members          []string // Pocket ID user IDs
}

type pocketIDClient struct {
	t        *testing.T
	endpoint string
	token    string
	log      []string
}

type pidStats struct{ usersCreated, usersUpdated, usersDeleted, groupsCreated, groupsUpdated, groupsDeleted int }

func (c *pocketIDClient) request(method, path string, payload any, query map[string]string) (*http.Response, error) {
	u, err := url.Parse(c.endpoint)
	if err != nil {
		return nil, err
	}
	u = u.JoinPath(path)
	q := u.Query()
	for k, v := range query {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/scim+json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	c.log = append(c.log, method+" "+path)
	return http.DefaultClient.Do(req)
}

func ensureStatus(resp *http.Response, allowed ...int) error {
	if slices.Contains(allowed, resp.StatusCode) {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	return fmt.Errorf("scim request failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

func pidListAll[T any](c *pocketIDClient, path string) (pidList[T], error) {
	var result pidList[T]
	startIndex := 1
	for {
		resp, err := c.request(http.MethodGet, path, nil, map[string]string{
			"startIndex": strconv.Itoa(startIndex), "count": "1000",
		})
		if err != nil {
			return result, err
		}
		var page pidList[T]
		err = ensureStatus(resp, http.StatusOK)
		if err == nil {
			err = json.NewDecoder(resp.Body).Decode(&page)
		}
		resp.Body.Close()
		if err != nil {
			return result, err
		}
		if startIndex == 1 {
			result.TotalResults = page.TotalResults
		}
		if len(page.Resources) > 1000 {
			return result, fmt.Errorf("SCIM provider returned %d resources on a page of 1000", len(page.Resources))
		}
		result.Resources = append(result.Resources, page.Resources...)
		if len(result.Resources) >= result.TotalResults || len(page.Resources) == 0 {
			break
		}
		startIndex += len(page.Resources)
	}
	return result, nil
}

func pidUserByExternalID(id string, list []pidScimUser) *pidScimUser {
	for i := range list {
		if list[i].ExternalID == id {
			return &list[i]
		}
	}
	return nil
}

func pidGroupByExternalID(id string, list []pidScimGroup) *pidScimGroup {
	for i := range list {
		if list[i].ExternalID == id {
			return &list[i]
		}
	}
	return nil
}

func pidUserUpToDate(remote, payload pidScimUser) bool {
	var rn, pn pidName
	if remote.Name != nil {
		rn = *remote.Name
	}
	if payload.Name != nil {
		pn = *payload.Name
	}
	return remote.UserName == payload.UserName && rn == pn && remote.Display == payload.Display &&
		remote.Active == payload.Active &&
		slices.EqualFunc(remote.Emails, payload.Emails, func(a, b pidScimEmail) bool {
			return a.Value == b.Value && a.Primary == b.Primary
		})
}

func sortedValues(members []pidGroupMember) []string {
	out := make([]string, len(members))
	for i, m := range members {
		out[i] = m.Value
	}
	slices.Sort(out)
	return out
}

func pidGroupUpToDate(remote, payload pidScimGroup) bool {
	return remote.Display == payload.Display && remote.Members != nil &&
		slices.Equal(sortedValues(remote.Members), sortedValues(payload.Members))
}

// sync is SyncServiceProvider: list users and groups, sync users, delete
// stale users, sync groups, delete stale groups.
func (c *pocketIDClient) sync(users []pidUser, groups []pidGroup) (pidStats, error) {
	var st pidStats
	c.log = nil
	userList, err := pidListAll[pidScimUser](c, "/Users")
	if err != nil {
		return st, err
	}
	groupList, err := pidListAll[pidScimGroup](c, "/Groups")
	if err != nil {
		return st, err
	}
	var errs []error

	for _, u := range users {
		existing := pidUserByExternalID(u.ID, userList.Resources)
		payload := pidScimUser{
			pidResourceData: pidResourceData{Schemas: []string{scim.SchemaUser}, ExternalID: u.ID},
			UserName:        u.Username,
			Name:            &pidName{GivenName: u.FirstName, FamilyName: u.LastName},
			Display:         u.DisplayName,
			Active:          !u.Disabled,
		}
		if u.Email != nil {
			payload.Emails = []pidScimEmail{{Value: *u.Email, Type: "work", Primary: true}}
		}
		if !payload.Active && existing != nil {
			payload.UserName, payload.Name, payload.Display, payload.Emails =
				existing.UserName, existing.Name, existing.Display, existing.Emails
		}
		if existing != nil {
			if pidUserUpToDate(*existing, payload) {
				continue
			}
			resp, err := c.request(http.MethodPut, "/Users/"+url.PathEscape(existing.ID), payload, nil)
			if err == nil {
				err = ensureStatus(resp, http.StatusOK, http.StatusCreated)
				resp.Body.Close()
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			st.usersUpdated++
			continue
		}
		resp, err := c.request(http.MethodPost, "/Users", payload, nil)
		if err == nil {
			if err = ensureStatus(resp, http.StatusOK, http.StatusCreated); err == nil {
				var created pidScimUser
				if err = json.NewDecoder(resp.Body).Decode(&created); err == nil {
					userList.Resources = append(userList.Resources, created)
				}
			}
			resp.Body.Close()
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		st.usersCreated++
	}
	local := map[string]bool{}
	for _, u := range users {
		local[u.ID] = true
	}
	for _, r := range userList.Resources {
		if !local[r.ExternalID] {
			if err := c.delete("/Users/" + url.PathEscape(r.ID)); err != nil {
				errs = append(errs, err)
			} else {
				st.usersDeleted++
			}
		}
	}

	for _, g := range groups {
		existing := pidGroupByExternalID(g.ID, groupList.Resources)
		members := make([]pidGroupMember, 0, len(g.Members))
		for _, uid := range g.Members {
			if r := pidUserByExternalID(uid, userList.Resources); r != nil {
				members = append(members, pidGroupMember{Value: r.ID})
			}
		}
		payload := pidScimGroup{
			pidResourceData: pidResourceData{Schemas: []string{scim.SchemaGroup}, ExternalID: g.ID},
			Display:         g.FriendlyName,
			Members:         members,
		}
		method, path := http.MethodPost, "/Groups"
		if existing != nil {
			if pidGroupUpToDate(*existing, payload) {
				continue
			}
			method, path = http.MethodPut, "/Groups/"+url.PathEscape(existing.ID)
		}
		resp, err := c.request(method, path, payload, nil)
		if err == nil {
			err = ensureStatus(resp, http.StatusOK, http.StatusCreated)
			resp.Body.Close()
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if existing != nil {
			st.groupsUpdated++
		} else {
			st.groupsCreated++
		}
	}
	localGroups := map[string]bool{}
	for _, g := range groups {
		localGroups[g.ID] = true
	}
	for _, r := range groupList.Resources {
		if !localGroups[r.ExternalID] {
			if err := c.delete("/Groups/" + url.PathEscape(r.ID)); err != nil {
				errs = append(errs, err)
			} else {
				st.groupsDeleted++
			}
		}
	}
	return st, errors.Join(errs...)
}

func (c *pocketIDClient) delete(path string) error {
	resp, err := c.request(http.MethodDelete, path, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return ensureStatus(resp, http.StatusOK, http.StatusNoContent)
}

func ptr(s string) *string { return &s }

func TestPocketIDSyncReplay(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	h, err := scim.NewHandler(backend, scim.Options{Token: testToken, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", h))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	// Pocket ID stores the endpoint as configured, often with a trailing slash.
	c := &pocketIDClient{t: t, endpoint: srv.URL + "/scim/v2/", token: testToken}

	// Pocket ID user IDs are UUIDs; they are the OIDC sub and the externalId.
	const (
		alice = "8a2c1f4e-0d6b-4c1e-9a57-1f0e5b7d2c01"
		bob   = "1b7e3d9a-5c2f-4e8b-a6d1-3c9f0e2b4a02"
		carol = "c4d5e6f7-a8b9-4c0d-8e1f-2a3b4c5d6e03"
		dave  = "d0d0d0d0-1111-4222-8333-444455556666"
	)
	users := []pidUser{
		{ID: alice, Username: "alice", FirstName: "Alice", LastName: "Liddell", DisplayName: "Alice Liddell", Email: ptr("alice@example.com")},
		{ID: bob, Username: "Bob", DisplayName: "Bob", Email: ptr("bob@example.com")}, // no first/last name
		{ID: carol, Username: "carol", FirstName: "Carol"},                            // no email
	}
	groups := []pidGroup{
		{ID: "g-admins", FriendlyName: "Admins", Members: []string{alice, bob}},
		{ID: "g-staff", FriendlyName: "Staff"}, // empty group
		{ID: "g-devs", FriendlyName: "Developers", Members: []string{carol}},
	}

	step := func(name string, wantStats pidStats, wantWrites []string) {
		t.Helper()
		st, err := c.sync(users, groups)
		if err != nil {
			t.Fatalf("%s: sync failed: %v", name, err)
		}
		if st != wantStats {
			t.Errorf("%s: stats = %+v, want %+v", name, st, wantStats)
		}
		var writes []string
		for _, r := range c.log {
			if !strings.HasPrefix(r, "GET ") {
				writes = append(writes, r)
			}
		}
		if !slices.Equal(writes, wantWrites) {
			t.Errorf("%s: writes = %q, want %q", name, writes, wantWrites)
		}
		// Every sync lists users and groups first.
		if len(c.log) < 2 || c.log[0] != "GET /Users" || c.log[1] != "GET /Groups" {
			t.Errorf("%s: requests = %q", name, c.log)
		}
		// A second sync right after must find everything up to date.
		if st, err := c.sync(users, groups); err != nil || st != (pidStats{}) || len(c.log) != 2 {
			t.Errorf("%s: follow-up sync not a no-op: stats=%+v err=%v requests=%q", name, st, err, c.log)
		}
	}
	groupID := func(externalID string) string {
		t.Helper()
		gs, _ := backend.ListGroups(t.Context())
		for _, g := range gs {
			if g.ExternalID == externalID {
				return g.ID
			}
		}
		t.Fatalf("group %s not provisioned", externalID)
		return ""
	}
	members := func(externalID string) []string {
		t.Helper()
		g, err := backend.GetGroup(t.Context(), groupID(externalID))
		if err != nil {
			t.Fatal(err)
		}
		m := slices.Clone(g.MemberIDs)
		slices.Sort(m)
		return m
	}
	user := func(id string) scim.User {
		t.Helper()
		u, err := backend.GetUser(t.Context(), id)
		if err != nil {
			t.Fatalf("user %s: %v", id, err)
		}
		return u
	}

	// 1. Initial full sync.
	step("initial sync", pidStats{usersCreated: 3, groupsCreated: 3},
		[]string{"POST /Users", "POST /Users", "POST /Users", "POST /Groups", "POST /Groups", "POST /Groups"})
	if u := user(alice); u.ExternalID != alice || u.UserName != "alice" || u.GivenName != "Alice" ||
		u.FamilyName != "Liddell" || u.DisplayName != "Alice Liddell" || u.Email != "alice@example.com" || !u.Active {
		t.Errorf("alice = %+v", u)
	}
	if u := user(carol); u.Email != "" || u.GivenName != "Carol" {
		t.Errorf("carol = %+v", u)
	}
	if got := members("g-admins"); !slices.Equal(got, []string{bob, alice}) && !slices.Equal(got, []string{alice, bob}) {
		t.Errorf("admins = %v", got)
	}
	if got := members("g-staff"); len(got) != 0 {
		t.Errorf("staff = %v", got)
	}
	if u := user(alice); len(u.Groups) != 1 || u.Groups[0].DisplayName != "Admins" {
		t.Errorf("alice groups = %+v", u.Groups)
	}

	// 2. Rename (username and display name).
	users[0].Username, users[0].DisplayName = "alice.liddell", "Alice L."
	step("rename", pidStats{usersUpdated: 1}, []string{"PUT /Users/" + alice})
	if u := user(alice); u.UserName != "alice.liddell" || u.DisplayName != "Alice L." || u.ID != alice {
		t.Errorf("alice = %+v", u)
	}

	// 3. Email change.
	users[1].Email = ptr("robert@example.com")
	step("email change", pidStats{usersUpdated: 1}, []string{"PUT /Users/" + bob})
	if u := user(bob); u.Email != "robert@example.com" {
		t.Errorf("bob = %+v", u)
	}

	// 4. Group membership change: carol joins admins, bob leaves; alice joins staff.
	groups[0].Members = []string{alice, carol}
	groups[1].Members = []string{alice}
	step("membership change", pidStats{groupsUpdated: 2},
		[]string{"PUT /Groups/" + groupID("g-admins"), "PUT /Groups/" + groupID("g-staff")})
	if got := members("g-admins"); !slices.Equal(got, sorted(alice, carol)) {
		t.Errorf("admins = %v", got)
	}
	if got := members("g-staff"); !slices.Equal(got, []string{alice}) {
		t.Errorf("staff = %v", got)
	}

	// 5. Deactivation: Pocket ID sends PUT active=false with the provider's profile.
	users[1].Disabled = true
	users[1].Email = ptr("not-sent@example.com")
	step("deactivation", pidStats{usersUpdated: 1}, []string{"PUT /Users/" + bob})
	if u := user(bob); u.Active || u.Email != "robert@example.com" || u.UserName != "Bob" {
		t.Errorf("bob = %+v", u)
	}

	// 6. Deletion of a user (also removed from its groups locally) and of a group.
	users = slices.Delete(users, 2, 3) // carol
	groups[0].Members = []string{alice}
	groups[2].Members = nil
	staffID := groupID("g-staff")
	groups = slices.Delete(groups, 1, 2) // staff
	// Pocket ID listed the groups before deleting carol, so it still sees her
	// in admins and devs and rewrites both (devs as an explicit empty list).
	step("deletion", pidStats{usersDeleted: 1, groupsUpdated: 2, groupsDeleted: 1},
		[]string{"DELETE /Users/" + carol, "PUT /Groups/" + groupID("g-admins"), "PUT /Groups/" + groupID("g-devs"), "DELETE /Groups/" + staffID})
	if _, err := backend.GetUser(t.Context(), carol); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("carol still present: %v", err)
	}
	if got := members("g-admins"); !slices.Equal(got, []string{alice}) {
		t.Errorf("admins = %v", got)
	}
	if got := members("g-devs"); len(got) != 0 {
		t.Errorf("devs = %v", got)
	}

	// 7. A 409 fails only the conflicting user; the next sync after the fix
	// recovers. dave takes alice's username.
	users = append(users, pidUser{ID: dave, Username: "ALICE.LIDDELL", Email: ptr("dave@example.com")})
	groups[0].Members = []string{alice, dave}
	st, err := c.sync(users, groups)
	if err == nil || !strings.Contains(err.Error(), "status 409") || !strings.Contains(err.Error(), "uniqueness") {
		t.Fatalf("conflicting sync: err = %v", err)
	}
	if st != (pidStats{}) {
		t.Errorf("conflicting sync stats = %+v", st)
	}
	users[2].Username = "dave"
	step("after conflict", pidStats{usersCreated: 1, groupsUpdated: 1},
		[]string{"POST /Users", "PUT /Groups/" + groupID("g-admins")})
	if got := members("g-admins"); !slices.Equal(got, sorted(alice, dave)) {
		t.Errorf("admins = %v", got)
	}

	// 8. Reactivation.
	users[1].Disabled = false
	step("reactivation", pidStats{usersUpdated: 1}, []string{"PUT /Users/" + bob})
	if u := user(bob); !u.Active || u.Email != "not-sent@example.com" {
		t.Errorf("bob = %+v", u)
	}
}

func sorted(s ...string) []string {
	slices.Sort(s)
	return s
}
