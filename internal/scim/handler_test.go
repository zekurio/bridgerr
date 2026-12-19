package scim_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/zekurio/bridgerr/internal/scim"
	"github.com/zekurio/bridgerr/internal/scim/scimtest"
)

func TestNewHandlerValidation(t *testing.T) {
	b := scimtest.NewMemoryBackend()
	if _, err := scim.NewHandler(b, scim.Options{}); err == nil {
		t.Error("empty token accepted")
	}
	if _, err := scim.NewHandler(nil, scim.Options{Token: "x"}); err == nil {
		t.Error("nil backend accepted")
	}
	if _, err := scim.NewHandler(b, scim.Options{Token: "x", BaseURL: "/relative"}); err == nil {
		t.Error("relative base URL accepted")
	}
	if _, err := scim.NewHandler(b, scim.Options{Token: "x", BaseURL: "https://a.example/scim/v2/"}); err != nil {
		t.Error(err)
	}
}

func TestAuth(t *testing.T) {
	e := newEnv(t)
	tests := []struct {
		name   string
		header string
		ok     bool
	}{
		{"missing", "", false},
		{"basic scheme", "Basic " + testToken, false},
		{"wrong token", "Bearer nope", false},
		{"token prefix", "Bearer " + testToken[:4], false},
		{"token suffix", "Bearer " + testToken + "x", false},
		{"no token", "Bearer", false},
		{"valid", "Bearer " + testToken, true},
		{"lower-case scheme", "bearer " + testToken, true},
	}
	for _, path := range []string{"/ServiceProviderConfig", "/Schemas", "/ResourceTypes", "/Users", "/Groups", "/Users/x", "/nope", "/Bulk"} {
		for _, tt := range tests {
			t.Run(path+"/"+tt.name, func(t *testing.T) {
				r := e.do("GET", path, nil, "Authorization", tt.header)
				if tt.ok {
					if r.Code == http.StatusUnauthorized {
						t.Fatalf("valid token rejected: %s", r.Body.String())
					}
					return
				}
				r.expectError(http.StatusUnauthorized, "")
				if !strings.HasPrefix(r.Header().Get("WWW-Authenticate"), "Bearer") {
					t.Fatalf("WWW-Authenticate = %q", r.Header().Get("WWW-Authenticate"))
				}
			})
		}
	}
}

func TestDiscovery(t *testing.T) {
	e := newEnv(t)
	spc := e.do("GET", "/ServiceProviderConfig", nil).expect(http.StatusOK)
	for path, want := range map[string]any{
		"patch":          true,
		"bulk":           false,
		"filter":         true,
		"changePassword": false,
		"sort":           true,
		"etag":           true,
	} {
		if got := get(spc, path, "supported"); got != want {
			t.Errorf("%s.supported = %v, want %v", path, got, want)
		}
	}
	if get(spc, "filter", "maxResults") != 1000.0 {
		t.Errorf("filter.maxResults = %v", get(spc, "filter", "maxResults"))
	}
	if get(spc, "authenticationSchemes", 0, "type") != "oauthbearertoken" {
		t.Errorf("authenticationSchemes = %v", spc["authenticationSchemes"])
	}
	if loc := get(spc, "meta", "location"); loc != "http://example.com/scim/v2/ServiceProviderConfig" {
		t.Errorf("meta.location = %v", loc)
	}

	schemas := e.do("GET", "/Schemas", nil).expect(http.StatusOK)
	if got := ids(schemas); !slices.Equal(got, []string{scim.SchemaUser, scim.SchemaGroup}) {
		t.Errorf("schemas = %v", got)
	}
	user := e.do("GET", "/Schemas/"+scim.SchemaUser, nil).expect(http.StatusOK)
	var names []string
	for _, a := range user["attributes"].([]any) {
		names = append(names, a.(map[string]any)["name"].(string))
	}
	if !slices.Equal(names, []string{"userName", "name", "displayName", "active", "emails", "groups"}) {
		t.Errorf("user schema attributes = %v", names)
	}
	e.do("GET", "/Schemas/urn:nope", nil).expectError(http.StatusNotFound, "")

	rts := e.do("GET", "/ResourceTypes", nil).expect(http.StatusOK)
	if got := ids(rts); !slices.Equal(got, []string{"User", "Group"}) {
		t.Errorf("resource types = %v", got)
	}
	g := e.do("GET", "/ResourceTypes/Group", nil).expect(http.StatusOK)
	if g["endpoint"] != "/Groups" || g["schema"] != scim.SchemaGroup {
		t.Errorf("group resource type = %v", g)
	}
	e.do("GET", "/ResourceTypes/Nope", nil).expectError(http.StatusNotFound, "")
}

func TestRouting(t *testing.T) {
	e := newEnv(t)
	tests := []struct {
		method, path string
		status       int
	}{
		{"GET", "/", http.StatusNotFound},
		{"GET", "/Nope", http.StatusNotFound},
		{"GET", "/Users/a/b", http.StatusNotFound},
		{"GET", "/Schemas/a/b", http.StatusNotFound},
		{"GET", "/Users/unknown", http.StatusNotFound},
		{"GET", "/Groups/unknown", http.StatusNotFound},
		{"PUT", "/Users", http.StatusMethodNotAllowed},
		{"DELETE", "/Groups", http.StatusMethodNotAllowed},
		{"POST", "/Users/x", http.StatusMethodNotAllowed},
		{"GET", "/Users/.search", http.StatusMethodNotAllowed},
		{"POST", "/ServiceProviderConfig", http.StatusMethodNotAllowed},
		{"DELETE", "/Schemas", http.StatusMethodNotAllowed},
		{"PUT", "/ResourceTypes/User", http.StatusMethodNotAllowed},
		{"POST", "/Bulk", http.StatusNotImplemented},
		{"GET", "/Me", http.StatusNotImplemented},
		{"PATCH", "/Me", http.StatusNotImplemented},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			r := e.do(tt.method, tt.path, nil)
			r.expectError(tt.status, "")
			if tt.status == http.StatusMethodNotAllowed && r.Header().Get("Allow") == "" {
				t.Error("405 without Allow header")
			}
		})
	}
	// Endpoint names are matched case-insensitively and a trailing slash is tolerated.
	e.do("GET", "/users/", nil).expect(http.StatusOK)
	e.do("GET", "/serviceproviderconfig", nil).expect(http.StatusOK)
}

func TestUserCRUD(t *testing.T) {
	e := newEnv(t)
	r := e.do("POST", "/Users", newUser("sub-1", "alice"))
	u := r.expect(http.StatusCreated)
	if loc := r.Header().Get("Location"); loc != "http://example.com/scim/v2/Users/sub-1" {
		t.Errorf("Location = %q", loc)
	}
	if r.Header().Get("ETag") == "" || r.Header().Get("ETag") != get(u, "meta", "version") {
		t.Errorf("ETag = %q, meta.version = %v", r.Header().Get("ETag"), get(u, "meta", "version"))
	}
	// The backend assigns the id; bridgerr's uses the externalId.
	if u["id"] != "sub-1" || u["externalId"] != "sub-1" {
		t.Errorf("id/externalId = %v/%v", u["id"], u["externalId"])
	}
	if get(u, "schemas", 0) != scim.SchemaUser || u["userName"] != "alice" || u["active"] != true {
		t.Errorf("created user = %v", u)
	}
	if get(u, "name", "givenName") != "Given alice" || get(u, "name", "familyName") != "Family" ||
		get(u, "name", "formatted") != "Given alice Family" {
		t.Errorf("name = %v", u["name"])
	}
	if get(u, "emails", 0, "value") != "alice@example.com" || get(u, "emails", 0, "primary") != true ||
		get(u, "emails", 0, "type") != "work" {
		t.Errorf("emails = %v", u["emails"])
	}
	if get(u, "meta", "resourceType") != "User" || get(u, "meta", "location") != "http://example.com/scim/v2/Users/sub-1" ||
		get(u, "meta", "created") == nil || get(u, "meta", "lastModified") == nil {
		t.Errorf("meta = %v", u["meta"])
	}
	if _, ok := u["groups"]; ok {
		t.Errorf("user without groups has groups: %v", u["groups"])
	}

	got := e.do("GET", "/Users/sub-1", nil).expect(http.StatusOK)
	if got["userName"] != "alice" || get(got, "meta", "version") != get(u, "meta", "version") {
		t.Errorf("GET = %v", got)
	}

	put := e.do("PUT", "/Users/sub-1", map[string]any{
		"schemas": []string{scim.SchemaUser}, "externalId": "sub-1", "userName": "alice2",
		"displayName": "Alice", "active": false,
	}).expect(http.StatusOK)
	if put["userName"] != "alice2" || put["displayName"] != "Alice" || put["active"] != false {
		t.Errorf("PUT = %v", put)
	}
	// PUT replaces: attributes left out are cleared.
	if _, ok := put["emails"]; ok {
		t.Errorf("PUT kept emails: %v", put["emails"])
	}
	if _, ok := put["name"]; ok {
		t.Errorf("PUT kept name: %v", put["name"])
	}
	if get(put, "meta", "version") == get(u, "meta", "version") {
		t.Error("version did not change on PUT")
	}

	e.do("DELETE", "/Users/sub-1", nil).expect(http.StatusNoContent)
	e.do("GET", "/Users/sub-1", nil).expectError(http.StatusNotFound, "")
	e.do("DELETE", "/Users/sub-1", nil).expectError(http.StatusNotFound, "")
	e.do("PUT", "/Users/sub-1", newUser("sub-1", "x")).expectError(http.StatusNotFound, "")
	e.do("PATCH", "/Users/sub-1", patchOp(op("replace", "active", true))).expectError(http.StatusNotFound, "")
}

func TestUserIDWithSpecialCharacters(t *testing.T) {
	e := newEnv(t)
	r := e.do("POST", "/Users", newUser("a/b c", "slashy"))
	r.expect(http.StatusCreated)
	if loc := r.Header().Get("Location"); loc != "http://example.com/scim/v2/Users/a%2Fb%20c" {
		t.Errorf("Location = %q", loc)
	}
	got := e.do("GET", "/Users/a%2Fb%20c", nil).expect(http.StatusOK)
	if got["id"] != "a/b c" {
		t.Errorf("id = %v", got["id"])
	}
}

func TestCreateErrors(t *testing.T) {
	e := newEnv(t)
	e.createUser("sub-1", "alice")
	e.createGroup("Admins")
	big := `{"userName":"` + strings.Repeat("x", 1<<20) + `","externalId":"y"}`
	tests := []struct {
		name     string
		path     string
		body     any
		ct       string
		status   int
		scimType string
	}{
		{"missing userName", "/Users", map[string]any{"externalId": "x"}, "", 400, "invalidValue"},
		{"empty userName", "/Users", map[string]any{"externalId": "x", "userName": ""}, "", 400, "invalidValue"},
		{"missing externalId", "/Users", map[string]any{"userName": "bob"}, "", 400, "invalidValue"},
		{"duplicate externalId", "/Users", newUser("sub-1", "bob"), "", 409, "uniqueness"},
		{"duplicate userName", "/Users", newUser("sub-2", "ALICE"), "", 409, "uniqueness"},
		{"userName not a string", "/Users", map[string]any{"externalId": "x", "userName": 5}, "", 400, "invalidValue"},
		{"active not a boolean", "/Users", map[string]any{"externalId": "x", "userName": "b", "active": "maybe"}, "", 400, "invalidValue"},
		{"name not an object", "/Users", map[string]any{"externalId": "x", "userName": "b", "name": "B"}, "", 400, "invalidValue"},
		{"emails not objects", "/Users", map[string]any{"externalId": "x", "userName": "b", "emails": []any{5}}, "", 400, "invalidValue"},
		{"invalid JSON", "/Users", `{"userName":`, "", 400, "invalidSyntax"},
		{"array body", "/Users", `[]`, "", 400, "invalidSyntax"},
		{"empty body", "/Users", ``, "", 400, "invalidSyntax"},
		{"wrong content type", "/Users", `{"userName":"b","externalId":"x"}`, "text/plain", 415, ""},
		{"too large", "/Users", big, "", 413, ""},
		{"missing displayName", "/Groups", map[string]any{"members": []any{}}, "", 400, "invalidValue"},
		{"duplicate group", "/Groups", map[string]any{"displayName": "admins"}, "", 409, "uniqueness"},
		{"unknown member", "/Groups", map[string]any{"displayName": "G", "members": []any{map[string]any{"value": "ghost"}}}, "", 400, "invalidValue"},
		{"member without value", "/Groups", map[string]any{"displayName": "G", "members": []any{map[string]any{"display": "x"}}}, "", 400, "invalidValue"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var headers []string
			if tt.ct != "" {
				headers = []string{"Content-Type", tt.ct}
			}
			e.do("POST", tt.path, tt.body, headers...).expectError(tt.status, tt.scimType)
		})
	}
}

func TestLiberalInput(t *testing.T) {
	e := newEnv(t)
	// Upper-case attribute names, an enterprise extension, unknown
	// attributes, Entra's string booleans and a non-first primary email.
	body := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User",
		            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
		"ExternalID": "entra-1",
		"USERNAME": "Bob@Example.com",
		"Name": {"GivenName": "Bob", "FAMILYNAME": "Builder", "formatted": "ignored"},
		"Emails": [{"Value": "bob@home.example", "Type": "home"},
		           {"value": "bob@example.com", "type": "work", "Primary": "True"}],
		"Active": "False",
		"title": "Engineer",
		"phoneNumbers": [{"value": "123"}],
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "R&D"},
		"id": "client-chosen-id",
		"meta": {"resourceType": "User"},
		"groups": [{"value": "nope"}]
	}`
	u := e.do("POST", "/Users", body, "Content-Type", "application/json; charset=utf-8").expect(http.StatusCreated)
	if u["id"] != "entra-1" || u["userName"] != "Bob@Example.com" || u["active"] != false {
		t.Errorf("user = %v", u)
	}
	if get(u, "name", "givenName") != "Bob" || get(u, "name", "familyName") != "Builder" {
		t.Errorf("name = %v", u["name"])
	}
	if get(u, "emails", 0, "value") != "bob@example.com" || len(u["emails"].([]any)) != 1 {
		t.Errorf("emails = %v", u["emails"])
	}
	if _, ok := u["groups"]; ok {
		t.Errorf("client-supplied groups were stored: %v", u["groups"])
	}
	if strings.Contains(e.do("GET", "/Users/entra-1", nil).Body.String(), "R&D") {
		t.Error("extension attributes leaked into the resource")
	}

	// Missing Content-Type, first email used when none is primary, "true" string.
	u = e.do("POST", "/Users", `{"externalId":"x2","userName":"c","emails":[{"value":"c@x"},{"value":"d@x"}],"active":"true"}`,
		"Content-Type", "").expect(http.StatusCreated)
	if get(u, "emails", 0, "value") != "c@x" || u["active"] != true {
		t.Errorf("user = %v", u)
	}

	// Groups: members null, members as bare strings.
	g := e.do("POST", "/Groups", `{"displayName":"G1","members":null}`).expect(http.StatusCreated)
	if got := memberValues(g); len(got) != 0 {
		t.Errorf("members = %v", got)
	}
	g = e.do("POST", "/Groups", `{"DisplayName":"G2","Members":["entra-1",{"value":"x2"},{"value":"x2"}]}`).expect(http.StatusCreated)
	if got := memberValues(g); !slices.Equal(got, []string{"entra-1", "x2"}) {
		t.Errorf("members = %v", got)
	}

	// Bodiless requests with odd content types are fine.
	e.do("GET", "/Users", nil, "Content-Type", "text/plain").expect(http.StatusOK)
	e.do("DELETE", "/Groups/"+g["id"].(string), nil, "Content-Type", "application/x-www-form-urlencoded").expect(http.StatusNoContent)
}

func TestReplaceUserSemantics(t *testing.T) {
	e := newEnv(t)
	e.createUser("sub-1", "alice")
	e.do("PATCH", "/Users/sub-1", patchOp(op("replace", "active", false))).expect(http.StatusOK)

	// active and externalId left out keep their values; id/meta/groups are ignored.
	u := e.do("PUT", "/Users/sub-1", map[string]any{
		"id": "sub-1", "userName": "alice", "meta": map[string]any{"version": "x"},
		"groups": []any{map[string]any{"value": "g"}},
	}).expect(http.StatusOK)
	if u["active"] != false || u["externalId"] != "sub-1" {
		t.Errorf("PUT = %v", u)
	}

	e.do("PUT", "/Users/sub-1", map[string]any{"externalId": "other", "userName": "alice"}).
		expectError(http.StatusBadRequest, "mutability")
	e.do("PUT", "/Users/sub-1", map[string]any{"id": "other", "userName": "alice"}).
		expectError(http.StatusBadRequest, "mutability")
	e.do("PUT", "/Users/sub-1", map[string]any{"externalId": "sub-1"}).
		expectError(http.StatusBadRequest, "invalidValue")

	e.createUser("sub-2", "bob")
	e.do("PUT", "/Users/sub-2", map[string]any{"userName": "Alice"}).expectError(http.StatusConflict, "uniqueness")
}

func TestGroupCRUD(t *testing.T) {
	e := newEnv(t)
	e.createUser("u1", "alice")
	e.createUser("u2", "bob")
	r := e.do("POST", "/Groups", map[string]any{
		"schemas": []string{scim.SchemaGroup}, "externalId": "pid-group-1", "displayName": "Admins",
		"members": []any{map[string]any{"value": "u1", "display": "ignored"}},
	})
	g := r.expect(http.StatusCreated)
	id := g["id"].(string)
	if id == "" || r.Header().Get("Location") != "http://example.com/scim/v2/Groups/"+id {
		t.Errorf("id = %q, Location = %q", id, r.Header().Get("Location"))
	}
	if g["externalId"] != "pid-group-1" || g["displayName"] != "Admins" || get(g, "meta", "resourceType") != "Group" {
		t.Errorf("group = %v", g)
	}
	if get(g, "members", 0, "value") != "u1" || get(g, "members", 0, "display") != "alice" {
		t.Errorf("members = %v", g["members"])
	}
	if get(g, "members", 0, "$ref") != "http://example.com/scim/v2/Users/u1" || get(g, "members", 0, "type") != "User" {
		t.Errorf("members = %v", g["members"])
	}

	// The user's groups attribute is computed and read-only.
	u := e.do("GET", "/Users/u1", nil).expect(http.StatusOK)
	if get(u, "groups", 0, "value") != id || get(u, "groups", 0, "display") != "Admins" ||
		get(u, "groups", 0, "$ref") != "http://example.com/scim/v2/Groups/"+id {
		t.Errorf("groups = %v", u["groups"])
	}

	g = e.do("PUT", "/Groups/"+id, map[string]any{
		"displayName": "Administrators", "members": []any{map[string]any{"value": "u2"}},
	}).expect(http.StatusOK)
	if g["displayName"] != "Administrators" || !slices.Equal(memberValues(g), []string{"u2"}) || g["externalId"] != "pid-group-1" {
		t.Errorf("PUT = %v", g)
	}
	// PUT without members empties the group; the attribute stays present.
	g = e.do("PUT", "/Groups/"+id, map[string]any{"displayName": "Administrators"}).expect(http.StatusOK)
	if got, ok := g["members"].([]any); !ok || len(got) != 0 {
		t.Errorf("members = %#v", g["members"])
	}
	e.do("PUT", "/Groups/"+id, map[string]any{"displayName": "X", "members": []any{map[string]any{"value": "ghost"}}}).
		expectError(http.StatusBadRequest, "invalidValue")
	e.do("PUT", "/Groups/"+id, map[string]any{"members": []any{}}).expectError(http.StatusBadRequest, "invalidValue")

	// Deleting a user removes it from groups.
	e.do("PUT", "/Groups/"+id, map[string]any{"displayName": "A", "members": []any{"u1", "u2"}}).expect(http.StatusOK)
	e.do("DELETE", "/Users/u1", nil).expect(http.StatusNoContent)
	g = e.do("GET", "/Groups/"+id, nil).expect(http.StatusOK)
	if !slices.Equal(memberValues(g), []string{"u2"}) {
		t.Errorf("members after user deletion = %v", memberValues(g))
	}

	e.do("DELETE", "/Groups/"+id, nil).expect(http.StatusNoContent)
	e.do("GET", "/Groups/"+id, nil).expectError(http.StatusNotFound, "")
	u = e.do("GET", "/Users/u2", nil).expect(http.StatusOK)
	if _, ok := u["groups"]; ok {
		t.Errorf("groups after group deletion = %v", u["groups"])
	}
}

func TestListPagination(t *testing.T) {
	e := newEnv(t)
	for i := 1; i <= 5; i++ {
		e.createUser(fmt.Sprintf("u%d", i), fmt.Sprintf("user%d", i))
	}
	tests := []struct {
		query        string
		total        int
		startIndex   int
		ids          []string
		itemsPerPage int
	}{
		{"", 5, 1, []string{"u1", "u2", "u3", "u4", "u5"}, 5},
		{"?startIndex=2&count=2", 5, 2, []string{"u2", "u3"}, 2},
		{"?startIndex=4&count=10", 5, 4, []string{"u4", "u5"}, 2},
		{"?count=0", 5, 1, nil, 0},
		{"?count=-3", 5, 1, nil, 0},
		{"?startIndex=0&count=1", 5, 1, []string{"u1"}, 1},
		{"?startIndex=-5&count=1", 5, 1, []string{"u1"}, 1},
		{"?startIndex=6", 5, 6, nil, 0},
		{"?startIndex=100&count=5", 5, 100, nil, 0},
		{"?count=100000", 5, 1, []string{"u1", "u2", "u3", "u4", "u5"}, 5},
		{"?STARTINDEX=5&Count=1", 5, 5, []string{"u5"}, 1},
		{`?filter=userName+eq+"user3"`, 1, 1, []string{"u3"}, 1},
		{`?filter=userName+sw+"USER"&count=2`, 5, 1, []string{"u1", "u2"}, 2},
		{`?filter=userName eq "user1" or userName eq "user5"`, 2, 1, []string{"u1", "u5"}, 2},
		{`?filter=userName eq "nobody"`, 0, 1, nil, 0},
		{`?filter=`, 5, 1, []string{"u1", "u2", "u3", "u4", "u5"}, 5},
		{"?sortBy=userName&sortOrder=descending&count=2", 5, 1, []string{"u5", "u4"}, 2},
		{"?sortBy=meta.created&sortOrder=Descending&startIndex=2&count=2", 5, 2, []string{"u4", "u3"}, 2},
		{"?sortBy=title", 5, 1, []string{"u1", "u2", "u3", "u4", "u5"}, 5},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			path := "/Users" + strings.ReplaceAll(strings.ReplaceAll(tt.query, " ", "+"), `"`, "%22")
			l := e.do("GET", path, nil).expect(http.StatusOK)
			if get(l, "schemas", 0) != scim.SchemaListResponse {
				t.Errorf("schemas = %v", l["schemas"])
			}
			if l["totalResults"] != float64(tt.total) || l["startIndex"] != float64(tt.startIndex) ||
				l["itemsPerPage"] != float64(tt.itemsPerPage) {
				t.Errorf("totalResults/startIndex/itemsPerPage = %v/%v/%v", l["totalResults"], l["startIndex"], l["itemsPerPage"])
			}
			if _, ok := l["Resources"].([]any); !ok {
				t.Fatalf("Resources = %#v", l["Resources"])
			}
			if got := ids(l); !slices.Equal(got, tt.ids) {
				t.Errorf("ids = %v, want %v", got, tt.ids)
			}
		})
	}
	for _, q := range []string{"?startIndex=abc", "?count=1.5", "?sortOrder=sideways"} {
		e.do("GET", "/Users"+q, nil).expectError(http.StatusBadRequest, "invalidValue")
	}
	e.do("GET", "/Users?sortBy=a..b", nil).expectError(http.StatusBadRequest, "invalidPath")
	e.do("GET", "/Users?attributes=x[", nil).expectError(http.StatusBadRequest, "invalidPath")
	for _, f := range []string{`userName eq`, `userName xx "a"`, `(userName eq "a"`, `active gt true`} {
		e.do("GET", "/Users?filter="+strings.ReplaceAll(strings.ReplaceAll(f, " ", "+"), `"`, "%22"), nil).
			expectError(http.StatusBadRequest, "invalidFilter")
	}
}

func TestListMaxResults(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := range 1005 {
		if _, err := e.backend.CreateUser(ctx, scim.User{ExternalID: fmt.Sprintf("u%04d", i), UserName: fmt.Sprintf("n%04d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{"", "?count=5000", "?startIndex=1&count=1000"} {
		l := e.do("GET", "/Users"+q, nil).expect(http.StatusOK)
		if l["totalResults"] != 1005.0 || l["itemsPerPage"] != 1000.0 || len(l["Resources"].([]any)) != 1000 {
			t.Errorf("%s: totalResults=%v itemsPerPage=%v", q, l["totalResults"], l["itemsPerPage"])
		}
	}
	l := e.do("GET", "/Users?startIndex=1001&count=1000", nil).expect(http.StatusOK)
	if got := ids(l); len(got) != 5 || got[0] != "u1000" {
		t.Errorf("second page = %v", got)
	}
}

func TestProjectionAndSearch(t *testing.T) {
	e := newEnv(t)
	e.createUser("u1", "alice")
	e.createUser("u2", "bob")
	g := e.createGroup("Admins", "u1", "u2")

	l := e.do("GET", "/Users?attributes=userName,name.givenName", nil).expect(http.StatusOK)
	u := get(l, "Resources", 0).(map[string]any)
	if u["userName"] != "alice" || get(u, "name", "givenName") != "Given alice" || get(u, "name", "familyName") != nil ||
		u["emails"] != nil || u["id"] != "u1" || u["meta"] == nil || u["schemas"] == nil {
		t.Errorf("projected user = %v", u)
	}
	u = e.do("GET", "/Users/u1?excludedAttributes=emails,name.formatted,id", nil).expect(http.StatusOK)
	if u["emails"] != nil || get(u, "name", "formatted") != nil || get(u, "name", "givenName") == nil || u["id"] != "u1" {
		t.Errorf("excluded user = %v", u)
	}
	// Entra's group lookup.
	l = e.do("GET", `/Groups?excludedAttributes=members&filter=displayName+eq+%22admins%22`, nil).expect(http.StatusOK)
	if l["totalResults"] != 1.0 || get(l, "Resources", 0, "members") != nil || get(l, "Resources", 0, "displayName") != "Admins" {
		t.Errorf("group list = %v", l)
	}
	l = e.do("GET", `/Groups?filter=members[value+eq+%22u2%22]&attributes=urn:ietf:params:scim:schemas:core:2.0:Group:displayName`, nil).expect(http.StatusOK)
	if l["totalResults"] != 1.0 || get(l, "Resources", 0, "id") != g["id"] || get(l, "Resources", 0, "members") != nil {
		t.Errorf("group list = %v", l)
	}

	s := e.do("POST", "/Users/.search", map[string]any{
		"schemas": []string{scim.SchemaSearchRequest}, "filter": `emails[type eq "work"].value ew "@example.com"`,
		"startIndex": 2, "count": 5, "attributes": []string{"userName"},
	}).expect(http.StatusOK)
	if s["totalResults"] != 2.0 || s["startIndex"] != 2.0 || !slices.Equal(ids(s), []string{"u2"}) || get(s, "Resources", 0, "emails") != nil {
		t.Errorf("search = %v", s)
	}
	s = e.do("POST", "/Groups/.search", map[string]any{"filter": `displayName co "dm"`}).expect(http.StatusOK)
	if s["totalResults"] != 1.0 {
		t.Errorf("group search = %v", s)
	}
	e.do("POST", "/Users/.search", map[string]any{"filter": `bad filter`}).expectError(http.StatusBadRequest, "invalidFilter")
	e.do("POST", "/Users/.search", map[string]any{"filter": 5}).expectError(http.StatusBadRequest, "invalidFilter")
}

func TestBaseURL(t *testing.T) {
	b := scimtest.NewMemoryBackend()
	e := newEnvWith(t, b, b, scim.Options{Token: testToken, BaseURL: "https://accounts.example.com/scim/v2/"})
	r := e.do("POST", "/Users", newUser("u1", "alice"))
	r.expect(http.StatusCreated)
	if loc := r.Header().Get("Location"); loc != "https://accounts.example.com/scim/v2/Users/u1" {
		t.Errorf("Location = %q", loc)
	}

	e = newEnv(t)
	u := e.do("POST", "/Users", newUser("u1", "alice"), "X-Forwarded-Proto", "https", "X-Forwarded-Host", "proxy.example, internal").
		expect(http.StatusCreated)
	if loc := get(u, "meta", "location"); loc != "https://proxy.example/scim/v2/Users/u1" {
		t.Errorf("meta.location = %v", loc)
	}
}

func TestETags(t *testing.T) {
	e := newEnv(t)
	u := e.createUser("u1", "alice")
	v := get(u, "meta", "version").(string)
	if !strings.HasPrefix(v, `W/"`) {
		t.Fatalf("version = %q", v)
	}
	e.do("GET", "/Users/u1", nil, "If-None-Match", v).expect(http.StatusNotModified)
	e.do("GET", "/Users/u1", nil, "If-None-Match", `W/"other"`).expect(http.StatusOK)
	e.do("PATCH", "/Users/u1", patchOp(op("replace", "displayName", "A")), "If-Match", `W/"stale"`).
		expectError(http.StatusPreconditionFailed, "")
	u = e.do("PATCH", "/Users/u1", patchOp(op("replace", "displayName", "A")), "If-Match", v).expect(http.StatusOK)
	e.do("PUT", "/Users/u1", newUser("u1", "alice"), "If-Match", v).expectError(http.StatusPreconditionFailed, "")
	e.do("DELETE", "/Users/u1", nil, "If-Match", v).expectError(http.StatusPreconditionFailed, "")
	e.do("DELETE", "/Users/u1", nil, "If-Match", get(u, "meta", "version").(string)).expect(http.StatusNoContent)
}

// failingBackend reports an internal error from every method.
type failingBackend struct{ scim.Backend }

var errInternal = errors.New("database is on fire: password=hunter2")

func (failingBackend) ListUsers(context.Context) ([]scim.User, error) { return nil, errInternal }
func (failingBackend) GetUser(context.Context, string) (scim.User, error) {
	return scim.User{}, errInternal
}
func (failingBackend) CreateUser(context.Context, scim.User) (scim.User, error) {
	return scim.User{}, errInternal
}

func TestInternalErrorsAreNotLeaked(t *testing.T) {
	var logs bytes.Buffer
	b := scimtest.NewMemoryBackend()
	h, err := scim.NewHandler(failingBackend{b}, scim.Options{Token: testToken, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, backend: b, server: http.StripPrefix("/scim/v2", h)}
	for _, r := range []response{
		e.do("GET", "/Users", nil),
		e.do("GET", "/Users/x", nil),
		e.do("POST", "/Users", newUser("x", "y")),
	} {
		r.expectError(http.StatusInternalServerError, "")
		if strings.Contains(r.Body.String(), "hunter2") {
			t.Errorf("internal error leaked: %s", r.Body.String())
		}
	}
	if !strings.Contains(logs.String(), "database is on fire") {
		t.Errorf("internal error not logged: %s", logs.String())
	}
}

func TestConcurrentMembershipPatches(t *testing.T) {
	e := newEnv(t)
	const n = 20
	for i := range n {
		e.createUser(fmt.Sprintf("u%d", i), fmt.Sprintf("user%d", i))
	}
	g := e.createGroup("Everyone")
	path := "/Groups/" + g["id"].(string)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("PATCH", "http://example.com/scim/v2"+path, strings.NewReader(
				fmt.Sprintf(`{"Operations":[{"op":"add","path":"members","value":[{"value":"u%d"}]}]}`, i)))
			req.Header.Set("Authorization", "Bearer "+testToken)
			rec := httptest.NewRecorder()
			e.server.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("PATCH %d: %d %s", i, rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()
	g = e.do("GET", path, nil).expect(http.StatusOK)
	if got := len(memberValues(g)); got != n {
		t.Errorf("members = %d, want %d (lost updates)", got, n)
	}
}
