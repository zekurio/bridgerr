package scim_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/zekurio/bridgerr/internal/scim"
)

func TestPatchUser(t *testing.T) {
	const ent = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	tests := []struct {
		name  string
		body  any
		check func(t *testing.T, u map[string]any)
	}{
		{"okta deactivate (no path)", patchOp(op("replace", "", map[string]any{"active": false})),
			func(t *testing.T, u map[string]any) { want(t, u["active"], false) }},
		{"entra deactivate (string boolean, capitalized op)", patchOp(op("Replace", "active", "False")),
			func(t *testing.T, u map[string]any) { want(t, u["active"], false) }},
		{"replace userName", patchOp(op("replace", "userName", "alice.new")),
			func(t *testing.T, u map[string]any) { want(t, u["userName"], "alice.new") }},
		{"add displayName", patchOp(op("add", "displayName", "Alice L.")),
			func(t *testing.T, u map[string]any) { want(t, u["displayName"], "Alice L.") }},
		{"remove displayName", patchOp(op("add", "displayName", "x"), op("remove", "displayName", nil)),
			func(t *testing.T, u map[string]any) { want(t, u["displayName"], nil) }},
		{"sub-attribute path", patchOp(op("replace", "name.givenName", "Alicia")),
			func(t *testing.T, u map[string]any) {
				want(t, get(u, "name", "givenName"), "Alicia")
				want(t, get(u, "name", "familyName"), "Family")
			}},
		{"URN-prefixed path", patchOp(op("replace", scim.SchemaUser+":name.familyName", "Liddell")),
			func(t *testing.T, u map[string]any) { want(t, get(u, "name", "familyName"), "Liddell") }},
		{"remove sub-attribute", patchOp(op("remove", "name.familyName", nil)),
			func(t *testing.T, u map[string]any) {
				want(t, get(u, "name", "familyName"), nil)
				want(t, get(u, "name", "givenName"), "Given alice")
			}},
		{"replace complex attribute merges", patchOp(op("replace", "name", map[string]any{"familyName": "L"})),
			func(t *testing.T, u map[string]any) {
				want(t, get(u, "name", "familyName"), "L")
				want(t, get(u, "name", "givenName"), "Given alice")
			}},
		{"no path with dotted, URN and extension keys", patchOp(op("replace", "", map[string]any{
			"name.givenName":                    "G",
			scim.SchemaUser + ":displayName":    "D",
			ent + ":department":                 "ignored",
			ent:                                 map[string]any{"employeeNumber": "1"},
			"emails[type eq \"work\"].value":    "new@example.com",
			"title":                             "ignored",
			"urn:example:custom:1.0:User:thing": "ignored",
		})),
			func(t *testing.T, u map[string]any) {
				want(t, get(u, "name", "givenName"), "G")
				want(t, u["displayName"], "D")
				want(t, get(u, "emails", 0, "value"), "new@example.com")
				want(t, u["title"], nil)
			}},
		{"entra email change", patchOp(op("replace", `emails[type eq "work"].value`, "changed@example.com")),
			func(t *testing.T, u map[string]any) {
				want(t, get(u, "emails", 0, "value"), "changed@example.com")
				want(t, len(u["emails"].([]any)), 1)
			}},
		{"email filter with primary", patchOp(op("replace", `emails[type eq "work" and primary eq true].value`, "p@example.com")),
			func(t *testing.T, u map[string]any) { want(t, get(u, "emails", 0, "value"), "p@example.com") }},
		{"replace emails list", patchOp(op("replace", "emails", []any{
			map[string]any{"value": "a@x", "type": "home"},
			map[string]any{"value": "b@x", "type": "work", "primary": true},
		})),
			func(t *testing.T, u map[string]any) { want(t, get(u, "emails", 0, "value"), "b@x") }},
		{"add new primary email", patchOp(op("add", "emails", map[string]any{"value": "c@x", "primary": true})),
			func(t *testing.T, u map[string]any) { want(t, get(u, "emails", 0, "value"), "c@x") }},
		{"add non-primary email keeps primary", patchOp(op("add", "emails", []any{map[string]any{"value": "d@x", "type": "home"}})),
			func(t *testing.T, u map[string]any) { want(t, get(u, "emails", 0, "value"), "alice@example.com") }},
		{"remove email by filter", patchOp(op("remove", `emails[value eq "alice@example.com"]`, nil)),
			func(t *testing.T, u map[string]any) { want(t, u["emails"], nil) }},
		{"remove emails", patchOp(op("remove", "emails", nil)),
			func(t *testing.T, u map[string]any) { want(t, u["emails"], nil) }},
		{"externalId unchanged is fine", patchOp(op("replace", "externalId", "sub-1")),
			func(t *testing.T, u map[string]any) { want(t, u["externalId"], "sub-1") }},
		{"read-only attributes are ignored", patchOp(
			op("replace", "id", "other"),
			op("replace", "meta.created", "2000-01-01T00:00:00Z"),
			op("add", "groups", []any{map[string]any{"value": "g"}}),
			op("replace", "", map[string]any{"id": "x", "meta": map[string]any{}, "groups": []any{}}),
			op("replace", "schemas", []any{"x"}),
		),
			func(t *testing.T, u map[string]any) {
				want(t, u["id"], "sub-1")
				want(t, u["groups"], nil)
			}},
		{"lower-case operations key and multiple ops", map[string]any{"operations": []any{
			map[string]any{"OP": "add", "PATH": "displayName", "VALUE": "One"},
			map[string]any{"op": "REPLACE", "path": "displayName", "value": "Two"},
		}},
			func(t *testing.T, u map[string]any) { want(t, u["displayName"], "Two") }},
		{"empty Operations is a no-op", patchOp(),
			func(t *testing.T, u map[string]any) { want(t, u["userName"], "alice") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			e.createUser("sub-1", "alice")
			u := e.do("PATCH", "/Users/sub-1", tt.body).expect(http.StatusOK)
			tt.check(t, u)
			// The response is the stored resource.
			stored := e.do("GET", "/Users/sub-1", nil).expect(http.StatusOK)
			want(t, get(stored, "meta", "version"), get(u, "meta", "version"))
		})
	}
}

func TestPatchUserEmailCreatedFromFilter(t *testing.T) {
	e := newEnv(t)
	e.do("POST", "/Users", map[string]any{"externalId": "u", "userName": "noemail"}).expect(http.StatusCreated)
	u := e.do("PATCH", "/Users/u", patchOp(op("replace", `emails[type eq "work"].value`, "new@example.com"))).expect(http.StatusOK)
	want(t, get(u, "emails", 0, "value"), "new@example.com")
}

func TestPatchUserErrors(t *testing.T) {
	e := newEnv(t)
	e.createUser("sub-1", "alice")
	e.createUser("sub-2", "bob")
	tests := []struct {
		name     string
		body     any
		status   int
		scimType string
	}{
		{"remove without path", patchOp(op("remove", "", nil)), 400, "noTarget"},
		{"no Operations", map[string]any{"schemas": []string{scim.SchemaPatchOp}}, 400, "invalidSyntax"},
		{"Operations not an array", map[string]any{"Operations": "x"}, 400, "invalidSyntax"},
		{"operation not an object", map[string]any{"Operations": []any{"x"}}, 400, "invalidSyntax"},
		{"unknown op", patchOp(op("move", "userName", "x")), 400, "invalidSyntax"},
		{"invalid path", patchOp(op("replace", "name..x", "x")), 400, "invalidPath"},
		{"unterminated filter", patchOp(op("replace", `emails[type eq "work"`, "x")), 400, "invalidPath"},
		{"path not a string", patchOp(map[string]any{"op": "add", "path": 5, "value": "x"}), 400, "invalidPath"},
		{"no-path value not an object", patchOp(op("replace", "", "x")), 400, "invalidValue"},
		{"filter matches nothing", patchOp(op("replace", `emails[value co "nothing"].type`, "home")), 400, "noTarget"},
		{"remove userName", patchOp(op("remove", "userName", nil)), 400, "invalidValue"},
		{"bad active", patchOp(op("replace", "active", "yes")), 400, "invalidValue"},
		{"bad userName type", patchOp(op("replace", "userName", 1)), 400, "invalidValue"},
		{"change externalId", patchOp(op("replace", "externalId", "other")), 400, "mutability"},
		{"userName conflict", patchOp(op("replace", "userName", "BOB")), 409, "uniqueness"},
		{"invalid JSON", `{"Operations": [`, 400, "invalidSyntax"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e.do("PATCH", "/Users/sub-1", tt.body).expectError(tt.status, tt.scimType)
		})
	}
	// Failed patches change nothing.
	u := e.do("GET", "/Users/sub-1", nil).expect(http.StatusOK)
	want(t, u["userName"], "alice")
	want(t, u["active"], true)
}

func TestPatchNoOpKeepsVersion(t *testing.T) {
	e := newEnv(t)
	u := e.createUser("sub-1", "alice")
	g := e.createGroup("G", "sub-1")
	u2 := e.do("PATCH", "/Users/sub-1", patchOp(op("replace", "active", true), op("replace", "userName", "alice"))).expect(http.StatusOK)
	want(t, get(u2, "meta", "lastModified"), get(u, "meta", "lastModified"))
	g2 := e.do("PATCH", "/Groups/"+g["id"].(string), patchOp(op("add", "members", []any{map[string]any{"value": "sub-1"}}))).expect(http.StatusOK)
	want(t, get(g2, "meta", "lastModified"), get(g, "meta", "lastModified"))
}

func TestPatchGroup(t *testing.T) {
	setup := func(t *testing.T) (*env, string) {
		e := newEnv(t)
		for _, id := range []string{"u1", "u2", "u3"} {
			e.createUser(id, "name-"+id)
		}
		g := e.createGroup("Staff", "u1")
		return e, "/Groups/" + g["id"].(string)
	}
	member := func(id string) map[string]any { return map[string]any{"value": id} }
	tests := []struct {
		name    string
		ops     []map[string]any
		members []string
		display string
	}{
		{"add one (object value)", []map[string]any{op("add", "members", member("u2"))}, []string{"u1", "u2"}, ""},
		{"add several", []map[string]any{op("add", "members", []any{member("u2"), member("u3")})}, []string{"u1", "u2", "u3"}, ""},
		{"add existing is idempotent", []map[string]any{op("add", "members", []any{member("u1"), member("u1")})}, []string{"u1"}, ""},
		{"okta add with display", []map[string]any{op("add", "members", []any{map[string]any{"value": "u2", "display": "x"}})}, []string{"u1", "u2"}, ""},
		{"no-path add", []map[string]any{op("add", "", map[string]any{"members": []any{member("u3")}})}, []string{"u1", "u3"}, ""},
		{"remove by filter", []map[string]any{op("remove", `members[value eq "u1"]`, nil)}, []string{}, ""},
		{"remove non-member is idempotent", []map[string]any{op("remove", `members[value eq "u3"]`, nil)}, []string{"u1"}, ""},
		{"remove unknown id is idempotent", []map[string]any{op("remove", `members[value eq "ghost"]`, nil)}, []string{"u1"}, ""},
		{"entra remove with value list", []map[string]any{
			op("add", "members", []any{member("u2"), member("u3")}),
			op("remove", "members", []any{member("u1"), member("u3"), member("ghost")}),
		}, []string{"u2"}, ""},
		{"remove all members", []map[string]any{op("add", "members", member("u2")), op("remove", "members", nil)}, []string{}, ""},
		{"replace members", []map[string]any{op("replace", "members", []any{member("u3"), member("u2")})}, []string{"u3", "u2"}, ""},
		{"replace members with empty list", []map[string]any{op("replace", "members", []any{})}, []string{}, ""},
		{"okta rename (no path, with id)", []map[string]any{op("replace", "", map[string]any{"id": "ignored", "displayName": "Renamed"})}, []string{"u1"}, "Renamed"},
		{"entra rename", []map[string]any{op("Replace", "displayName", "Renamed")}, []string{"u1"}, "Renamed"},
		{"externalId", []map[string]any{op("add", "externalId", "ext")}, []string{"u1"}, ""},
		{"value filter add", []map[string]any{op("add", `members[value eq "u2"]`, nil)}, []string{"u1", "u2"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, path := setup(t)
			ops := make([]map[string]any, len(tt.ops))
			copy(ops, tt.ops)
			g := e.do("PATCH", path, patchOp(ops...)).expect(http.StatusOK)
			if got := memberValues(g); !slices.Equal(got, tt.members) {
				t.Errorf("members = %v, want %v", got, tt.members)
			}
			if tt.display != "" {
				want(t, g["displayName"], tt.display)
			}
			stored := e.do("GET", path, nil).expect(http.StatusOK)
			if got := memberValues(stored); !slices.Equal(got, tt.members) {
				t.Errorf("stored members = %v, want %v", got, tt.members)
			}
		})
	}

	t.Run("errors", func(t *testing.T) {
		e, path := setup(t)
		e.createGroup("Other")
		e.do("PATCH", path, patchOp(op("add", "members", member("ghost")))).expectError(http.StatusBadRequest, "invalidValue")
		e.do("PATCH", path, patchOp(op("replace", "displayName", "other"))).expectError(http.StatusConflict, "uniqueness")
		e.do("PATCH", path, patchOp(op("remove", "displayName", nil))).expectError(http.StatusBadRequest, "invalidValue")
		e.do("PATCH", path, patchOp(op("replace", `members[value eq "u1"]`, "u2"))).expectError(http.StatusBadRequest, "invalidValue")
		e.do("PATCH", "/Groups/unknown", patchOp(op("add", "members", member("u1")))).expectError(http.StatusNotFound, "")
		g := e.do("GET", path, nil).expect(http.StatusOK)
		if got := memberValues(g); !slices.Equal(got, []string{"u1"}) {
			t.Errorf("members after failed patches = %v", got)
		}
	})
}

func want(t *testing.T, got, want any) {
	t.Helper()
	if got != want {
		t.Errorf("got %#v, want %#v", got, want)
	}
}
