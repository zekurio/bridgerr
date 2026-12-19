package scim

import (
	"testing"
	"time"
)

func testUserResource() map[string]any {
	return renderUser(User{
		ID:          "u1",
		ExternalID:  "Ext-1",
		UserName:    "Alice",
		DisplayName: "Alice Liddell",
		GivenName:   "Alice",
		FamilyName:  "Liddell",
		Email:       "Alice@Example.com",
		Active:      true,
		Groups:      []GroupRef{{ID: "g1", DisplayName: "Admins"}},
		Created:     time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC),
		Updated:     time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC),
	}, "https://x/scim/v2")
}

func TestFilterMatch(t *testing.T) {
	res := testUserResource()
	tests := []struct {
		filter string
		want   bool
	}{
		{`userName eq "alice"`, true}, // caseExact=false
		{`USERNAME EQ "ALICE"`, true}, // attribute names and operators are case-insensitive
		{`userName eq "bob"`, false},
		{`userName ne "bob"`, true},
		{`userName ne "alice"`, false},
		{`userName co "lic"`, true},
		{`userName sw "al"`, true},
		{`userName ew "CE"`, true},
		{`userName sw "li"`, false},
		{`userName gt "aaa"`, true},
		{`userName lt "aaa"`, false},
		{`userName ge "alice"`, true},
		{`userName le "alice"`, true},
		{`externalId eq "ext-1"`, false}, // caseExact=true
		{`externalId eq "Ext-1"`, true},
		{`id eq "u1"`, true},
		{`active eq true`, true},
		{`active eq false`, false},
		{`active ne false`, true},
		{`title pr`, false},
		{`displayName pr`, true},
		{`title eq null`, true},
		{`displayName eq null`, false},
		{`displayName ne null`, true},
		{`name.givenName eq "alice"`, true},
		{`name.familyName sw "Lid"`, true},
		{`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "Alice"`, true},
		{`urn:ietf:params:scim:schemas:core:2.0:User:name.givenName eq "Alice"`, true},
		{`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber pr`, false},
		{`emails.value eq "alice@example.com"`, true},
		{`emails eq "alice@example.com"`, true},
		{`emails co "example"`, true},
		{`emails[type eq "work"]`, true},
		{`emails[type eq "home"]`, false},
		{`emails[type eq "work" and primary eq true]`, true},
		{`emails[type eq "work" and primary eq false]`, false},
		{`emails[type eq "work" and value co "@example.com"]`, true},
		{`emails[type eq "work"].value eq "ALICE@example.com"`, true},
		{`emails[type eq "home"].value pr`, false},
		{`groups[value eq "g1"]`, true},
		{`groups[value eq "G1"]`, false},
		{`groups.display eq "admins"`, true},
		{`meta.resourceType eq "User"`, true},
		{`meta.created gt "2025-01-01T00:00:00Z"`, true},
		{`meta.created lt "2025-01-01T00:00:00Z"`, false},
		{`meta.lastModified ge "2025-06-01T00:00:00Z"`, true},
		{`meta.lastModified eq "2025-06-01T00:00:00.000Z"`, true},
		// Logical operators and precedence: and binds tighter than or.
		{`userName eq "bob" or userName eq "alice"`, true},
		{`userName eq "alice" and active eq false`, false},
		{`userName eq "alice" or userName eq "bob" and active eq false`, true},
		{`(userName eq "alice" or userName eq "bob") and active eq false`, false},
		{`userName eq "bob" and active eq true or displayName pr`, true},
		{`not (userName eq "alice")`, false},
		{`not(userName eq "bob")`, true},
		{`not (userName eq "bob") and not (active eq false)`, true},
		{`((userName eq "alice"))`, true},
		{`userName eq "a\"b"`, false},
		{`userName eq 5`, false},
	}
	for _, tt := range tests {
		t.Run(tt.filter, func(t *testing.T) {
			f, err := parseFilter(tt.filter)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := f.match(res, ""); got != tt.want {
				t.Fatalf("match = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFilterMatchGroupMembers(t *testing.T) {
	res := renderGroup(Group{ID: "g1", DisplayName: "Admins", MemberIDs: []string{"u1", "u2"}}, "", nil)
	for filter, want := range map[string]bool{
		`members[value eq "u2"]`:  true,
		`members[value eq "u3"]`:  false,
		`members.value eq "u1"`:   true,
		`members eq "u1"`:         true,
		`members pr`:              true,
		`displayName eq "admins"`: true,
	} {
		f, err := parseFilter(filter)
		if err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
		if got := f.match(res, ""); got != want {
			t.Errorf("%s: match = %v, want %v", filter, got, want)
		}
	}
	empty := renderGroup(Group{ID: "g2", DisplayName: "Empty"}, "", nil)
	f, _ := parseFilter(`members pr`)
	if f.match(empty, "") {
		t.Error("members pr matched an empty group")
	}
}

func TestFilterParseErrors(t *testing.T) {
	for _, filter := range []string{
		``,
		`   `,
		`userName`,
		`userName eq`,
		`userName foo "x"`,
		`userName eq "unterminated`,
		`userName eq bareword`,
		`(userName eq "x"`,
		`userName eq "x")`,
		`userName eq "x" and`,
		`userName eq "x" or or userName eq "y"`,
		`emails[type eq "work"`,
		`emails[type eq "work"]]`,
		`active gt true`,
		`title lt null`,
		`userName co 5`,
		`1abc eq "x"`,
		`name.given.name eq "x"`,
		`name.givenName[type eq "x"]`,
		`userName eq "x" userName eq "y"`,
		`and`,
		`[x eq "y"]`,
	} {
		if _, err := parseFilter(filter); err == nil {
			t.Errorf("parseFilter(%q) succeeded, want error", filter)
		}
	}
}

func TestParsePatchPath(t *testing.T) {
	tests := []struct {
		in       string
		attr     string
		sub      string
		urn      string
		filter   bool
		valueSub string
	}{
		{in: "active", attr: "active"},
		{in: "name.givenName", attr: "name", sub: "givenName"},
		{in: "urn:ietf:params:scim:schemas:core:2.0:User:name.familyName", urn: "urn:ietf:params:scim:schemas:core:2.0:User", attr: "name", sub: "familyName"},
		{in: `members[value eq "x"]`, attr: "members", filter: true},
		{in: `emails[type eq "work"].value`, attr: "emails", filter: true, valueSub: "value"},
		{in: `emails[type eq "work" and primary eq true].value`, attr: "emails", filter: true, valueSub: "value"},
	}
	for _, tt := range tests {
		p, err := parsePatchPath(tt.in)
		if err != nil {
			t.Fatalf("%s: %v", tt.in, err)
		}
		if p.attr.attr != tt.attr || p.attr.sub != tt.sub || p.attr.urn != tt.urn || (p.filter != nil) != tt.filter || p.sub != tt.valueSub {
			t.Errorf("%s: got %+v", tt.in, p)
		}
	}
	for _, bad := range []string{"", `members[`, `members[value eq "x"`, `members]`, `a b`, `name.givenName[x eq "y"]`, `emails[type eq "work"].`} {
		if _, err := parsePatchPath(bad); err == nil {
			t.Errorf("parsePatchPath(%q) succeeded, want error", bad)
		}
	}
}
