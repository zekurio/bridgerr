package scim

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Schema and message URNs used on the wire.
const (
	SchemaUser            = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup           = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaListResponse    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaSearchRequest   = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
	SchemaPatchOp         = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaError           = "urn:ietf:params:scim:api:messages:2.0:Error"
	schemaSPConfig        = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	schemaResourceType    = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema          = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	MediaType             = "application/scim+json"
	timeFormat            = time.RFC3339Nano
	emailTypeWork         = "work"
	memberTypeUser        = "User"
	groupMembershipDirect = "direct"
)

// The renderers below produce the generic map representation that is both
// serialized as the response and used for filtering, sorting and attribute
// projection. Optional attributes without a value are omitted.

func renderUser(u User, base string) map[string]any {
	m := map[string]any{
		"schemas":  []any{SchemaUser},
		"id":       u.ID,
		"userName": u.UserName,
		"active":   u.Active,
	}
	if u.ExternalID != "" {
		m["externalId"] = u.ExternalID
	}
	if u.DisplayName != "" {
		m["displayName"] = u.DisplayName
	}
	if u.GivenName != "" || u.FamilyName != "" {
		name := map[string]any{
			"formatted": strings.TrimSpace(u.GivenName + " " + u.FamilyName),
		}
		if u.GivenName != "" {
			name["givenName"] = u.GivenName
		}
		if u.FamilyName != "" {
			name["familyName"] = u.FamilyName
		}
		m["name"] = name
	}
	if u.Email != "" {
		m["emails"] = []any{map[string]any{"value": u.Email, "type": emailTypeWork, "primary": true}}
	}
	if len(u.Groups) > 0 {
		groups := make([]any, 0, len(u.Groups))
		for _, g := range u.Groups {
			ref := map[string]any{
				"value": g.ID,
				"$ref":  resourceURL(base, "Groups", g.ID),
				"type":  groupMembershipDirect,
			}
			if g.DisplayName != "" {
				ref["display"] = g.DisplayName
			}
			groups = append(groups, ref)
		}
		m["groups"] = groups
	}
	m["meta"] = renderMeta("User", resourceURL(base, "Users", u.ID), u.Created, u.Updated, userVersion(u))
	return m
}

// renderGroup renders g. names maps user IDs to display names for
// members[].display and may be nil.
func renderGroup(g Group, base string, names map[string]string) map[string]any {
	// members is always present, even when empty: Pocket ID treats a group
	// listed without members as "unknown" and rewrites it on every sync.
	members := make([]any, 0, len(g.MemberIDs))
	for _, id := range g.MemberIDs {
		mem := map[string]any{
			"value": id,
			"$ref":  resourceURL(base, "Users", id),
			"type":  memberTypeUser,
		}
		if n := names[id]; n != "" {
			mem["display"] = n
		}
		members = append(members, mem)
	}
	m := map[string]any{
		"schemas":     []any{SchemaGroup},
		"id":          g.ID,
		"displayName": g.DisplayName,
		"members":     members,
	}
	if g.ExternalID != "" {
		m["externalId"] = g.ExternalID
	}
	m["meta"] = renderMeta("Group", resourceURL(base, "Groups", g.ID), g.Created, g.Updated, groupVersion(g))
	return m
}

func renderMeta(resourceType, location string, created, updated time.Time, version string) map[string]any {
	meta := map[string]any{
		"resourceType": resourceType,
		"location":     location,
		"version":      version,
	}
	if !created.IsZero() {
		meta["created"] = created.UTC().Format(timeFormat)
	}
	if !updated.IsZero() {
		meta["lastModified"] = updated.UTC().Format(timeFormat)
	} else if !created.IsZero() {
		meta["lastModified"] = created.UTC().Format(timeFormat)
	}
	return meta
}

func resourceURL(base, endpoint, id string) string {
	return base + "/" + endpoint + "/" + url.PathEscape(id)
}

// userVersion is a weak ETag over every attribute the resource exposes.
func userVersion(u User) string {
	h := sha256.New()
	fmt.Fprintf(h, "%q|%q|%q|%q|%q|%q|%q|%t|%d|%d", u.ID, u.ExternalID, u.UserName,
		u.DisplayName, u.GivenName, u.FamilyName, u.Email, u.Active,
		u.Created.UnixNano(), u.Updated.UnixNano())
	for _, g := range u.Groups {
		fmt.Fprintf(h, "|%q=%q", g.ID, g.DisplayName)
	}
	return `W/"` + hex.EncodeToString(h.Sum(nil)[:12]) + `"`
}

func groupVersion(g Group) string {
	h := sha256.New()
	fmt.Fprintf(h, "%q|%q|%q|%d|%d", g.ID, g.ExternalID, g.DisplayName, g.Created.UnixNano(), g.Updated.UnixNano())
	ids := slices.Clone(g.MemberIDs)
	slices.Sort(ids)
	for _, id := range ids {
		fmt.Fprintf(h, "|%q", id)
	}
	return `W/"` + hex.EncodeToString(h.Sum(nil)[:12]) + `"`
}

// Input decoding. Request bodies are normalized to lower-case keys first
// (attribute names are case-insensitive), so lookups here use lower case.

// normalizeKeys returns a deep copy of v with every object key lower-cased.
func normalizeKeys(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, val := range t {
			m[strings.ToLower(k)] = normalizeKeys(val)
		}
		return m
	case []any:
		l := make([]any, len(t))
		for i, val := range t {
			l[i] = normalizeKeys(val)
		}
		return l
	}
	return v
}

func stringAttr(m map[string]any, key string) (string, bool, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", false, nil
	}
	s, isStr := v.(string)
	if !isStr {
		return "", true, badRequest(scimTypeInvalidValue, "attribute %q must be a string", key)
	}
	return s, true, nil
}

// userInput is a decoded User body plus which optional attributes were set.
type userInput struct {
	User
	hasID, hasExternalID, hasActive bool
}

func decodeUser(m map[string]any) (userInput, error) {
	var in userInput
	var err error
	if in.ID, in.hasID, err = stringAttr(m, "id"); err != nil {
		return in, err
	}
	if in.ExternalID, in.hasExternalID, err = stringAttr(m, "externalid"); err != nil {
		return in, err
	}
	if in.UserName, _, err = stringAttr(m, "username"); err != nil {
		return in, err
	}
	if in.DisplayName, _, err = stringAttr(m, "displayname"); err != nil {
		return in, err
	}
	switch name := m["name"].(type) {
	case nil:
	case map[string]any:
		if in.GivenName, _, err = stringAttr(name, "givenname"); err != nil {
			return in, err
		}
		if in.FamilyName, _, err = stringAttr(name, "familyname"); err != nil {
			return in, err
		}
	default:
		return in, badRequest(scimTypeInvalidValue, "attribute \"name\" must be an object")
	}
	if in.Email, err = primaryEmail(m["emails"]); err != nil {
		return in, err
	}
	if v, ok := m["active"]; ok && v != nil {
		b, ok := boolValue(v)
		if !ok {
			return in, badRequest(scimTypeInvalidValue, "attribute \"active\" must be a boolean")
		}
		in.Active, in.hasActive = b, true
	}
	return in, nil
}

// primaryEmail returns the value of the primary email, or of the first one
// when none is marked primary.
func primaryEmail(v any) (string, error) {
	var first string
	for _, el := range asList(v) {
		var value string
		var primary bool
		switch e := el.(type) {
		case string:
			value = e
		case map[string]any:
			s, _, err := stringAttr(e, "value")
			if err != nil {
				return "", err
			}
			value = s
			primary, _ = boolValue(e["primary"])
		case nil:
			continue
		default:
			return "", badRequest(scimTypeInvalidValue, "attribute \"emails\" must contain objects")
		}
		if value == "" {
			continue
		}
		if primary {
			return value, nil
		}
		if first == "" {
			first = value
		}
	}
	return first, nil
}

type groupInput struct {
	Group
	hasID, hasExternalID bool
}

func decodeGroup(m map[string]any) (groupInput, error) {
	var in groupInput
	var err error
	if in.ID, in.hasID, err = stringAttr(m, "id"); err != nil {
		return in, err
	}
	if in.ExternalID, in.hasExternalID, err = stringAttr(m, "externalid"); err != nil {
		return in, err
	}
	if in.DisplayName, _, err = stringAttr(m, "displayname"); err != nil {
		return in, err
	}
	in.MemberIDs, err = memberIDs(m["members"])
	return in, err
}

// memberIDs extracts the deduplicated member values in order.
func memberIDs(v any) ([]string, error) {
	ids := []string{}
	seen := map[string]bool{}
	for _, el := range asList(v) {
		var id string
		switch e := el.(type) {
		case nil:
			continue
		case string:
			id = e
		case map[string]any:
			s, _, err := stringAttr(e, "value")
			if err != nil {
				return nil, err
			}
			id = s
		default:
			return nil, badRequest(scimTypeInvalidValue, "attribute \"members\" must contain objects")
		}
		if id == "" {
			return nil, badRequest(scimTypeInvalidValue, "group member without \"value\"")
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// userPatchBase is the writable part of u in the lower-case shape PATCH
// operations are applied to.
func userPatchBase(u User) map[string]any {
	m := map[string]any{"username": u.UserName, "active": u.Active}
	if u.ExternalID != "" {
		m["externalid"] = u.ExternalID
	}
	if u.DisplayName != "" {
		m["displayname"] = u.DisplayName
	}
	if u.GivenName != "" || u.FamilyName != "" {
		name := map[string]any{}
		if u.GivenName != "" {
			name["givenname"] = u.GivenName
		}
		if u.FamilyName != "" {
			name["familyname"] = u.FamilyName
		}
		m["name"] = name
	}
	if u.Email != "" {
		m["emails"] = []any{map[string]any{"value": u.Email, "type": emailTypeWork, "primary": true}}
	}
	return m
}

func groupPatchBase(g Group) map[string]any {
	members := make([]any, 0, len(g.MemberIDs))
	for _, id := range g.MemberIDs {
		members = append(members, map[string]any{"value": id})
	}
	m := map[string]any{"displayname": g.DisplayName, "members": members}
	if g.ExternalID != "" {
		m["externalid"] = g.ExternalID
	}
	return m
}

func sameUser(a, b User) bool {
	return a.ExternalID == b.ExternalID && a.UserName == b.UserName &&
		a.DisplayName == b.DisplayName && a.GivenName == b.GivenName &&
		a.FamilyName == b.FamilyName && a.Email == b.Email && a.Active == b.Active
}

func sameGroup(a, b Group) bool {
	if a.ExternalID != b.ExternalID || a.DisplayName != b.DisplayName || len(a.MemberIDs) != len(b.MemberIDs) {
		return false
	}
	x, y := slices.Clone(a.MemberIDs), slices.Clone(b.MemberIDs)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
