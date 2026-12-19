package scim

import (
	"net/http"
	"net/url"
	"strings"
)

// Discovery endpoints (RFC 7644 §4). They declare exactly what this package
// implements.

func serviceProviderConfig(base string) map[string]any {
	return map[string]any{
		"schemas":          []any{schemaSPConfig},
		"documentationUri": "https://www.rfc-editor.org/rfc/rfc7644",
		"patch":            map[string]any{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": maxResults},
		"changePassword":   map[string]any{"supported": false},
		"sort":             map[string]any{"supported": true},
		"etag":             map[string]any{"supported": true},
		"authenticationSchemes": []any{map[string]any{
			"type":        "oauthbearertoken",
			"name":        "OAuth Bearer Token",
			"description": "Authentication with a static bearer token in the Authorization header",
			"specUri":     "https://www.rfc-editor.org/rfc/rfc6750",
			"primary":     true,
		}},
		"meta": map[string]any{
			"resourceType": "ServiceProviderConfig",
			"location":     base + "/ServiceProviderConfig",
		},
	}
}

type attrDef struct {
	name, typ            string
	multi, required      bool
	caseExact            bool
	mutability, returned string
	uniqueness           string
	canonical            []string
	referenceTypes       []string
	subs                 []attrDef
}

func (a attrDef) render() map[string]any {
	m := map[string]any{
		"name":        a.name,
		"type":        a.typ,
		"multiValued": a.multi,
		"required":    a.required,
		"caseExact":   a.caseExact,
		"mutability":  orDefault(a.mutability, "readWrite"),
		"returned":    orDefault(a.returned, "default"),
		"uniqueness":  orDefault(a.uniqueness, "none"),
	}
	if a.typ == "complex" {
		delete(m, "caseExact")
		delete(m, "uniqueness")
		subs := make([]any, len(a.subs))
		for i, s := range a.subs {
			subs[i] = s.render()
		}
		m["subAttributes"] = subs
	}
	if len(a.canonical) > 0 {
		m["canonicalValues"] = toAny(a.canonical)
	}
	if len(a.referenceTypes) > 0 {
		m["referenceTypes"] = toAny(a.referenceTypes)
	}
	return m
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

var userAttrs = []attrDef{
	{name: "userName", typ: "string", required: true, uniqueness: "server"},
	{name: "name", typ: "complex", subs: []attrDef{
		{name: "formatted", typ: "string", mutability: "readOnly"},
		{name: "familyName", typ: "string"},
		{name: "givenName", typ: "string"},
	}},
	{name: "displayName", typ: "string"},
	{name: "active", typ: "boolean"},
	{name: "emails", typ: "complex", multi: true, subs: []attrDef{
		{name: "value", typ: "string"},
		{name: "type", typ: "string", canonical: []string{"work", "home", "other"}},
		{name: "primary", typ: "boolean"},
	}},
	{name: "groups", typ: "complex", multi: true, mutability: "readOnly", subs: []attrDef{
		{name: "value", typ: "string", caseExact: true, mutability: "readOnly"},
		{name: "$ref", typ: "reference", caseExact: true, mutability: "readOnly", referenceTypes: []string{"Group"}},
		{name: "display", typ: "string", mutability: "readOnly"},
		{name: "type", typ: "string", mutability: "readOnly", canonical: []string{"direct", "indirect"}},
	}},
}

var groupAttrs = []attrDef{
	{name: "displayName", typ: "string", required: true, uniqueness: "server"},
	{name: "members", typ: "complex", multi: true, subs: []attrDef{
		{name: "value", typ: "string", caseExact: true, mutability: "immutable"},
		{name: "$ref", typ: "reference", caseExact: true, mutability: "immutable", referenceTypes: []string{"User"}},
		{name: "display", typ: "string", mutability: "readOnly"},
		{name: "type", typ: "string", mutability: "immutable", canonical: []string{"User"}},
	}},
}

func schemaResource(base, id, name, desc string, attrs []attrDef) map[string]any {
	list := make([]any, len(attrs))
	for i, a := range attrs {
		list[i] = a.render()
	}
	return map[string]any{
		"schemas":     []any{schemaSchema},
		"id":          id,
		"name":        name,
		"description": desc,
		"attributes":  list,
		"meta": map[string]any{
			"resourceType": "Schema",
			"location":     base + "/Schemas/" + url.PathEscape(id),
		},
	}
}

func schemas(base string) []map[string]any {
	return []map[string]any{
		schemaResource(base, SchemaUser, "User", "User Account", userAttrs),
		schemaResource(base, SchemaGroup, "Group", "Group", groupAttrs),
	}
}

func resourceTypes(base string) []map[string]any {
	rt := func(name, endpoint, desc, schema string) map[string]any {
		return map[string]any{
			"schemas":     []any{schemaResourceType},
			"id":          name,
			"name":        name,
			"endpoint":    endpoint,
			"description": desc,
			"schema":      schema,
			"meta": map[string]any{
				"resourceType": "ResourceType",
				"location":     base + "/ResourceTypes/" + name,
			},
		}
	}
	return []map[string]any{
		rt("User", "/Users", "User Account", SchemaUser),
		rt("Group", "/Groups", "Group", SchemaGroup),
	}
}

func (h *handler) serveSchemas(w http.ResponseWriter, r *http.Request, rest []string) {
	h.serveDiscoveryList(w, rest, schemas(h.base(r)))
}

func (h *handler) serveResourceTypes(w http.ResponseWriter, r *http.Request, rest []string) {
	h.serveDiscoveryList(w, rest, resourceTypes(h.base(r)))
}

func (h *handler) serveDiscoveryList(w http.ResponseWriter, rest []string, items []map[string]any) {
	if len(rest) == 1 {
		for _, it := range items {
			if strings.EqualFold(it["id"].(string), rest[0]) {
				h.writeJSON(w, http.StatusOK, it)
				return
			}
		}
		h.writeError(w, &httpError{status: http.StatusNotFound, detail: "unknown " + rest[0]})
		return
	}
	res := make([]any, len(items))
	for i, it := range items {
		res[i] = it
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"schemas":      []any{SchemaListResponse},
		"totalResults": len(items),
		"startIndex":   1,
		"itemsPerPage": len(items),
		"Resources":    res,
	})
}
