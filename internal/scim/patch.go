package scim

import (
	"maps"
	"reflect"
	"strings"
)

// PATCH (RFC 7644 §3.5.2) is applied to a lower-case keyed map holding the
// writable attributes of the current resource. The result is decoded back
// into the domain type and stored with a Replace call.

type patchOp struct {
	op    string // "add", "replace" or "remove"
	path  string
	value any
}

// schemaInfo describes the attributes PATCH may touch on a resource type.
type schemaInfo struct {
	// writable are the attributes the backend stores; operations on other
	// attributes (extensions, unsupported core attributes) are ignored.
	writable map[string]bool
	// multi are the multi-valued attributes among writable.
	multi map[string]bool
}

var (
	userSchemaInfo = &schemaInfo{
		writable: map[string]bool{"username": true, "externalid": true, "displayname": true, "name": true, "emails": true, "active": true},
		multi:    map[string]bool{"emails": true},
	}
	groupSchemaInfo = &schemaInfo{
		writable: map[string]bool{"displayname": true, "externalid": true, "members": true},
		multi:    map[string]bool{"members": true},
	}
)

// decodePatch validates a PatchOp body that has been through normalizeKeys.
func decodePatch(body map[string]any) ([]patchOp, error) {
	raw, ok := body["operations"]
	if !ok {
		return nil, badRequest(scimTypeInvalidSyntax, "PatchOp requires \"Operations\"")
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, badRequest(scimTypeInvalidSyntax, "\"Operations\" must be an array")
	}
	ops := make([]patchOp, 0, len(list))
	for i, el := range list {
		m, ok := el.(map[string]any)
		if !ok {
			return nil, badRequest(scimTypeInvalidSyntax, "operation %d must be an object", i)
		}
		name, _ := m["op"].(string)
		op := patchOp{op: strings.ToLower(strings.TrimSpace(name)), value: m["value"]}
		switch op.op {
		case "add", "replace", "remove":
		default:
			return nil, badRequest(scimTypeInvalidSyntax, "operation %d: unsupported op %q", i, name)
		}
		if p, ok := m["path"]; ok && p != nil {
			s, ok := p.(string)
			if !ok {
				return nil, badRequest(scimTypeInvalidPath, "operation %d: path must be a string", i)
			}
			op.path = strings.TrimSpace(s)
		}
		ops = append(ops, op)
	}
	return ops, nil
}

func applyPatch(res map[string]any, ops []patchOp, info *schemaInfo) error {
	for _, op := range ops {
		if err := applyOp(res, op, info); err != nil {
			return err
		}
	}
	return nil
}

func applyOp(res map[string]any, op patchOp, info *schemaInfo) error {
	if op.path == "" {
		if op.op == "remove" {
			return badRequest(scimTypeNoTarget, "remove requires a path")
		}
		obj, ok := op.value.(map[string]any)
		if !ok {
			return badRequest(scimTypeInvalidValue, "%s without a path requires an object value", op.op)
		}
		// Each key is itself a path: "name.givenName", URN-prefixed
		// attributes and even value paths are accepted.
		for k, v := range obj {
			pp, err := parsePatchPath(k)
			if err != nil {
				continue // extension schema objects and other non-paths
			}
			if err := applyPath(res, op.op, pp, v, info); err != nil {
				return err
			}
		}
		return nil
	}
	pp, err := parsePatchPath(op.path)
	if err != nil {
		return badRequest(scimTypeInvalidPath, "%v", err)
	}
	return applyPath(res, op.op, pp, op.value, info)
}

func applyPath(res map[string]any, op string, pp *patchPath, value any, info *schemaInfo) error {
	if pp.attr.urn != "" && !isCoreSchema(pp.attr.urn) {
		return nil // extension attributes are not stored
	}
	attr := strings.ToLower(pp.attr.attr)
	if !info.writable[attr] {
		return nil // read-only (id, meta, groups, schemas) or unsupported
	}
	if pp.filter != nil {
		return applyFiltered(res, op, attr, pp.filter, strings.ToLower(pp.sub), value)
	}
	if pp.attr.sub != "" {
		applySub(res, op, attr, strings.ToLower(pp.attr.sub), value, info.multi[attr])
		return nil
	}
	applyAttr(res, op, attr, value, info.multi[attr])
	return nil
}

func applyAttr(res map[string]any, op, attr string, value any, multi bool) {
	cur := res[attr]
	switch op {
	case "remove":
		if multi && value != nil {
			res[attr] = removeItems(asList(cur), asList(value))
			return
		}
		delete(res, attr)
	case "add":
		switch {
		case value == nil:
		case multi:
			res[attr] = mergeItems(asList(cur), asList(value))
		default:
			setOrMerge(res, attr, value)
		}
	case "replace":
		switch {
		case value == nil:
			delete(res, attr)
		case multi:
			res[attr] = mergeItems(nil, asList(value))
		default:
			setOrMerge(res, attr, value)
		}
	}
}

// setOrMerge sets res[key], merging sub-attributes into an existing complex
// value as RFC 7644 §3.5.2.1/§3.5.2.3 require.
func setOrMerge(res map[string]any, key string, value any) {
	cur, curOK := res[key].(map[string]any)
	val, valOK := value.(map[string]any)
	if curOK && valOK {
		maps.Copy(cur, val)
		return
	}
	if valOK {
		value = maps.Clone(val)
	}
	res[key] = value
}

func applySub(res map[string]any, op, attr, sub string, value any, multi bool) {
	if multi {
		// "emails.value" without a filter addresses every element.
		list := complexItems(asList(res[attr]))
		if op == "remove" {
			for _, el := range list {
				delete(el.(map[string]any), sub)
			}
			res[attr] = list
			return
		}
		if len(list) == 0 {
			list = []any{map[string]any{}}
		}
		for _, el := range list {
			setSub(el.(map[string]any), sub, value)
		}
		res[attr] = list
		return
	}
	m, ok := res[attr].(map[string]any)
	if !ok {
		if op == "remove" {
			return
		}
		m = map[string]any{}
		res[attr] = m
	}
	if op == "remove" {
		delete(m, sub)
		return
	}
	setSub(m, sub, value)
}

func setSub(m map[string]any, sub string, value any) {
	if value == nil {
		delete(m, sub)
		return
	}
	setOrMerge(m, sub, value)
}

func applyFiltered(res map[string]any, op, attr string, filter expr, sub string, value any) error {
	list := complexItems(asList(res[attr]))
	var idx []int
	for i, el := range list {
		if filter.match(el.(map[string]any), attr) {
			idx = append(idx, i)
		}
	}
	if op == "remove" {
		// Removing something that is not there succeeds: membership
		// removal must be idempotent.
		if sub == "" {
			kept := list[:0:0]
			for i, el := range list {
				if !containsInt(idx, i) {
					kept = append(kept, el)
				}
			}
			res[attr] = kept
			return nil
		}
		for _, i := range idx {
			delete(list[i].(map[string]any), sub)
		}
		res[attr] = list
		return nil
	}
	if len(idx) == 0 {
		// Entra ID replaces emails[type eq "work"].value on users that have
		// no such email yet; create the element the filter describes.
		tmpl, ok := eqTemplate(filter)
		if !ok {
			return badRequest(scimTypeNoTarget, "no %s value matches the filter", attr)
		}
		list = append(list, tmpl)
		idx = []int{len(list) - 1}
	}
	for _, i := range idx {
		el := list[i].(map[string]any)
		switch {
		case sub != "":
			setSub(el, sub, value)
		case value == nil:
		default:
			v, ok := value.(map[string]any)
			if !ok {
				return badRequest(scimTypeInvalidValue, "value for %s[...] must be an object", attr)
			}
			maps.Copy(el, v)
		}
		if p, _ := boolValue(el["primary"]); p {
			clearPrimary(list, el)
		}
	}
	res[attr] = list
	return nil
}

func containsInt(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// complexItems copies a multi-valued attribute, wrapping bare values (e.g.
// "members": ["id"]) as {"value": ...} and dropping nulls.
func complexItems(list []any) []any {
	out := make([]any, 0, len(list))
	for _, el := range list {
		switch e := el.(type) {
		case nil:
		case map[string]any:
			out = append(out, maps.Clone(e))
		default:
			out = append(out, map[string]any{"value": e})
		}
	}
	return out
}

// mergeItems adds items to list. An item whose "value" equals an existing
// element's is merged into it instead of appended, so adding an existing
// member or email is a no-op.
func mergeItems(list, items []any) []any {
	list = complexItems(list)
	for _, it := range complexItems(items) {
		item := it.(map[string]any)
		target, merged := item, false
		if v, ok := item["value"]; ok {
			for _, el := range list {
				if e := el.(map[string]any); reflect.DeepEqual(e["value"], v) {
					maps.Copy(e, item)
					target, merged = e, true
					break
				}
			}
		}
		if !merged {
			list = append(list, item)
		}
		if p, _ := boolValue(target["primary"]); p {
			clearPrimary(list, target)
		}
	}
	return list
}

// removeItems drops the elements of list that match an item by "value", or
// entirely when the item has no "value".
func removeItems(list, items []any) []any {
	list = complexItems(list)
	rm := complexItems(items)
	kept := list[:0:0]
outer:
	for _, el := range list {
		e := el.(map[string]any)
		for _, it := range rm {
			item := it.(map[string]any)
			if v, ok := item["value"]; ok {
				if reflect.DeepEqual(e["value"], v) {
					continue outer
				}
			} else if reflect.DeepEqual(e, item) {
				continue outer
			}
		}
		kept = append(kept, el)
	}
	return kept
}

func clearPrimary(list []any, keep map[string]any) {
	for _, el := range list {
		e := el.(map[string]any)
		if reflect.ValueOf(e).Pointer() != reflect.ValueOf(keep).Pointer() {
			if _, ok := e["primary"]; ok {
				e["primary"] = false
			}
		}
	}
}
