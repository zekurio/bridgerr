package scim

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// listQuery holds the query parameters of RFC 7644 §3.4.2 (also used by
// POST .search and, for attributes/excludedAttributes, by GET /{id}).
type listQuery struct {
	filter     expr
	startIndex int // 1-based
	count      int
	sortBy     *attrPath
	descending bool
	attributes []attrPath
	excluded   []attrPath
}

// param looks up a query parameter case-insensitively.
func param(q url.Values, name string) (string, bool) {
	if v, ok := q[name]; ok && len(v) > 0 {
		return v[0], true
	}
	for k, v := range q {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0], true
		}
	}
	return "", false
}

func parseListQuery(q url.Values) (listQuery, error) {
	raw := map[string]any{}
	for _, name := range []string{"filter", "startIndex", "count", "sortBy", "sortOrder", "attributes", "excludedAttributes"} {
		if v, ok := param(q, name); ok {
			raw[strings.ToLower(name)] = v
		}
	}
	return parseQueryValues(raw)
}

// parseSearchRequest reads a SearchRequest body (after normalizeKeys).
func parseSearchRequest(body map[string]any) (listQuery, error) {
	return parseQueryValues(body)
}

func parseQueryValues(raw map[string]any) (listQuery, error) {
	q := listQuery{startIndex: 1, count: maxResults}
	if v, ok := raw["filter"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return q, badRequest(scimTypeInvalidFilter, "filter must be a string")
		}
		if strings.TrimSpace(s) != "" {
			f, err := parseFilter(s)
			if err != nil {
				return q, badRequest(scimTypeInvalidFilter, "%v", err)
			}
			q.filter = f
		}
	}
	if v, ok := raw["startindex"]; ok && v != nil {
		n, err := intValue(v)
		if err != nil {
			return q, badRequest(scimTypeInvalidValue, "startIndex must be an integer")
		}
		q.startIndex = max(n, 1)
	}
	if v, ok := raw["count"]; ok && v != nil {
		n, err := intValue(v)
		if err != nil {
			return q, badRequest(scimTypeInvalidValue, "count must be an integer")
		}
		q.count = min(max(n, 0), maxResults)
	}
	if v, ok := raw["sortby"]; ok && v != nil {
		s, _ := v.(string)
		if s = strings.TrimSpace(s); s != "" {
			p, err := parseAttrPath(s)
			if err != nil {
				return q, badRequest(scimTypeInvalidPath, "sortBy: %v", err)
			}
			q.sortBy = &p
		}
	}
	if v, ok := raw["sortorder"]; ok && v != nil {
		s, _ := v.(string)
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "", "ascending":
		case "descending":
			q.descending = true
		default:
			return q, badRequest(scimTypeInvalidValue, "sortOrder must be \"ascending\" or \"descending\"")
		}
	}
	var err error
	if q.attributes, err = attrList(raw["attributes"], "attributes"); err != nil {
		return q, err
	}
	if q.excluded, err = attrList(raw["excludedattributes"], "excludedAttributes"); err != nil {
		return q, err
	}
	return q, nil
}

func intValue(v any) (int, error) {
	switch t := v.(type) {
	case string:
		return strconv.Atoi(strings.TrimSpace(t))
	case json.Number:
		n, err := t.Int64()
		return int(n), err
	case float64:
		return int(t), nil
	}
	return 0, strconv.ErrSyntax
}

// attrList parses a comma-separated string or a JSON array of attribute paths.
func attrList(v any, name string) ([]attrPath, error) {
	var items []string
	switch t := v.(type) {
	case nil:
	case string:
		items = strings.Split(t, ",")
	case []any:
		for _, el := range t {
			s, ok := el.(string)
			if !ok {
				return nil, badRequest(scimTypeInvalidValue, "%s must contain strings", name)
			}
			items = append(items, strings.Split(s, ",")...)
		}
	default:
		return nil, badRequest(scimTypeInvalidValue, "%s must be a string or an array", name)
	}
	var out []attrPath
	for _, s := range items {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := parseAttrPath(s)
		if err != nil {
			return nil, badRequest(scimTypeInvalidPath, "%s: %v", name, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// apply filters, sorts, paginates and projects resources (already in the
// default order) into a ListResponse.
func (q listQuery) apply(all []map[string]any) map[string]any {
	matched := all
	if q.filter != nil {
		matched = make([]map[string]any, 0, len(all))
		for _, res := range all {
			if q.filter.match(res, "") {
				matched = append(matched, res)
			}
		}
	}
	if q.sortBy != nil {
		sortResources(matched, *q.sortBy, q.descending)
	}
	total := len(matched)
	start := min(q.startIndex-1, total)
	end := min(start+q.count, total)
	page := make([]any, 0, end-start)
	for _, res := range matched[start:end] {
		page = append(page, project(res, q.attributes, q.excluded))
	}
	return map[string]any{
		"schemas":      []any{SchemaListResponse},
		"totalResults": total,
		"startIndex":   q.startIndex,
		"itemsPerPage": len(page),
		"Resources":    page,
	}
}

func sortByCreated[T any](s []T, key func(T) (int64, string)) {
	slices.SortStableFunc(s, func(a, b T) int {
		ta, ia := key(a)
		tb, ib := key(b)
		return cmp.Or(cmp.Compare(ta, tb), strings.Compare(ia, ib))
	})
}

// sortResources orders by the first value of path. Resources without a
// value sort last in either direction; ties keep the default order.
func sortResources(res []map[string]any, path attrPath, desc bool) {
	name := qualify("", path)
	key := func(m map[string]any) (any, bool) {
		vals := lookupValues(m, path)
		for _, v := range vals {
			if v != nil && v != "" {
				return v, true
			}
		}
		return nil, false
	}
	slices.SortStableFunc(res, func(a, b map[string]any) int {
		va, okA := key(a)
		vb, okB := key(b)
		switch {
		case !okA && !okB:
			return 0
		case !okA:
			return 1
		case !okB:
			return -1
		}
		c := compareSortValues(va, vb, name)
		if desc {
			c = -c
		}
		return c
	})
}

func compareSortValues(a, b any, name string) int {
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		if !ok {
			return 0
		}
		if dateAttrs[name] {
			ta, errA := time.Parse(timeFormat, x)
			tb, errB := time.Parse(timeFormat, y)
			if errA == nil && errB == nil {
				return ta.Compare(tb)
			}
		}
		if !caseExactAttrs[name] {
			x, y = strings.ToLower(x), strings.ToLower(y)
		}
		return strings.Compare(x, y)
	case bool:
		y, ok := b.(bool)
		if !ok || x == y {
			return 0
		}
		if !x {
			return -1
		}
		return 1
	}
	return 0
}

// alwaysReturned attributes survive attributes/excludedAttributes.
var alwaysReturned = map[string]bool{"schemas": true, "id": true, "meta": true}

// project applies the attributes / excludedAttributes parameters
// (RFC 7644 §3.9). attributes wins when both are given.
func project(res map[string]any, attrs, excluded []attrPath) map[string]any {
	if len(attrs) == 0 && len(excluded) == 0 {
		return res
	}
	out := make(map[string]any, len(res))
	if len(attrs) > 0 {
		for k, v := range res {
			if alwaysReturned[strings.ToLower(k)] {
				out[k] = v
			}
		}
		for _, p := range attrs {
			if p.urn != "" && !isCoreSchema(p.urn) {
				continue
			}
			key, v, ok := findKey(res, p.attr)
			if !ok {
				continue
			}
			if p.sub == "" {
				out[key] = v
				continue
			}
			out[key] = pickSub(out[key], v, p.sub)
		}
		return out
	}
	maps.Copy(out, res)
	for _, p := range excluded {
		if p.urn != "" && !isCoreSchema(p.urn) {
			continue
		}
		key, v, ok := findKey(out, p.attr)
		if !ok || alwaysReturned[strings.ToLower(key)] {
			continue
		}
		if p.sub == "" {
			delete(out, key)
			continue
		}
		out[key] = dropSub(v, p.sub)
	}
	return out
}

func findKey(m map[string]any, name string) (string, any, bool) {
	if v, ok := m[name]; ok {
		return name, v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return k, v, true
		}
	}
	return "", nil, false
}

// pickSub adds sub-attribute sub of src to dst (the partial projection so far).
func pickSub(dst, src any, sub string) any {
	switch s := src.(type) {
	case map[string]any:
		d, _ := dst.(map[string]any)
		if d == nil {
			d = map[string]any{}
		}
		if k, v, ok := findKey(s, sub); ok {
			d[k] = v
		}
		return d
	case []any:
		d, _ := dst.([]any)
		if len(d) != len(s) {
			d = make([]any, len(s))
		}
		for i, el := range s {
			d[i] = pickSub(d[i], el, sub)
		}
		return d
	}
	return dst
}

func dropSub(v any, sub string) any {
	switch t := v.(type) {
	case map[string]any:
		c := maps.Clone(t)
		if k, _, ok := findKey(c, sub); ok {
			delete(c, k)
		}
		return c
	case []any:
		c := make([]any, len(t))
		for i, el := range t {
			c[i] = dropSub(el, sub)
		}
		return c
	}
	return v
}
