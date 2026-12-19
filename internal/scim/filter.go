package scim

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// This file implements the filter grammar of RFC 7644 §3.4.2.2 and the
// attribute path grammar shared by filters, sortBy, attributes and PATCH
// paths. Filters are evaluated against the generic map representation of a
// resource, with case-insensitive attribute names.

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokWord
	tokString
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
)

type token struct {
	kind tokenKind
	text string
	pos  int
}

func lex(s string) ([]token, error) {
	var toks []token
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			toks = append(toks, token{tokLParen, "(", i})
			i++
		case c == ')':
			toks = append(toks, token{tokRParen, ")", i})
			i++
		case c == '[':
			toks = append(toks, token{tokLBracket, "[", i})
			i++
		case c == ']':
			toks = append(toks, token{tokRBracket, "]", i})
			i++
		case c == '"':
			start := i
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(s) {
				return nil, fmt.Errorf("unterminated string at position %d", start)
			}
			i++
			var str string
			if err := json.Unmarshal([]byte(s[start:i]), &str); err != nil {
				return nil, fmt.Errorf("invalid string at position %d", start)
			}
			toks = append(toks, token{tokString, str, start})
		default:
			start := i
			for i < len(s) && !strings.ContainsRune(" \t\n\r()[]\"", rune(s[i])) {
				i++
			}
			toks = append(toks, token{tokWord, s[start:i], start})
		}
	}
	return append(toks, token{tokEOF, "", len(s)}), nil
}

// attrPath is `[URN ":"] attrName ["." subAttr]`.
type attrPath struct {
	urn  string
	attr string
	sub  string
}

func (p attrPath) String() string {
	s := p.attr
	if p.sub != "" {
		s += "." + p.sub
	}
	if p.urn != "" {
		s = p.urn + ":" + s
	}
	return s
}

func validAttrName(s string) bool {
	if s == "$ref" {
		return true
	}
	if s == "" {
		return false
	}
	for i, r := range s {
		alpha := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		if i == 0 && !alpha {
			return false
		}
		if !alpha && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func parseAttrPath(s string) (attrPath, error) {
	var p attrPath
	rest := s
	if len(s) > 4 && strings.EqualFold(s[:4], "urn:") {
		i := strings.LastIndexByte(s, ':')
		p.urn, rest = s[:i], s[i+1:]
	}
	attr, sub, hasSub := strings.Cut(rest, ".")
	if !validAttrName(attr) || (hasSub && !validAttrName(sub)) {
		return attrPath{}, fmt.Errorf("invalid attribute path %q", s)
	}
	p.attr, p.sub = attr, sub
	return p, nil
}

// isCoreSchema reports whether urn names one of the core resource schemas,
// whose attributes live at the top level of a resource.
func isCoreSchema(urn string) bool {
	return strings.EqualFold(urn, SchemaUser) || strings.EqualFold(urn, SchemaGroup)
}

// expr is a parsed filter.
type expr interface {
	// match evaluates the filter against a resource or, inside a value
	// path, against one element of the multi-valued attribute parent.
	match(res map[string]any, parent string) bool
}

type logExpr struct {
	and  bool
	l, r expr
}

func (e *logExpr) match(res map[string]any, parent string) bool {
	if e.and {
		return e.l.match(res, parent) && e.r.match(res, parent)
	}
	return e.l.match(res, parent) || e.r.match(res, parent)
}

type notExpr struct{ x expr }

func (e *notExpr) match(res map[string]any, parent string) bool { return !e.x.match(res, parent) }

// cmpExpr is `attrPath op value` or `attrPath pr`.
type cmpExpr struct {
	path attrPath
	op   string
	val  any // string, bool, float64 or nil
}

func (e *cmpExpr) match(res map[string]any, parent string) bool {
	return compareValues(lookupValues(res, e.path), e.op, e.val, qualify(parent, e.path))
}

// valuePathExpr is `attr[filter]`, optionally followed by `.sub op value`.
type valuePathExpr struct {
	path   attrPath
	filter expr
	sub    string
	op     string
	val    any
}

func (e *valuePathExpr) match(res map[string]any, _ string) bool {
	v, ok := lookupAttr(res, e.path)
	if !ok {
		return false
	}
	name := strings.ToLower(e.path.attr)
	for _, el := range asList(v) {
		m, ok := el.(map[string]any)
		if !ok || !e.filter.match(m, name) {
			continue
		}
		if e.op == "" {
			return true
		}
		sv, _ := getCI(m, e.sub)
		if compareValues(flatten(sv), e.op, e.val, name+"."+strings.ToLower(e.sub)) {
			return true
		}
	}
	return false
}

// qualify returns the lower-case dotted name of path relative to parent,
// used to look up attribute characteristics such as caseExact.
func qualify(parent string, p attrPath) string {
	n := strings.ToLower(p.attr)
	if p.sub != "" {
		n += "." + strings.ToLower(p.sub)
	}
	if parent != "" {
		n = parent + "." + n
	}
	return n
}

// caseExactAttrs lists the string attributes compared case-sensitively
// (RFC 7643 §4 and §8.7.1); all others are caseExact=false.
var caseExactAttrs = map[string]bool{
	"id": true, "externalid": true, "members.value": true, "members.$ref": true,
	"groups.value": true, "groups.$ref": true, "meta.location": true, "meta.version": true,
}

var dateAttrs = map[string]bool{"meta.created": true, "meta.lastmodified": true}

// getCI looks up key in m, preferring an exact match and falling back to a
// case-insensitive one.
func getCI(m map[string]any, key string) (any, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// lookupAttr resolves the top-level attribute of p (ignoring p.sub).
func lookupAttr(res map[string]any, p attrPath) (any, bool) {
	if p.urn != "" && !isCoreSchema(p.urn) {
		ext, ok := getCI(res, p.urn)
		m, isMap := ext.(map[string]any)
		if !ok || !isMap {
			return nil, false
		}
		res = m
	}
	return getCI(res, p.attr)
}

// lookupValues returns every value addressed by p, flattening multi-valued
// attributes. A complex multi-valued attribute addressed without a
// sub-attribute yields its elements' "value" sub-attributes.
func lookupValues(res map[string]any, p attrPath) []any {
	v, ok := lookupAttr(res, p)
	if !ok {
		return nil
	}
	sub := p.sub
	if sub == "" {
		if _, isList := v.([]any); isList {
			sub = "value"
		}
	}
	if sub == "" {
		return flatten(v)
	}
	var out []any
	for _, el := range asList(v) {
		if m, ok := el.(map[string]any); ok {
			if sv, ok := getCI(m, sub); ok {
				out = append(out, flatten(sv)...)
			}
		}
	}
	return out
}

func flatten(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	default:
		return []any{v}
	}
}

func asList(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	default:
		return []any{v}
	}
}

func present(vals []any) bool {
	for _, v := range vals {
		switch t := v.(type) {
		case nil:
		case string:
			if t != "" {
				return true
			}
		case map[string]any:
			if len(t) > 0 {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func compareValues(vals []any, op string, lit any, name string) bool {
	switch op {
	case "pr":
		return present(vals)
	case "ne":
		return !compareValues(vals, "eq", lit, name)
	}
	if lit == nil {
		// Only eq null reaches here: true when the attribute is unassigned.
		return !present(vals)
	}
	for _, v := range vals {
		if compareOne(v, op, lit, name) {
			return true
		}
	}
	return false
}

func compareOne(v any, op string, lit any, name string) bool {
	switch l := lit.(type) {
	case bool:
		b, ok := boolValue(v)
		return ok && op == "eq" && b == l
	case float64:
		var f float64
		switch t := v.(type) {
		case float64:
			f = t
		case int:
			f = float64(t)
		case json.Number:
			var err error
			if f, err = t.Float64(); err != nil {
				return false
			}
		default:
			return false
		}
		return ordered(op, cmpFloat(f, l))
	case string:
		s, ok := v.(string)
		if !ok {
			return false
		}
		if dateAttrs[name] && (op == "eq" || isOrdering(op)) {
			ta, errA := time.Parse(time.RFC3339Nano, s)
			tb, errB := time.Parse(time.RFC3339Nano, l)
			if errA == nil && errB == nil {
				return ordered(op, ta.Compare(tb))
			}
		}
		if !caseExactAttrs[name] {
			s, l = strings.ToLower(s), strings.ToLower(l)
		}
		switch op {
		case "co":
			return strings.Contains(s, l)
		case "sw":
			return strings.HasPrefix(s, l)
		case "ew":
			return strings.HasSuffix(s, l)
		default:
			return ordered(op, strings.Compare(s, l))
		}
	}
	return false
}

func isOrdering(op string) bool { return op == "gt" || op == "ge" || op == "lt" || op == "le" }

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func ordered(op string, c int) bool {
	switch op {
	case "eq":
		return c == 0
	case "gt":
		return c > 0
	case "ge":
		return c >= 0
	case "lt":
		return c < 0
	case "le":
		return c <= 0
	}
	return false
}

// boolValue accepts JSON booleans and the strings "true"/"false" in any
// case, which Microsoft Entra ID sends.
func boolValue(v any) (bool, bool) {
	switch t := v.(type) {
	case bool:
		return t, true
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

var compareOps = map[string]bool{
	"eq": true, "ne": true, "co": true, "sw": true, "ew": true,
	"gt": true, "ge": true, "lt": true, "le": true,
}

type parser struct {
	toks []token
	i    int
}

func (p *parser) peek() token { return p.toks[p.i] }

func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tokEOF {
		p.i++
	}
	return t
}

func (p *parser) isWord(fold string) bool {
	t := p.peek()
	return t.kind == tokWord && strings.EqualFold(t.text, fold)
}

func (p *parser) errorf(format string, args ...any) error {
	return fmt.Errorf("at position %d: %s", p.peek().pos, fmt.Sprintf(format, args...))
}

// parseFilter parses a filter expression. "and" binds tighter than "or".
func parseFilter(s string) (expr, error) {
	toks, err := lex(s)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	if p.peek().kind == tokEOF {
		return nil, fmt.Errorf("empty filter")
	}
	e, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, p.errorf("unexpected %q", p.peek().text)
	}
	return e, nil
}

func (p *parser) parseOr() (expr, error) {
	l, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.isWord("or") {
		p.next()
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l = &logExpr{and: false, l: l, r: r}
	}
	return l, nil
}

func (p *parser) parseAnd() (expr, error) {
	l, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.isWord("and") {
		p.next()
		r, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		l = &logExpr{and: true, l: l, r: r}
	}
	return l, nil
}

func (p *parser) parseUnary() (expr, error) {
	t := p.peek()
	switch t.kind {
	case tokLParen:
		p.next()
		e, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next().kind != tokRParen {
			return nil, p.errorf("expected \")\"")
		}
		return e, nil
	case tokWord:
		if strings.EqualFold(t.text, "not") && p.toks[p.i+1].kind == tokLParen {
			p.next()
			x, err := p.parseUnary()
			if err != nil {
				return nil, err
			}
			return &notExpr{x}, nil
		}
		return p.parseAttrExpr()
	case tokEOF:
		return nil, p.errorf("unexpected end of filter")
	}
	return nil, p.errorf("unexpected %q", t.text)
}

func (p *parser) parseAttrExpr() (expr, error) {
	t := p.next()
	path, err := parseAttrPath(t.text)
	if err != nil {
		return nil, err
	}
	if p.peek().kind == tokLBracket {
		if path.sub != "" {
			return nil, p.errorf("value filter after sub-attribute")
		}
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next().kind != tokRBracket {
			return nil, p.errorf("expected \"]\"")
		}
		vp := &valuePathExpr{path: path, filter: inner}
		// Not in the RFC grammar, but common: emails[type eq "work"].value eq "x".
		if nt := p.peek(); nt.kind == tokWord && strings.HasPrefix(nt.text, ".") {
			p.next()
			vp.sub = nt.text[1:]
			if !validAttrName(vp.sub) {
				return nil, fmt.Errorf("invalid sub-attribute %q", vp.sub)
			}
			vp.op, vp.val, err = p.parseOpValue()
			if err != nil {
				return nil, err
			}
		}
		return vp, nil
	}
	op, val, err := p.parseOpValue()
	if err != nil {
		return nil, err
	}
	return &cmpExpr{path: path, op: op, val: val}, nil
}

func (p *parser) parseOpValue() (string, any, error) {
	t := p.next()
	op := strings.ToLower(t.text)
	if t.kind != tokWord || (op != "pr" && !compareOps[op]) {
		return "", nil, fmt.Errorf("at position %d: expected operator, got %q", t.pos, t.text)
	}
	if op == "pr" {
		return op, nil, nil
	}
	v := p.next()
	var val any
	switch v.kind {
	case tokString:
		val = v.text
	case tokWord:
		switch strings.ToLower(v.text) {
		case "true":
			val = true
		case "false":
			val = false
		case "null":
			val = nil
		default:
			f, err := strconv.ParseFloat(v.text, 64)
			if err != nil {
				return "", nil, fmt.Errorf("at position %d: invalid comparison value %q", v.pos, v.text)
			}
			val = f
		}
	default:
		return "", nil, fmt.Errorf("at position %d: expected comparison value", v.pos)
	}
	switch val.(type) {
	case nil:
		if op != "eq" && op != "ne" {
			return "", nil, fmt.Errorf("operator %q cannot compare null", op)
		}
	case bool:
		if op != "eq" && op != "ne" {
			return "", nil, fmt.Errorf("operator %q cannot compare booleans", op)
		}
	case float64:
		if op == "co" || op == "sw" || op == "ew" {
			return "", nil, fmt.Errorf("operator %q requires a string", op)
		}
	}
	return op, val, nil
}

// patchPath is a PATCH target: `attrPath` or `attr[filter][.sub]`.
type patchPath struct {
	attr   attrPath
	filter expr
	sub    string // sub-attribute after a value filter
}

func parsePatchPath(s string) (*patchPath, error) {
	toks, err := lex(s)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	t := p.next()
	if t.kind != tokWord {
		return nil, fmt.Errorf("invalid path %q", s)
	}
	ap, err := parseAttrPath(t.text)
	if err != nil {
		return nil, err
	}
	pp := &patchPath{attr: ap}
	if p.peek().kind == tokLBracket {
		if ap.sub != "" {
			return nil, fmt.Errorf("invalid path %q", s)
		}
		p.next()
		pp.filter, err = p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next().kind != tokRBracket {
			return nil, fmt.Errorf("invalid path %q: expected \"]\"", s)
		}
		if nt := p.peek(); nt.kind == tokWord && strings.HasPrefix(nt.text, ".") {
			p.next()
			pp.sub = nt.text[1:]
			if !validAttrName(pp.sub) {
				return nil, fmt.Errorf("invalid path %q", s)
			}
		}
	}
	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("invalid path %q", s)
	}
	return pp, nil
}

// eqTemplate returns the attribute values a filter made only of `attr eq
// value` terms joined by "and" requires, so a PATCH that targets a missing
// element (emails[type eq "work"].value) can create it.
func eqTemplate(e expr) (map[string]any, bool) {
	switch t := e.(type) {
	case *cmpExpr:
		if t.op != "eq" || t.val == nil || t.path.sub != "" || t.path.urn != "" {
			return nil, false
		}
		return map[string]any{strings.ToLower(t.path.attr): t.val}, true
	case *logExpr:
		if !t.and {
			return nil, false
		}
		l, ok := eqTemplate(t.l)
		if !ok {
			return nil, false
		}
		r, ok := eqTemplate(t.r)
		if !ok {
			return nil, false
		}
		for k, v := range r {
			l[k] = v
		}
		return l, true
	}
	return nil, false
}
