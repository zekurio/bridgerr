package scenario

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/zekurio/bridgerr/internal/connector"
)

// CallExpect is a call the hook has to make. Match, Method and Path pick it
// out as they do in fixtures; the rest is what it has to carry.
type CallExpect struct {
	// Conn is only needed when several connections get similar calls.
	Conn   string `yaml:"conn"`
	Match  string `yaml:"match"`
	Params []any  `yaml:"params"`

	Method string         `yaml:"method"`
	Path   string         `yaml:"path"`
	JSON   any            `yaml:"json"`
	Form   map[string]any `yaml:"form"`

	match, path *regexp.Regexp
}

func (c *CallExpect) compile() (err error) {
	isSQL := c.Match != "" || c.Params != nil
	isHTTP := c.Method != "" || c.Path != "" || c.JSON != nil || c.Form != nil
	switch {
	case isSQL == isHTTP:
		return errors.New("say which call: match and params for SQL, or method, path, json and form for HTTP")
	case c.JSON != nil && c.Form != nil:
		return errors.New("a body is json or form, not both")
	}
	if c.match, err = connector.MatchPattern(c.Match); err == nil {
		c.path, err = connector.PathPattern(c.Path)
	}
	return err
}

func (c *CallExpect) String() string {
	if c.Method == "" && c.Path == "" {
		return c.Match
	}
	return strings.TrimSpace(strings.ToUpper(c.Method) + " " + c.Path)
}

// picks reports whether the call is the one meant, whatever it carries.
func (c *CallExpect) picks(call connector.MockCall) bool {
	if c.Conn != "" && c.Conn != call.Conn {
		return false
	}
	if call.Op == "request" {
		return c.Match == "" && c.Params == nil && (c.Method == "" || strings.EqualFold(c.Method, call.Method)) && c.path.MatchString(call.Route())
	}
	return call.SQL != "" && c.Method == "" && c.Path == "" && c.JSON == nil && c.Form == nil && c.match.MatchString(call.SQL)
}

// compare checks what the call carries.
func (c *CallExpect) compare(call connector.MockCall) []Failure {
	what := clip(call.Text(), 60)
	switch {
	case c.Params != nil:
		return c.compareParams(what, call.Params)
	case c.JSON != nil:
		var got any
		if json.Unmarshal([]byte(call.Body), &got) != nil {
			return []Failure{{What: what + "  json", Want: show(c.JSON), Got: body(call)}}
		}
		wantIn, nested := c.JSON.(map[string]any)
		gotIn, both := got.(map[string]any)
		if nested && both {
			return matchMap(what+"  json", wantIn, gotIn, matchValue)
		}
		if f := matchValue(what+"  json", c.JSON, got); f != nil {
			return []Failure{*f}
		}
	case c.Form != nil:
		form, err := url.ParseQuery(call.Body)
		if err != nil {
			return []Failure{{What: what + "  form", Want: show(c.Form), Got: body(call)}}
		}
		got := map[string]any{}
		for k, v := range form {
			got[k] = strings.Join(v, ", ")
		}
		return matchMap(what+"  form", c.Form, got, matchSent)
	}
	return nil
}

func (c *CallExpect) compareParams(what string, got []any) []Failure {
	if len(got) != len(c.Params) {
		return []Failure{{What: what + "  params", Want: show(c.Params), Got: show(got)}}
	}
	var out []Failure
	for i, want := range c.Params {
		if f := matchSent(fmt.Sprintf("%s  parameter %d", what, i+1), want, got[i]); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

// matchSent compares values that travel as text when they are not numbers or
// booleans already: 7 also stands for "7".
func matchSent(what string, want, got any) *Failure {
	if s, ok := got.(string); ok && want != nil {
		return matchText(what, want, s)
	}
	return matchValue(what, want, got)
}

func body(call connector.MockCall) string {
	if call.Body == "" {
		return "no body"
	}
	return clip(call.Body, 200)
}

// matchCalls holds the calls of a hook to the ones it has to make, in order.
// Other calls may come before, between and after them.
func matchCalls(want []*CallExpect, got []connector.MockCall) []Failure {
	var out []Failure
	next := 0
	for _, w := range want {
		var closest []Failure
		found := false
		for i := next; i < len(got) && !found; i++ {
			if !w.picks(got[i]) {
				continue
			}
			f := w.compare(got[i])
			if found = len(f) == 0; found {
				next = i + 1
			} else if closest == nil || len(f) < len(closest) {
				closest = f
			}
		}
		switch {
		case found:
		case closest != nil:
			out = append(out, closest...)
		default:
			out = append(out, Failure{What: "missing call", Want: w.String(), Got: w.instead(got, next)})
		}
	}
	return out
}

// instead says what the hook did when it did not make the call.
func (c *CallExpect) instead(got []connector.MockCall, next int) string {
	for _, call := range got[:next] {
		if c.picks(call) && len(c.compare(call)) == 0 {
			return "it came before the call listed above it"
		}
	}
	var made []string
	for _, call := range got[next:] {
		if call.Text() != "" {
			made = append(made, clip(call.Text(), 100))
		}
	}
	switch {
	case len(made) == 0 && next == 0:
		return "no call"
	case len(made) == 0:
		return "no further call"
	case len(made) > 3:
		made = append(made[:3], "…")
	}
	return strings.Join(made, " | ")
}

func clip(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}
