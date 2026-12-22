package scenario

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Failure is one expectation that did not hold.
type Failure struct {
	// What names the expectation, e.g. "info.Email".
	What string `json:"what"`
	Want string `json:"want"`
	Got  string `json:"got"`
}

const missing = "(missing)"

// show prints a value the way it would be written in the scenario.
func show(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// pattern returns the regular expression of a "/…/" expectation, or nil when
// s is literal text.
func pattern(s string) (*regexp.Regexp, error) {
	if len(s) < 3 || !strings.HasPrefix(s, "/") || !strings.HasSuffix(s, "/") {
		return nil, nil
	}
	return regexp.Compile(s[1 : len(s)-1])
}

// matchText compares text with an expectation: a /pattern/ or a value whose
// text must be equal.
func matchText(what string, want any, got string) *Failure {
	text, ok := want.(string)
	if !ok {
		text = fmt.Sprint(want)
	}
	re, err := pattern(text)
	switch {
	case err != nil:
		return &Failure{What: what, Want: "a valid regular expression", Got: err.Error()}
	case re != nil && re.MatchString(got), re == nil && text == got:
		return nil
	}
	return &Failure{What: what, Want: show(want), Got: show(got)}
}

// matchValue compares JSON values. Text may be a /pattern/.
func matchValue(what string, want, got any) *Failure {
	if text, ok := want.(string); ok {
		if re, _ := pattern(text); re != nil {
			if s, ok := got.(string); ok {
				return matchText(what, want, s)
			}
			return matchText(what, want, show(got))
		}
	}
	// Go through JSON once: 1, 1.0 and int64(1) are the same value.
	if show(normal(want)) == show(normal(got)) {
		return nil
	}
	return &Failure{What: what, Want: show(want), Got: show(got)}
}

func normal(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return v
	}
	return out
}

// matchMap checks the keys that want lists and ignores the others, in nested
// objects too. A null means the key must be absent.
func matchMap(what string, want, got map[string]any, match func(string, any, any) *Failure) []Failure {
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Failure
	for _, k := range keys {
		name := what + "." + k
		v, ok := got[k]
		wantIn, nested := want[k].(map[string]any)
		gotIn, both := v.(map[string]any)
		switch {
		case nested && both:
			out = append(out, matchMap(name, wantIn, gotIn, match)...)
		case want[k] == nil && (!ok || v == nil):
		case want[k] == nil:
			out = append(out, Failure{What: name, Want: missing, Got: show(v)})
		case !ok:
			out = append(out, Failure{What: name, Want: show(want[k]), Got: missing})
		default:
			if f := match(name, want[k], v); f != nil {
				out = append(out, *f)
			}
		}
	}
	return out
}

// matchRows compares a query's result with the expected rows, in order.
func matchRows(what string, want, got []map[string]any) []Failure {
	if len(want) != len(got) {
		return []Failure{{What: what, Want: rowsText(want), Got: rowsText(got)}}
	}
	var out []Failure
	for i := range want {
		name := what
		if len(want) > 1 {
			name = fmt.Sprintf("%s row %d", what, i+1)
		}
		out = append(out, matchMap(name, want[i], got[i], matchValue)...)
	}
	return out
}

func rowsText(rows []map[string]any) string {
	switch len(rows) {
	case 0:
		return "no rows"
	case 1:
		return "1 row " + show(rows[0])
	}
	return fmt.Sprintf("%d rows %s", len(rows), show(rows))
}
