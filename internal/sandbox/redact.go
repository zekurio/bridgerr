package sandbox

import (
	"cmp"
	"encoding/json"
	"fmt"
	"html"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// minRedactLen is the shortest value worth removing. Shorter ones would leave
// holes in ordinary words, and the holes would give them away.
const minRedactLen = 4

// MaxSecrets is how many one-time secrets a hook can return.
const MaxSecrets = 10

// redactor removes secrets from text.
type redactor struct{ values []string }

// add makes the redactor recognise v. It returns the number of bytes it has to
// look for because of that.
func (r *redactor) add(v string) (size int) {
	if len(v) < minRedactLen {
		return 0
	}
	at, found := slices.BinarySearch(r.values, v)
	if found {
		return 0
	}
	r.values = slices.Insert(r.values, at, v)
	return len(v)
}

// clean removes the secrets from s, however JSON, a URL or HTML writes them.
// The same character can be written in many ways and an app may mix them, so
// clean reads the text the way a parser would and looks for the secret itself.
func (r *redactor) clean(s string) string {
	if len(r.values) == 0 {
		return s
	}
	type span struct{ from, to int }
	var found []span
	look := func(text string, origin []int) {
		for _, v := range r.values {
			for at := 0; ; at += len(v) {
				i := strings.Index(text[at:], v)
				if i < 0 {
					break
				}
				at += i
				hit := span{at, at + len(v)}
				if origin != nil {
					hit = span{origin[hit.from], origin[hit.to]}
				}
				found = append(found, hit)
			}
		}
	}
	look(s, nil)
	if text, origin := unescape(s, nil, jsonChar); origin != nil {
		look(text, origin)
		// JSON inside a JSON string, such as the body an app quotes in its error.
		if text, origin := unescape(text, origin, jsonChar); origin != nil {
			look(text, origin)
		}
	}
	for _, decode := range []decoder{percentChar, formChar, htmlChar} {
		if text, origin := unescape(s, nil, decode); origin != nil {
			look(text, origin)
		}
	}
	if len(found) == 0 {
		return s
	}

	// Two secrets can overlap. Then all of it goes.
	slices.SortFunc(found, func(a, b span) int { return cmp.Or(a.from-b.from, b.to-a.to) })
	var out strings.Builder
	end := 0
	for _, f := range found {
		if f.from >= end {
			out.WriteString(s[end:f.from])
			out.WriteString("[redacted]")
		}
		end = max(end, f.to)
	}
	out.WriteString(s[end:])
	return out.String()
}

// decoder knows one kind of escape. starts has the bytes one can begin with,
// and read returns what the escape at the start of s stands for and how long
// it is, 0 when it is none.
type decoder struct {
	starts string
	read   func(s string) (char string, n int)
}

// unescape replaces the escapes in s. origin says where in the first text
// each byte of the result comes from, and is nil when s has no escapes. before
// is the origin of s itself.
func unescape(s string, before []int, d decoder) (text string, origin []int) {
	if !strings.ContainsAny(s, d.starts) {
		return s, nil
	}
	from := func(i int) int {
		if before != nil {
			return before[i]
		}
		return i
	}
	out := make([]byte, 0, len(s))
	origin = make([]int, 0, len(s)+1)
	for i := 0; i < len(s); {
		char, n := s[i:i+1], 1
		if strings.IndexByte(d.starts, s[i]) >= 0 {
			if t, length := d.read(s[i:]); length > 0 {
				char, n = t, length
			}
		}
		for range len(char) {
			origin = append(origin, from(i))
		}
		out = append(out, char...)
		i += n
	}
	return string(out), append(origin, from(len(s)))
}

var (
	jsonChar    = decoder{`\`, readJSON}
	percentChar = decoder{"%", readPercent}
	formChar    = decoder{"%+", readPercent}
	htmlChar    = decoder{"&", readHTML}
)

func readJSON(s string) (string, int) {
	if len(s) < 2 {
		return "", 0
	}
	if i := strings.IndexByte(`"\/bfnrt`, s[1]); i >= 0 {
		return "\"\\/\b\f\n\r\t"[i : i+1], 2
	}
	char, ok := readUnicode(s)
	if !ok {
		return "", 0
	}
	if utf16.IsSurrogate(char) {
		low, _ := readUnicode(s[6:])
		if char = utf16.DecodeRune(char, low); char != utf8.RuneError {
			return string(char), 12
		}
	}
	return string(char), 6
}

// readUnicode reads \u00fc.
func readUnicode(s string) (rune, bool) {
	if len(s) < 6 || s[:2] != `\u` {
		return 0, false
	}
	n, err := strconv.ParseUint(s[2:6], 16, 16)
	return rune(n), err == nil
}

func readPercent(s string) (string, int) {
	if s[0] == '+' {
		return " ", 1
	}
	if len(s) < 3 {
		return "", 0
	}
	n, err := strconv.ParseUint(s[1:3], 16, 8)
	if err != nil {
		return "", 0
	}
	return string([]byte{byte(n)}), 3
}

// readHTML reads &quot; and &#39;.
func readHTML(s string) (string, int) {
	end := strings.IndexByte(s[:min(len(s), 12)], ';')
	if end < 0 {
		return "", 0
	}
	char := html.UnescapeString(s[:end+1])
	if char == s[:end+1] {
		return "", 0
	}
	return char, end + 1
}

// Redact removes every secret of the run from s.
func (o *Outcome) Redact(s string) string { return o.secrets.clean(s) }

// longestSecret is how much more of a text is kept until all secrets are
// known: what is cut off first may be the end of one, and then nothing
// recognises its beginning.
const longestSecret = 16 << 10

// redact removes the secrets of the run, and those the hook returned, from
// everything that ends up in a log. Then it cuts the texts to their limits.
func (o *Outcome) redact(known redactor) {
	values, n := declaredSecrets(o.Result)
	var declared redactor
	for _, v := range values {
		declared.add(v)
		known.add(v)
	}
	o.secrets = known
	if n > MaxSecrets {
		o.Logs = []LogLine{{Level: "warn", Msg: fmt.Sprintf("the log is left out: the hook returned %d secrets, and bridgerr removes at most %d from it", n, MaxSecrets)}}
	}
	for i, l := range o.Logs {
		// The others were removed when the line came in.
		o.Logs[i].Msg = known.clean(clip(declared.clean(l.Msg), maxLogLen))
	}
	o.Lost = clip(known.clean(o.Lost), maxLogLen)
	for e := o.Err; e != nil; e = e.Cause {
		e.Message, e.Stack = clip(known.clean(e.Message), maxErrorText), known.clean(e.Stack)
		e.Name, e.Code = clip(known.clean(e.Name), 100), clip(known.clean(e.Code), 100)
		if e.Frame != nil {
			e.Frame.Source = known.clean(e.Frame.Source)
		}
	}
}

// declaredSecrets returns `secrets[].value` of a hook result, at most
// MaxSecrets of them, and how many there are.
func declaredSecrets(result json.RawMessage) (values []string, n int) {
	var r struct {
		Secrets []json.RawMessage `json:"secrets"`
	}
	if json.Unmarshal(result, &r) != nil {
		return nil, 0
	}
	for _, raw := range r.Secrets[:min(len(r.Secrets), MaxSecrets)] {
		var s struct {
			Value any `json:"value"`
		}
		if json.Unmarshal(raw, &s) == nil {
			if v, ok := s.Value.(string); ok {
				values = append(values, v)
			}
		}
	}
	return values, len(r.Secrets)
}
