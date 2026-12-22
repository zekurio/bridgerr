package sandbox

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Frame points at a line of an adapter script.
type Frame struct {
	File string `json:"file"`
	Line int    `json:"line"`
	// Column counts characters from 1. It is 0 when only the line is known,
	// as for most syntax errors.
	Column int `json:"column"`
	// Source is the text of that line.
	Source string `json:"source"`
}

// Location is "file:line:column", or "file:line" without a column.
func (f *Frame) Location() string {
	loc := f.File + ":" + strconv.Itoa(f.Line)
	if f.Column > 0 {
		loc += ":" + strconv.Itoa(f.Column)
	}
	return loc
}

// maxFrameWidth keeps minified scripts from filling a terminal or the audit
// log with one line.
const maxFrameWidth = 160

// Excerpt is the source line with its number and a caret below the column:
//
//	12 |   const row = db.queryOne("SELECT 1");
//	   |                  ^
func (f *Frame) Excerpt() string {
	line, col := []rune(strings.TrimRight(f.Source, " \t\r")), f.Column
	cutLeft, cutRight := "", ""
	if len(line) > maxFrameWidth {
		from := 0
		if col > maxFrameWidth*3/4 {
			from = min(col-maxFrameWidth/2, len(line)-maxFrameWidth)
			cutLeft = "…"
		}
		if from+maxFrameWidth < len(line) {
			cutRight = "…"
		}
		line = line[from:min(from+maxFrameWidth, len(line))]
		col += len([]rune(cutLeft)) - from
	}
	num := strconv.Itoa(f.Line)
	out := num + " | " + cutLeft + string(line) + cutRight
	if f.Column > 0 {
		pad := make([]rune, 0, col)
		for i, r := range []rune(cutLeft + string(line)) {
			if i >= col-1 {
				break
			}
			if r != '\t' {
				r = ' '
			}
			pad = append(pad, r)
		}
		for len(pad) < col-1 {
			pad = append(pad, ' ')
		}
		out += "\n" + strings.Repeat(" ", len(num)) + " | " + string(pad) + "^"
	}
	return out
}

func (f *Frame) String() string { return f.Location() + "\n" + f.Excerpt() }

// frameRe matches one line of a QuickJS stack trace: "at fn (file:1:2)" or
// "at file:1:2".
var frameRe = regexp.MustCompile(`^\s*at (?:(.*) \()?([^()]+?):(\d+)(?::(\d+))?\)?\s*$`)

// cleanStack drops the frames of bridgerr's own JavaScript and of built-ins:
// an adapter author can do nothing about those.
func cleanStack(stack string) string {
	var out []string
	for _, line := range strings.Split(clip(stack, 4*maxStackText), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, "bridgerr:") || strings.Contains(line, "(native)") || strings.HasPrefix(line, "at <input>:") {
			continue
		}
		out = append(out, line)
	}
	return clip(strings.Join(out, "\n"), maxStackText)
}

// stackFrame finds the first frame inside the adapter. class is the thrown
// object's class: the implicit constructor of `class Taken extends UserError`
// is a frame too, but the interesting line is the one that said `new Taken`.
func stackFrame(stack, class, file, source string) *Frame {
	var ctor *Frame
	for _, line := range strings.Split(stack, "\n") {
		m := frameRe.FindStringSubmatch(line)
		if m == nil || m[2] != file {
			continue
		}
		f := newFrame(file, source, atoi(m[3]), atoi(m[4]))
		if f == nil {
			continue
		}
		if class != "" && class != "Error" && m[1] == class {
			ctor = f
			continue
		}
		return f
	}
	return ctor
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

// newFrame looks up the source line. col is what QuickJS reports: bytes, and
// one too few on the first line, where it counts from 0.
func newFrame(file, source string, line, col int) *Frame {
	text, ok := sourceLine(source, line)
	if !ok {
		return nil
	}
	if line == 1 && col > 1 {
		col++
	}
	if col > len(text)+1 {
		col = 0
	}
	if col > 0 {
		col = utf8.RuneCountInString(text[:col-1]) + 1
	}
	return &Frame{File: file, Line: line, Column: col, Source: text}
}

func sourceLine(source string, line int) (string, bool) {
	for i := 1; line > 0; i++ {
		text, rest, more := strings.Cut(source, "\n")
		if i == line {
			return strings.TrimSuffix(text, "\r"), true
		}
		if !more {
			break
		}
		source = rest
	}
	return "", false
}

// locate returns the adapter line an error comes from and the adapter's part
// of its stack.
func locate(s *scriptError, file, source string) (*Frame, string) {
	f, stack := stackFrame(s.Stack, s.Type, file, source), cleanStack(s.Stack)
	first, rest, _ := strings.Cut(strings.TrimLeft(s.Stack, "\n"), "\n")
	if strictRe.MatchString(first) {
		first, _, _ = strings.Cut(rest, "\n")
	}
	m := frameRe.FindStringSubmatch(first)
	if f == nil || m == nil || m[2] != file {
		return f, stack
	}
	line, col, vague := refine(s.Message, source, atoi(m[3]), atoi(m[4]))
	if !vague {
		return f, stack
	}
	text, _ := sourceLine(source, line)
	f = &Frame{File: file, Line: line, Source: text}
	if col > 0 {
		f.Column = utf8.RuneCountInString(text[:col-1]) + 1
	}
	return f, strings.Replace(stack, file+":"+m[3]+":"+m[4], f.Location(), 1)
}

// strictRe matches the frame of strict() in host.js, which runs when a script
// reads a name that ctx.conn or a connection does not have.
var strictRe = regexp.MustCompile(`^\s*at get \(bridgerr:prelude`)

var propertyPatterns = []string{`\.\s*(%s)(?:[^\w$]|$)`, `\[\s*(["'` + "`" + `]?%s["'` + "`" + `]?)\s*\]`, `(?:^|[^\w$])(%s)(?:[^\w$]|$)`}

// QuickJS records positions for calls, not for reading a property or a
// variable: such an error carries the position of the last call before it,
// which may be many lines up. The message names what was read, so the place is
// the next mention of that name.
var vagueErrors = []struct {
	message *regexp.Regexp
	// source patterns in order of preference. %s is the name; group 1 is what
	// the caret points at.
	source []string
}{
	{regexp.MustCompile(`^cannot read property 'Symbol\.iterator' of (?:undefined|null)$`), []string{`\b(of)\b`, `(\.\.\.)`, `\]\s*(=)[^=>]`}},
	{regexp.MustCompile(`^cannot (?:read|set|delete) property '(.+)' of (?:undefined|null)$`), propertyPatterns},
	{regexp.MustCompile(`ctx\.conn\S* has no "(.+?)"\. `), propertyPatterns},
	{regexp.MustCompile(`^(\S+) is not (?:defined|initialized)$`), []string{`(?:^|[^\w$.])(%s)(?:[^\w$]|$)`}},
	{regexp.MustCompile(`^Cannot convert undefined or null to object$`), []string{`\}\s*(=)[^=>]`}},
}

// Matching takes time that grows with both, and nothing stops it at the
// deadline of the hook.
const (
	maxName   = 100      // characters of a name that is looked for
	maxSearch = 16 << 10 // bytes of the script to look through
)

// refine finds the place a vague error is about, at or after line:col as
// QuickJS reports them. col is 0 when only the line is known, and vague is
// false when the reported position can be trusted.
func refine(message, source string, line, col int) (atLine, atCol int, vague bool) {
	for _, v := range vagueErrors {
		m := v.message.FindStringSubmatch(message)
		if m == nil {
			continue
		}
		if len(m) > 1 && len(m[1]) > maxName {
			return line, 0, true
		}
		start := lineOffset(source, line)
		if start < 0 {
			return 0, 0, false
		}
		start = min(start+max(col-1, 0), len(source))
		for _, pattern := range v.source {
			if strings.Contains(pattern, "%s") {
				pattern = strings.ReplaceAll(pattern, "%s", regexp.QuoteMeta(m[1]))
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				continue
			}
			for _, hit := range re.FindAllStringSubmatchIndex(source[start:min(start+maxSearch, len(source))], 50) {
				at := start + hit[2]
				begin := strings.LastIndexByte(source[:at], '\n') + 1
				if inComment(source[begin:at]) {
					continue
				}
				return strings.Count(source[:at], "\n") + 1, at - begin + 1, true
			}
		}
		return line, 0, true
	}
	return 0, 0, false
}

// inComment is a guess from the text before a match on its line.
func inComment(before string) bool {
	t := strings.TrimSpace(before)
	return strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "//") || strings.Contains(t, " // ")
}

func lineOffset(source string, line int) int {
	at := 0
	for ; line > 1; line-- {
		i := strings.IndexByte(source[at:], '\n')
		if i < 0 {
			return -1
		}
		at += i + 1
	}
	return at
}
