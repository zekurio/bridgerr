package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/scenario"
)

// printer writes the human-readable reports of `test` and `validate`.
type printer struct {
	w     io.Writer
	color bool
}

func newPrinter(w io.Writer) *printer {
	return &printer{w: w, color: wantColor(isTerminal(w), os.Getenv)}
}

// wantColor follows https://no-color.org: a non-empty NO_COLOR always wins.
func wantColor(tty bool, env func(string) string) bool {
	return tty && env("NO_COLOR") == "" && env("TERM") != "dumb"
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func (p *printer) sgr(code, s string) string {
	if !p.color || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p *printer) bold(s string) string   { return p.sgr("1", s) }
func (p *printer) dim(s string) string    { return p.sgr("2", s) }
func (p *printer) red(s string) string    { return p.sgr("31", s) }
func (p *printer) green(s string) string  { return p.sgr("32", s) }
func (p *printer) yellow(s string) string { return p.sgr("33", s) }
func (p *printer) cyan(s string) string   { return p.sgr("36", s) }

func (p *printer) printf(format string, a ...any) { fmt.Fprintf(p.w, format, a...) }

// block writes text with every line indented. Empty lines stay empty.
func (p *printer) block(indent, text string) {
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		if line != "" {
			line = indent + line
		}
		p.printf("%s\n", line)
	}
}

// field writes a labelled value, with continuation lines aligned to it.
func (p *printer) field(indent, label, value string) {
	pad := strings.Repeat(" ", max(9-len(label), 1))
	hang := "\n" + indent + strings.Repeat(" ", len(label)+len(pad))
	p.printf("%s%s%s%s\n", indent, p.dim(label), pad, strings.ReplaceAll(value, "\n", hang))
}

func compact(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// clip shortens a line that would wrap several times.
func clip(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

// nearPath shortens a path below the current directory.
func nearPath(path string) string {
	wd, err := os.Getwd()
	if err != nil {
		return path
	}
	if rel, err := filepath.Rel(wd, path); err == nil && filepath.IsLocal(rel) {
		return rel
	}
	return path
}

// ---------------------------------------------------------------------------
// connection calls
// ---------------------------------------------------------------------------

func answer(c connector.MockCall) string {
	switch {
	case c.Unmatched:
		return "no fixture"
	case c.Error != "":
		return "error: " + c.Error
	case c.Rows != nil && *c.Rows == 0:
		return "no rows"
	case c.Rows != nil:
		return plural(int(*c.Rows), "row")
	case c.RowsAffected != nil:
		return plural(int(*c.RowsAffected), "row") + " affected"
	case c.Status != 0:
		return fmt.Sprint(c.Status)
	}
	return ""
}

func (p *printer) calls(indent string, calls []connector.MockCall) {
	width := 0
	for _, c := range calls {
		width = max(width, len(c.Conn))
	}
	for _, c := range calls {
		line := fmt.Sprintf("%-*s  ", width, c.Conn)
		if c.Op == "request" {
			line += clip(c.Text()+" "+c.Body, 160)
		} else {
			line += fmt.Sprintf("%-8s ", c.Op) + clip(c.SQL, 120)
			if len(c.Params) > 0 {
				line += " " + p.dim(clip(compact(c.Params), 100))
			}
		}
		line = strings.TrimRight(line, " ")
		if a := answer(c); a != "" {
			if c.Default {
				a += " (default answer)"
			}
			switch {
			case c.Unmatched || c.Error != "":
				a = p.red(a)
			case c.Default:
				a = p.yellow(a)
			}
			line += p.dim(" → ") + a
		}
		p.printf("%s%s\n", indent, line)
	}
}

// unmatched explains a call that no fixture answered and prints the fixture
// that would.
func (p *printer) unmatched(indent string, c connector.MockCall, asYAML bool) {
	p.field(indent, "call", c.Conn+" "+c.Op+"  "+c.Text())
	if len(c.Tried) == 0 {
		p.field(indent, "tried", "nothing: there are no "+c.Op+" fixtures for "+c.Conn)
	} else {
		p.field(indent, "tried", strings.Join(c.Tried, "\n"))
	}
	if asYAML {
		p.field(indent, "next", "answer it under fixtures:, in this step or for the whole file\n"+suggestFixture(c, true))
	} else {
		p.field(indent, "next", "answer it in the fixtures file\n"+suggestFixture(c, false))
	}
}

// suggestFixture writes a fixture for the call, ready to paste.
func suggestFixture(c connector.MockCall, asYAML bool) string {
	type fixture struct {
		Match        string `yaml:"match,omitempty" json:"match,omitempty"`
		Rows         *[]any `yaml:"rows,omitempty,flow" json:"rows,omitempty"`
		RowsAffected int    `yaml:"rowsAffected,omitempty" json:"rowsAffected,omitempty"`
		Method       string `yaml:"method,omitempty" json:"method,omitempty"`
		Path         string `yaml:"path,omitempty" json:"path,omitempty"`
		Status       int    `yaml:"status,omitempty" json:"status,omitempty"`
	}
	var fx fixture
	switch c.Op {
	case "request":
		fx = fixture{Method: c.Method, Path: regexp.QuoteMeta(c.Route()), Status: 200}
	case "exec":
		fx = fixture{Match: "^" + regexp.QuoteMeta(opening(c.SQL)), RowsAffected: 1}
	default:
		fx = fixture{Match: "^" + regexp.QuoteMeta(opening(c.SQL)), Rows: &[]any{}}
	}
	v := map[string]map[string][]fixture{c.Conn: {c.Op: {fx}}}
	if !asYAML {
		b, _ := json.Marshal(v)
		return string(b)
	}
	var sb strings.Builder
	enc := yaml.NewEncoder(&sb)
	enc.SetIndent(2)
	_ = enc.Encode(v)
	return strings.TrimRight(sb.String(), "\n")
}

// opening is as much of a statement as tells it apart: up to the first
// parenthesis or 60 characters, at a word boundary.
func opening(sql string) string {
	if i := strings.IndexByte(sql, '('); i > 12 {
		sql = strings.TrimSpace(sql[:i])
	}
	if len(sql) <= 60 {
		return sql
	}
	if i := strings.LastIndexByte(sql[:60], ' '); i > 0 {
		return sql[:i]
	}
	return sql[:60]
}

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

// hookError prints what went wrong, where in the adapter, and what a user
// would have read.
func (p *printer) hookError(indent string, e *scenario.Error) {
	for err, prefix := e.Error, ""; err != nil; err, prefix = err.Cause, "caused by " {
		msg := err.Error()
		if err.Code != "" && !strings.Contains(err.Message, err.Code) {
			msg += " [" + err.Code + "]"
		}
		p.block(indent, prefix+p.red(msg))
		p.frame(indent, err)
	}
	p.printf("\n")
	p.field(indent, "user sees", e.UserSees)
}

// frame prints the adapter line an error comes from.
func (p *printer) frame(indent string, e *sandbox.Error) {
	if e == nil || e.Frame == nil {
		return
	}
	p.printf("%s%s %s\n", indent, p.dim("at"), p.cyan(e.Frame.Location()))
	p.block(indent+"  ", e.Frame.Excerpt())
}

// advice says what to do about a failed hook. It is empty when the message
// and the code frame already say everything.
func advice(e *sandbox.Error, inScenario bool) string {
	switch e.Kind {
	case sandbox.KindUser:
		if inScenario {
			return "if this refusal is right, expect it in the step\nexpect: { userError: " + compact(e.Message) + " }"
		}
	case sandbox.KindMissing:
		return "the account isn't in the app any more: disconnect it in the admin panel, or look why the adapter doesn't find it"
	case sandbox.KindTimeout:
		return "look at the last call: a slow app needs a higher timeout: on the service, a loop needs a fix"
	case sandbox.KindMemory:
		return "read less at once (LIMIT, fewer columns), or raise runtime.memory_limit in config.yaml"
	case sandbox.KindResult:
		return "docs/adapters.md lists what each hook returns; bridgerr.d.ts has the types for your editor"
	case sandbox.KindThrow:
		return adviceForThrow(e)
	}
	return ""
}

func adviceForThrow(e *sandbox.Error) string {
	switch e.Code {
	case "23505", "SQLITE_CONSTRAINT_UNIQUE", "SQLITE_CONSTRAINT_PRIMARYKEY":
		return "look for the existing row first and throw a UserError, so the user learns what is taken"
	case "42501", "SQLITE_READONLY":
		return "the connection may not do this; grant its database role the privilege the statement needs"
	case "42P01", "42703", "SQLITE_ERROR":
		return "compare the statement with the app's schema, and with the schema file if the test uses one"
	case "SQLITE_BUSY", "SQLITE_LOCKED":
		return "inside db.tx((tx) => …) call tx.query and tx.exec; db waits for the open transaction"
	}
	if strings.Contains(e.Message, "could not log in: ") {
		return "look at login: of the connection; bridgerr validate --connections tries it"
	}
	if e.Name == "Error" {
		return "if the user can do something about this, throw a UserError; they see its text"
	}
	return ""
}
