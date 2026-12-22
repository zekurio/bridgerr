package sandbox

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Error kinds.
const (
	KindThrow    = "throw"    // the adapter threw
	KindUser     = "user"     // the adapter threw a UserError
	KindMissing  = "missing"  // the adapter threw an AccountMissingError
	KindTimeout  = "timeout"  // deadline exceeded
	KindCanceled = "canceled" // caller went away
	KindBusy     = "busy"     // no sandbox slot became free in time
	KindMemory   = "memory"   // memory limit hit
	KindCrash    = "crash"    // the VM trapped (stack overflow, forbidden syscall)
	KindLoad     = "load"     // syntax error or failure while importing
	KindResult   = "result"   // the hook returned something unusable
	KindInternal = "internal" // bridgerr bug or resource exhaustion
)

// Error is a failed hook run.
type Error struct {
	Kind    string
	Name    string
	Message string
	// Stack lists the adapter's own frames, one per line.
	Stack string
	// Code is set for database errors (SQLSTATE / SQLite code) that the
	// adapter let escape.
	Code string
	// Frame is the adapter line the error comes from; nil when unknown.
	Frame *Frame
	// Cause is the error's `cause`, when the adapter wrapped one.
	Cause *Error
}

func (e *Error) Error() string {
	switch e.Kind {
	case KindThrow, KindUser, KindMissing, KindLoad:
		if e.Name != "" && e.Name != "Error" {
			return e.Name + ": " + e.Message
		}
	}
	return e.Message
}

// Detail is the full story for the audit log: the message, the adapter line
// it comes from, the stack, and the same for every cause.
func (e *Error) Detail() string {
	var b strings.Builder
	b.WriteString(e.Error())
	if e.Code != "" && !strings.Contains(e.Message, e.Code) {
		b.WriteString(" [" + e.Code + "]")
	}
	if e.Frame != nil {
		b.WriteString("\nat " + e.Frame.String())
	}
	// A stack of one frame repeats the location above.
	if st := strings.TrimSpace(e.Stack); st != "" && (e.Frame == nil || strings.Contains(st, "\n")) {
		b.WriteString("\n" + st)
	}
	if e.Cause != nil {
		b.WriteString("\ncaused by " + e.Cause.Detail())
	}
	return b.String()
}

// UserMessage returns the text an end user may see: the adapter's own words
// for a UserError, a generic sentence otherwise.
func (e *Error) UserMessage() string {
	switch e.Kind {
	case KindUser:
		if strings.TrimSpace(e.Message) != "" {
			return e.Message
		}
	case KindMissing:
		return "The account could not be found in the app."
	case KindTimeout:
		return "The operation timed out."
	case KindBusy:
		return "bridgerr is busy right now. Please try again in a moment."
	}
	return "That did not work. Try again, and ask an administrator if it keeps failing."
}

// Error text ends up in the database and in terminals; a script can throw
// megabytes.
const (
	maxErrorText  = 4000
	maxStackText  = 2000
	maxCauseDepth = 5
)

// clip cuts s to at most limit bytes at a character boundary.
func clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "… (truncated)"
}

// scriptError is how the JS side describes a thrown value.
type scriptError struct {
	Name    string       `json:"name"`
	Type    string       `json:"type"`
	Message string       `json:"message"`
	Stack   string       `json:"stack"`
	Code    string       `json:"code"`
	User    bool         `json:"user"`
	Missing bool         `json:"missing"`
	Cause   *scriptError `json:"cause"`
}

func (s *scriptError) toError(file, source string, depth int) *Error {
	e := &Error{
		Kind: KindThrow, Name: s.Name, Message: s.Message, Code: s.Code, // redact cuts them
	}
	e.Frame, e.Stack = locate(s, file, source)
	switch {
	case s.User:
		e.Kind = KindUser
	case s.Missing:
		e.Kind = KindMissing
	}
	if s.Cause != nil && depth < maxCauseDepth {
		e.Cause = s.Cause.toError(file, source, depth+1)
	}
	return e
}

var quotedTokenRe = regexp.MustCompile(`'(.+)'$`)

// loadError describes a failure to parse or initialise the script module.
func loadError(err error, file, source string) *Error {
	first, stack, _ := strings.Cut(strings.TrimSpace(err.Error()), "\n")
	name := ""
	if i := strings.Index(first, ": "); i > 0 && !strings.ContainsAny(first[:i], " \t") {
		name, first = first[:i], first[i+2:]
	}
	e := &Error{Kind: KindLoad, Name: name, Message: clip(first, maxErrorText)}
	e.Frame, e.Stack = locate(&scriptError{Type: name, Message: first, Stack: stack}, file, source)
	if e.Frame != nil && name == "SyntaxError" {
		// The parser reports the right line but not a usable column. When it
		// names the offending token and the line has it once, that is it.
		e.Frame.Column = 0
		if m := quotedTokenRe.FindStringSubmatch(first); m != nil && strings.Count(e.Frame.Source, m[1]) == 1 {
			e.Frame.Column = utf8.RuneCountInString(e.Frame.Source[:strings.Index(e.Frame.Source, m[1])]) + 1
		}
	}
	return e
}

var importRe = regexp.MustCompile(`(?m)\b(?:from|import)\s*\(?\s*["']([^"'\n]+)["']`)

// importError reports an import that does not resolve. The engine does not
// say which one it was, so the source is searched for it.
func importError(file, source string) *Error {
	e := &Error{Kind: KindLoad, Message: `an adapter is a single file and can import only from "bridgerr"`}
	for _, m := range importRe.FindAllStringSubmatchIndex(source, -1) {
		spec := source[m[2]:m[3]]
		if spec == "bridgerr" {
			continue
		}
		before := source[:m[2]-1]
		line := strings.Count(before, "\n") + 1
		text, _ := sourceLine(source, line)
		e.Message = fmt.Sprintf(`cannot import %q: %s`, spec, e.Message)
		e.Frame = &Frame{File: file, Line: line, Column: utf8.RuneCountInString(before[strings.LastIndexByte(before, '\n')+1:]) + 1, Source: text}
		break
	}
	return e
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return clip(s, 300)
}
