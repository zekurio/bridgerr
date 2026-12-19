package connector

import (
	"encoding/json"
	"regexp"
	"strings"
)

// SQLError is a database error in a form scripts can branch on:
// the sandbox exposes Code and Constraint as properties of the thrown error.
type SQLError struct {
	// Code is the SQLSTATE (Postgres, e.g. "23505") or the SQLite result
	// code name (e.g. "SQLITE_CONSTRAINT_UNIQUE").
	Code       string
	Message    string
	Constraint string
}

func (e *SQLError) Error() string {
	if e.Code != "" {
		return e.Message + " [" + e.Code + "]"
	}
	return e.Message
}

var (
	dsnRe  = regexp.MustCompile(`(?i)\b(postgres(?:ql)?|https?)://[^\s"']+`)
	passRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|secret|apikey|api_key)=("[^"]*"|'[^']*'|\S+)`)
)

// scrub removes anything resembling a connection string or credential from
// an error message that may reach a script or the audit log.
func scrub(s string) string {
	s = dsnRe.ReplaceAllStringFunc(s, func(m string) string {
		if i := strings.Index(m, "://"); i >= 0 {
			rest := m[i+3:]
			if at := strings.LastIndex(rest, "@"); at >= 0 {
				return m[:i+3] + "[redacted]@" + rest[at+1:]
			}
		}
		return m
	})
	return passRe.ReplaceAllString(s, "$1=[redacted]")
}

func jsonNumberOrString(s string) any {
	s = strings.TrimSpace(s)
	var n json.Number
	if err := json.Unmarshal([]byte(s), &n); err == nil && n.String() != "" && !strings.HasPrefix(s, `"`) {
		return n
	}
	return strings.Trim(s, `"`)
}
