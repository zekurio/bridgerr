package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

// SQLFixture answers statements whose text matches Match (a case-insensitive
// regular expression tested against the whitespace-normalised SQL).
type SQLFixture struct {
	// Match is empty to answer every statement.
	Match        string           `json:"match" yaml:"match"`
	Rows         []map[string]any `json:"rows" yaml:"rows"`
	RowsAffected *int64           `json:"rowsAffected" yaml:"rowsAffected"`
	LastInsertID *int64           `json:"lastInsertId" yaml:"lastInsertId"`
	// Error makes the statement fail with this message (and optional code and
	// constraint).
	Error      string `json:"error" yaml:"error"`
	Code       string `json:"code" yaml:"code"`
	Constraint string `json:"constraint" yaml:"constraint"`
	// Times limits the fixture to its first Times matching calls; later
	// calls fall through to the next fixture that matches. 0 means always.
	Times int `json:"times" yaml:"times"`

	re   *regexp.Regexp
	used atomic.Int64
}

func (f *SQLFixture) pattern() string {
	if f.Match == "" {
		return "(everything)"
	}
	return f.Match
}

// HTTPFixture answers requests by method and path (regular expression).
type HTTPFixture struct {
	// Method and Path are empty to answer every request.
	Method  string            `json:"method" yaml:"method"`
	Path    string            `json:"path" yaml:"path"`
	Status  int               `json:"status" yaml:"status"`
	Headers map[string]string `json:"headers" yaml:"headers"`
	JSON    any               `json:"json" yaml:"json"`
	Body    string            `json:"body" yaml:"body"`
	Error   string            `json:"error" yaml:"error"`
	// Times: see SQLFixture.Times.
	Times int `json:"times" yaml:"times"`

	re   *regexp.Regexp
	used atomic.Int64
}

func (f *HTTPFixture) pattern() string {
	method, path := f.Method, f.Path
	if method == "" {
		method = "*"
	}
	if path == "" {
		path = "(every path)"
	}
	return strings.ToUpper(method) + " " + path
}

// Fixtures is the content of a --mock file: canned answers per connection
// alias (or connection name).
type Fixtures map[string]*ConnFixtures

// ConnFixtures holds the canned answers of one connection.
type ConnFixtures struct {
	Query   []*SQLFixture  `json:"query" yaml:"query"`
	Exec    []*SQLFixture  `json:"exec" yaml:"exec"`
	Request []*HTTPFixture `json:"request" yaml:"request"`

	// Strict makes a call that no fixture matches fail with an
	// *UnmatchedError. Without it such a query returns no rows, a statement
	// reports one affected row and a request answers 200 {}.
	Strict bool `json:"-" yaml:"-"`
}

// Join returns fixtures that try f's answers first, then rest's. The entries
// are shared, so a `times` limit keeps counting across both.
func (f *ConnFixtures) Join(rest *ConnFixtures) *ConnFixtures {
	out := &ConnFixtures{}
	for _, c := range []*ConnFixtures{f, rest} {
		if c == nil {
			continue
		}
		out.Query = append(out.Query, c.Query...)
		out.Exec = append(out.Exec, c.Exec...)
		out.Request = append(out.Request, c.Request...)
		out.Strict = out.Strict || c.Strict
	}
	return out
}

// Unused describes the fixtures that answered nothing, e.g. `exec ^INSERT`.
func (f *ConnFixtures) Unused() []string {
	var out []string
	if f == nil {
		return out
	}
	for _, fx := range f.Query {
		if fx.used.Load() == 0 {
			out = append(out, "query "+fx.pattern())
		}
	}
	for _, fx := range f.Exec {
		if fx.used.Load() == 0 {
			out = append(out, "exec "+fx.pattern())
		}
	}
	for _, fx := range f.Request {
		if fx.used.Load() == 0 {
			out = append(out, "request "+fx.pattern())
		}
	}
	return out
}

// Compile checks the fixtures and prepares their patterns. It must run
// before the fixtures are used.
func (f Fixtures) Compile() error {
	for name, cf := range f {
		if cf == nil {
			continue
		}
		for _, list := range [][]*SQLFixture{cf.Query, cf.Exec} {
			for _, fx := range list {
				if fx == nil {
					return fmt.Errorf("%s: a fixture is empty", name)
				}
				if fx.Times < 0 {
					return fmt.Errorf("%s: times must not be negative", name)
				}
				re, err := MatchPattern(fx.Match)
				if err != nil {
					return fmt.Errorf("%s: %w", name, err)
				}
				fx.re = re
			}
		}
		for _, fx := range cf.Request {
			if fx == nil {
				return fmt.Errorf("%s: a fixture is empty", name)
			}
			if fx.Times < 0 {
				return fmt.Errorf("%s: times must not be negative", name)
			}
			re, err := PathPattern(fx.Path)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			fx.re = re
		}
	}
	return nil
}

// MatchPattern compiles a fixture's `match`, for normalised SQL.
func MatchPattern(match string) (*regexp.Regexp, error) {
	re, err := regexp.Compile("(?is)" + match)
	if err != nil {
		return nil, fmt.Errorf("invalid match %q: %w", match, err)
	}
	return re, nil
}

// PathPattern compiles a fixture's `path`, for MockCall.Route.
func PathPattern(path string) (*regexp.Regexp, error) {
	if path == "" {
		return regexp.Compile("")
	}
	re, err := regexp.Compile("(?i)^(?:" + path + ")$")
	if err != nil {
		return nil, fmt.Errorf("invalid path %q: %w", path, err)
	}
	return re, nil
}

// LoadFixtures reads a fixtures file, JSON or YAML by its extension.
func LoadFixtures(path string) (Fixtures, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixtures
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		dec := yaml.NewDecoder(strings.NewReader(string(raw)))
		dec.KnownFields(true)
		err = dec.Decode(&f)
	default:
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		dec.UseNumber()
		err = dec.Decode(&f)
	}
	if err == nil {
		err = f.Compile()
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// UnmatchedError is what a strict mock answers a call with when no fixture
// covers it. It aborts the hook at the call instead of letting it continue
// on an answer nobody wrote.
type UnmatchedError struct {
	// Call is what the script did; Tried the patterns that did not match.
	Call  MockCall
	Tried []string
}

func (e *UnmatchedError) Error() string {
	msg := fmt.Sprintf("no fixture matches this %s on %s: %s", e.Call.Op, e.Call.Conn, e.Call.Text())
	if len(e.Tried) == 0 {
		return msg + " (there are no " + e.Call.Op + " fixtures for " + e.Call.Conn + ")"
	}
	return msg + " (tried: " + strings.Join(e.Tried, " | ") + ")"
}

// spent marks a pattern that would match but has used up its `times`.
func spent(pattern string, times int) string {
	return fmt.Sprintf("%s (used up: times %d)", pattern, times)
}

// take reports whether a fixture limited to times calls may answer one more.
// `bridgerr dev` runs hooks of several users at once.
func take(times int, used *atomic.Int64) bool {
	n := used.Add(1)
	return times == 0 || n <= int64(times)
}

var wsRe = regexp.MustCompile(`\s+`)

func normSQL(s string) string { return strings.TrimSpace(wsRe.ReplaceAllString(s, " ")) }

// MockSQL is a database stand-in for `bridgerr test --mock`.
type MockSQL struct {
	name, kind string
	fx         *ConnFixtures
	rec        *Recorder
}

// NewMockSQL returns a mock for a postgres or sqlite connection.
func NewMockSQL(name, kind string, fx *ConnFixtures, rec *Recorder) *MockSQL {
	if fx == nil {
		fx = &ConnFixtures{}
	}
	return &MockSQL{name: name, kind: kind, fx: fx, rec: rec}
}

func (m *MockSQL) Name() string                { return m.name }
func (m *MockSQL) Type() string                { return m.kind }
func (m *MockSQL) Target() string              { return "mock" }
func (m *MockSQL) Check(context.Context) error { return nil }
func (m *MockSQL) Close() error                { return nil }

// find returns the first fixture that answers the statement, or the patterns
// that did not match.
func (m *MockSQL) find(list []*SQLFixture, sql string) (*SQLFixture, []string) {
	tried := []string{}
	for _, fx := range list {
		if !fx.re.MatchString(sql) {
			tried = append(tried, fx.pattern())
			continue
		}
		if take(fx.Times, &fx.used) {
			return fx, nil
		}
		tried = append(tried, spent(fx.pattern(), fx.Times))
	}
	return nil, tried
}

func (m *MockSQL) query(sql string, params []any, inTx bool) (res *Result, err error) {
	call := MockCall{Conn: m.name, Op: "query", SQL: normSQL(sql), Params: params, InTx: inTx}
	defer func() { m.rec.finish(call, err) }()
	if _, err := DecodeParams(params, m.kind != "sqlite"); err != nil {
		return nil, err
	}
	res = &Result{Rows: []map[string]any{}}
	fx, tried := m.find(m.fx.Query, call.SQL)
	switch {
	case fx == nil && m.fx.Strict:
		return nil, &UnmatchedError{Call: call, Tried: tried}
	case fx == nil:
		call.Default = true
	case fx.Error != "":
		return nil, &SQLError{Code: fx.Code, Message: fx.Error, Constraint: fx.Constraint}
	default:
		res.Rows = append(res.Rows, fx.Rows...)
	}
	n := int64(len(res.Rows))
	call.Rows = &n
	return res, nil
}

func (m *MockSQL) exec(sql string, params []any, inTx bool) (res *ExecResult, err error) {
	call := MockCall{Conn: m.name, Op: "exec", SQL: normSQL(sql), Params: params, InTx: inTx}
	defer func() { m.rec.finish(call, err) }()
	if _, err := DecodeParams(params, m.kind != "sqlite"); err != nil {
		return nil, err
	}
	res = &ExecResult{RowsAffected: 1}
	fx, tried := m.find(m.fx.Exec, call.SQL)
	switch {
	case fx == nil && m.fx.Strict:
		return nil, &UnmatchedError{Call: call, Tried: tried}
	case fx == nil:
		call.Default = true
	case fx.Error != "":
		return nil, &SQLError{Code: fx.Code, Message: fx.Error, Constraint: fx.Constraint}
	default:
		res.LastInsertID = fx.LastInsertID
		if fx.RowsAffected != nil {
			res.RowsAffected = *fx.RowsAffected
		}
	}
	call.RowsAffected = &res.RowsAffected
	return res, nil
}

func (m *MockSQL) Query(_ context.Context, sql string, params []any) (*Result, error) {
	return m.query(sql, params, false)
}

func (m *MockSQL) Exec(_ context.Context, sql string, params []any) (*ExecResult, error) {
	return m.exec(sql, params, false)
}

func (m *MockSQL) Begin(context.Context) (Tx, error) {
	m.rec.finish(MockCall{Conn: m.name, Op: "begin"}, nil)
	return &mockTx{m: m}, nil
}

type mockTx struct{ m *MockSQL }

func (t *mockTx) Query(_ context.Context, sql string, params []any) (*Result, error) {
	return t.m.query(sql, params, true)
}

func (t *mockTx) Exec(_ context.Context, sql string, params []any) (*ExecResult, error) {
	return t.m.exec(sql, params, true)
}

func (t *mockTx) Commit(context.Context) error {
	t.m.rec.finish(MockCall{Conn: t.m.name, Op: "commit"}, nil)
	return nil
}

func (t *mockTx) Rollback(context.Context) error {
	t.m.rec.finish(MockCall{Conn: t.m.name, Op: "rollback"}, nil)
	return nil
}

// MockHTTP is an API stand-in for `bridgerr test --mock`.
type MockHTTP struct {
	name string
	fx   *ConnFixtures
	rec  *Recorder
}

// NewMockHTTP returns a mock for an http connection.
func NewMockHTTP(name string, fx *ConnFixtures, rec *Recorder) *MockHTTP {
	if fx == nil {
		fx = &ConnFixtures{}
	}
	return &MockHTTP{name: name, fx: fx, rec: rec}
}

func (m *MockHTTP) Name() string                { return m.name }
func (m *MockHTTP) Type() string                { return "http" }
func (m *MockHTTP) Target() string              { return "mock" }
func (m *MockHTTP) Check(context.Context) error { return nil }
func (m *MockHTTP) Close() error                { return nil }

func (m *MockHTTP) find(method, path string) (*HTTPFixture, []string) {
	tried := []string{}
	for _, fx := range m.fx.Request {
		if (fx.Method != "" && !strings.EqualFold(fx.Method, method)) || !fx.re.MatchString(path) {
			tried = append(tried, fx.pattern())
			continue
		}
		if take(fx.Times, &fx.used) {
			return fx, nil
		}
		tried = append(tried, spent(fx.pattern(), fx.Times))
	}
	return nil, tried
}

func (m *MockHTTP) Do(_ context.Context, req HTTPRequest) (resp *HTTPResponse, err error) {
	call := httpCall(m.name, req)
	defer func() { m.rec.finish(call, err) }()
	if _, _, _, err := prepare(&url.URL{Scheme: "http", Host: "mock"}, req); err != nil {
		return nil, err
	}
	fx, tried := m.find(call.Method, call.Route())
	if fx == nil {
		if m.fx.Strict {
			return nil, &UnmatchedError{Call: call, Tried: tried}
		}
		call.Default, call.Status = true, 200
		return &HTTPResponse{Status: 200, Headers: map[string]string{"content-type": "application/json"}, Body: []byte("{}")}, nil
	}
	if fx.Error != "" {
		return nil, fmt.Errorf("%s", fx.Error)
	}
	resp = &HTTPResponse{Status: fx.Status, Headers: map[string]string{}}
	if resp.Status == 0 {
		resp.Status = 200
	}
	call.Status = resp.Status
	for k, v := range fx.Headers {
		resp.Headers[strings.ToLower(k)] = v
	}
	if fx.JSON == nil {
		resp.Body = []byte(fx.Body)
		return resp, nil
	}
	if resp.Body, err = json.Marshal(fx.JSON); err != nil {
		return nil, fmt.Errorf("the json of fixture %s cannot be encoded: %w", fx.pattern(), err)
	}
	if _, ok := resp.Headers["content-type"]; !ok {
		resp.Headers["content-type"] = "application/json"
	}
	return resp, nil
}
