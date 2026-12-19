package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
)

// MockCall is one recorded interaction with a mock connector.
type MockCall struct {
	Conn   string `json:"conn"`
	Op     string `json:"op"`
	SQL    string `json:"sql,omitempty"`
	Params []any  `json:"params,omitempty"`
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Body   string `json:"body,omitempty"`
	InTx   bool   `json:"in_tx,omitempty"`
}

// Recorder collects calls across all mock connectors of one run.
type Recorder struct {
	mu    sync.Mutex
	calls []MockCall
}

func (r *Recorder) add(c MockCall) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, c)
}

// Calls returns everything recorded so far.
func (r *Recorder) Calls() []MockCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]MockCall(nil), r.calls...)
}

// SQLFixture answers statements whose text matches Match (a case-insensitive
// regular expression tested against the whitespace-normalised SQL).
type SQLFixture struct {
	Match        string           `json:"match"`
	Rows         []map[string]any `json:"rows"`
	RowsAffected *int64           `json:"rowsAffected"`
	LastInsertID *int64           `json:"lastInsertId"`
	// Error makes the statement fail with this message (and optional code).
	Error string `json:"error"`
	Code  string `json:"code"`
	// Times limits the fixture to its first Times matching calls; later
	// calls fall through to the next fixture that matches. 0 means always.
	Times int `json:"times"`

	re   *regexp.Regexp
	used int
}

// HTTPFixture answers requests by method and path (regular expression).
type HTTPFixture struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	JSON    any               `json:"json"`
	Body    string            `json:"body"`
	Error   string            `json:"error"`
	// Times: see SQLFixture.Times.
	Times int `json:"times"`

	re   *regexp.Regexp
	used int
}

// take reports whether a fixture limited to times calls may answer one more.
// Hooks run their host calls one at a time, so a plain counter is enough.
func take(times int, used *int) bool {
	if times > 0 && *used >= times {
		return false
	}
	*used++
	return true
}

// Fixtures is the content of a --mock file: per connection name (or alias),
// canned answers. Unmatched queries return no rows, unmatched statements
// report one affected row, unmatched requests answer 200 {}.
type Fixtures map[string]*ConnFixtures

type ConnFixtures struct {
	Query   []*SQLFixture  `json:"query"`
	Exec    []*SQLFixture  `json:"exec"`
	Request []*HTTPFixture `json:"request"`
}

// LoadFixtures reads a fixtures file.
func LoadFixtures(path string) (Fixtures, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixtures
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for name, cf := range f {
		if cf == nil {
			continue
		}
		for _, list := range [][]*SQLFixture{cf.Query, cf.Exec} {
			for _, fx := range list {
				if fx.Times < 0 {
					return nil, fmt.Errorf("%s: %s: times must not be negative", path, name)
				}
				re, err := regexp.Compile("(?is)" + fx.Match)
				if err != nil {
					return nil, fmt.Errorf("%s: %s: invalid match %q: %w", path, name, fx.Match, err)
				}
				fx.re = re
			}
		}
		for _, fx := range cf.Request {
			re, err := regexp.Compile("(?i)^(?:" + fx.Path + ")$")
			if err != nil {
				return nil, fmt.Errorf("%s: %s: invalid path %q: %w", path, name, fx.Path, err)
			}
			fx.re = re
		}
	}
	return f, nil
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

func (m *MockSQL) query(sql string, params []any, inTx bool) (*Result, error) {
	if _, err := DecodeParams(params, m.kind != "sqlite"); err != nil {
		return nil, err
	}
	sql = normSQL(sql)
	m.rec.add(MockCall{Conn: m.name, Op: "query", SQL: sql, Params: params, InTx: inTx})
	for _, fx := range m.fx.Query {
		if fx.re.MatchString(sql) && take(fx.Times, &fx.used) {
			if fx.Error != "" {
				return nil, &SQLError{Code: fx.Code, Message: fx.Error}
			}
			res := &Result{Rows: []map[string]any{}}
			for _, r := range fx.Rows {
				res.Rows = append(res.Rows, r)
			}
			return res, nil
		}
	}
	return &Result{Rows: []map[string]any{}}, nil
}

func (m *MockSQL) exec(sql string, params []any, inTx bool) (*ExecResult, error) {
	if _, err := DecodeParams(params, m.kind != "sqlite"); err != nil {
		return nil, err
	}
	sql = normSQL(sql)
	m.rec.add(MockCall{Conn: m.name, Op: "exec", SQL: sql, Params: params, InTx: inTx})
	for _, fx := range m.fx.Exec {
		if fx.re.MatchString(sql) && take(fx.Times, &fx.used) {
			if fx.Error != "" {
				return nil, &SQLError{Code: fx.Code, Message: fx.Error}
			}
			out := &ExecResult{RowsAffected: 1, LastInsertID: fx.LastInsertID}
			if fx.RowsAffected != nil {
				out.RowsAffected = *fx.RowsAffected
			}
			return out, nil
		}
	}
	return &ExecResult{RowsAffected: 1}, nil
}

func (m *MockSQL) Query(_ context.Context, sql string, params []any) (*Result, error) {
	return m.query(sql, params, false)
}

func (m *MockSQL) Exec(_ context.Context, sql string, params []any) (*ExecResult, error) {
	return m.exec(sql, params, false)
}

func (m *MockSQL) Begin(context.Context) (Tx, error) {
	m.rec.add(MockCall{Conn: m.name, Op: "begin"})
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
	t.m.rec.add(MockCall{Conn: t.m.name, Op: "commit"})
	return nil
}

func (t *mockTx) Rollback(context.Context) error {
	t.m.rec.add(MockCall{Conn: t.m.name, Op: "rollback"})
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

func (m *MockHTTP) Do(_ context.Context, req HTTPRequest) (*HTTPResponse, error) {
	method := strings.ToUpper(req.Method)
	p := req.Path
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	m.rec.add(MockCall{Conn: m.name, Op: "request", Method: method, Path: req.Path, Body: string(req.Body)})
	for _, fx := range m.fx.Request {
		if fx.Method != "" && !strings.EqualFold(fx.Method, method) {
			continue
		}
		if !fx.re.MatchString(p) || !take(fx.Times, &fx.used) {
			continue
		}
		if fx.Error != "" {
			return nil, fmt.Errorf("%s", fx.Error)
		}
		resp := &HTTPResponse{Status: fx.Status, Headers: map[string]string{}}
		if resp.Status == 0 {
			resp.Status = 200
		}
		for k, v := range fx.Headers {
			resp.Headers[strings.ToLower(k)] = v
		}
		if fx.JSON != nil {
			b, _ := json.Marshal(fx.JSON)
			resp.Body = b
			if _, ok := resp.Headers["content-type"]; !ok {
				resp.Headers["content-type"] = "application/json"
			}
		} else {
			resp.Body = []byte(fx.Body)
		}
		return resp, nil
	}
	return &HTTPResponse{Status: 200, Headers: map[string]string{"content-type": "application/json"}, Body: []byte("{}")}, nil
}
