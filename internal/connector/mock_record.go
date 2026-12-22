package connector

import (
	"context"
	"errors"
	"strings"
	"sync"
)

// MockCall is one recorded interaction with a connector and its answer.
type MockCall struct {
	Conn   string `json:"conn"`
	Op     string `json:"op"`
	SQL    string `json:"sql,omitempty"`
	Params []any  `json:"params,omitempty"`
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Body   string `json:"body,omitempty"`
	InTx   bool   `json:"in_tx,omitempty"`

	// The answer: rows of a query, rows affected by a statement, the status
	// of a response, or the error.
	Rows         *int64 `json:"rows,omitempty"`
	RowsAffected *int64 `json:"rows_affected,omitempty"`
	Status       int    `json:"status,omitempty"`
	Error        string `json:"error,omitempty"`
	// Default marks a mock answer that no fixture supplied.
	Default bool `json:"default,omitempty"`
	// Unmatched marks a call a strict mock refused; Tried lists the patterns
	// that did not match.
	Unmatched bool     `json:"unmatched,omitempty"`
	Tried     []string `json:"tried,omitempty"`
}

// Text is the statement, or the method and path of a request.
func (c MockCall) Text() string {
	if c.Method != "" {
		return c.Method + " " + c.Path
	}
	return c.SQL
}

// Route is the path of a request without its query, as a fixture's `path` has
// to match it.
func (c MockCall) Route() string {
	path, _, _ := strings.Cut(c.Path, "?")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}

// Recorder collects calls across all connectors of one run.
type Recorder struct {
	mu    sync.Mutex
	calls []MockCall
}

// finish records a call with its outcome. A nil Recorder records nothing.
func (r *Recorder) finish(c MockCall, err error) {
	if r == nil {
		return
	}
	if err != nil {
		c.Error = err.Error()
		var ue *UnmatchedError
		if errors.As(err, &ue) {
			c.Error, c.Unmatched, c.Tried = "", true, ue.Tried
		}
	}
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

// Record returns c with every call written to rec under the given name. Mocks
// record on their own and must not be wrapped.
func Record(name string, c Connector, rec *Recorder) Connector {
	switch x := c.(type) {
	case SQL:
		return &recordedSQL{SQL: x, name: name, rec: rec}
	case HTTP:
		return &recordedHTTP{HTTP: x, name: name, rec: rec}
	}
	return c
}

func recordQuery(ctx context.Context, e Executor, rec *Recorder, call MockCall, sql string) (*Result, error) {
	call.Op, call.SQL = "query", normSQL(sql)
	res, err := e.Query(ctx, sql, call.Params)
	if err == nil {
		n := int64(len(res.Rows))
		call.Rows = &n
	}
	rec.finish(call, err)
	return res, err
}

func recordExec(ctx context.Context, e Executor, rec *Recorder, call MockCall, sql string) (*ExecResult, error) {
	call.Op, call.SQL = "exec", normSQL(sql)
	res, err := e.Exec(ctx, sql, call.Params)
	if err == nil {
		n := res.RowsAffected
		call.RowsAffected = &n
	}
	rec.finish(call, err)
	return res, err
}

type recordedSQL struct {
	SQL
	name string
	rec  *Recorder
}

func (r *recordedSQL) Query(ctx context.Context, sql string, params []any) (*Result, error) {
	return recordQuery(ctx, r.SQL, r.rec, MockCall{Conn: r.name, Params: params}, sql)
}

func (r *recordedSQL) Exec(ctx context.Context, sql string, params []any) (*ExecResult, error) {
	return recordExec(ctx, r.SQL, r.rec, MockCall{Conn: r.name, Params: params}, sql)
}

func (r *recordedSQL) Begin(ctx context.Context) (Tx, error) {
	tx, err := r.SQL.Begin(ctx)
	r.rec.finish(MockCall{Conn: r.name, Op: "begin"}, err)
	if err != nil {
		return nil, err
	}
	return &recordedTx{Tx: tx, name: r.name, rec: r.rec}, nil
}

type recordedTx struct {
	Tx
	name string
	rec  *Recorder
}

func (r *recordedTx) Query(ctx context.Context, sql string, params []any) (*Result, error) {
	return recordQuery(ctx, r.Tx, r.rec, MockCall{Conn: r.name, Params: params, InTx: true}, sql)
}

func (r *recordedTx) Exec(ctx context.Context, sql string, params []any) (*ExecResult, error) {
	return recordExec(ctx, r.Tx, r.rec, MockCall{Conn: r.name, Params: params, InTx: true}, sql)
}

func (r *recordedTx) Commit(ctx context.Context) error {
	err := r.Tx.Commit(ctx)
	r.rec.finish(MockCall{Conn: r.name, Op: "commit"}, err)
	return err
}

func (r *recordedTx) Rollback(ctx context.Context) error {
	err := r.Tx.Rollback(ctx)
	r.rec.finish(MockCall{Conn: r.name, Op: "rollback"}, err)
	return err
}

type recordedHTTP struct {
	HTTP
	name string
	rec  *Recorder
}

func httpCall(name string, req HTTPRequest) MockCall {
	return MockCall{Conn: name, Op: "request", Method: strings.ToUpper(req.Method), Path: req.Path, Body: string(req.Body)}
}

func (r *recordedHTTP) Secrets() []string { return Secrets(r.HTTP) }

func (r *recordedHTTP) Do(ctx context.Context, req HTTPRequest) (*HTTPResponse, error) {
	call := httpCall(r.name, req)
	resp, err := r.HTTP.Do(ctx, req)
	if err == nil {
		call.Status = resp.Status
	}
	r.rec.finish(call, err)
	return resp, err
}
