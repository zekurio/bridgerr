package sandbox

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/connector"
)

// assertions is JavaScript every script of runJS starts with.
const assertions = `import { defineAdapter, path, UserError, HttpError, SqlError } from "bridgerr";
function eq(got, want, what) {
	const [g, w] = [JSON.stringify(got), JSON.stringify(want)];
	if (g !== w) throw new Error((what ? what + ": " : "") + "got " + g + ", want " + w);
}
function throws(fn, text, what) {
	try { fn(); } catch (e) {
		if (!String(e.message).includes(text)) throw new Error((what ?? "") + " threw " + JSON.stringify(e.message) + ", want " + JSON.stringify(text));
		return e;
	}
	throw new Error((what ?? fn) + " did not throw");
}
`

// runJS runs body as register(ctx) and fails the test when it throws.
func runJS(t *testing.T, body string, mod func(*Invocation)) *Outcome {
	t.Helper()
	out := exec(t, newRT(), HookRegister, assertions+"export function register(ctx) {\n"+body+"\n}", mod)
	if out.Err != nil {
		t.Fatal(out.Err.Detail())
	}
	return out
}

func withConns(conns ...connector.Connector) func(*Invocation) {
	return func(inv *Invocation) {
		inv.Conns = map[string]connector.Connector{}
		for _, c := range conns {
			inv.Conns[c.Name()] = c
		}
	}
}

// fakeDB answers every statement with rows and remembers what it was asked.
type fakeDB struct {
	name, kind string
	rows       []map[string]any
	err        error    // what exec fails with
	noRow      bool     // exec finds nothing to change
	calls      []string // "sql <- params"
	begun      int
	ended      []string
}

func (f *fakeDB) Name() string                { return f.name }
func (f *fakeDB) Type() string                { return f.kind }
func (f *fakeDB) Target() string              { return "fake" }
func (f *fakeDB) Check(context.Context) error { return nil }
func (f *fakeDB) Close() error                { return nil }

func (f *fakeDB) note(sql string, params []any) {
	b, _ := json.Marshal(params)
	f.calls = append(f.calls, strings.TrimSpace(sql)+" <- "+string(b))
}

func (f *fakeDB) Query(_ context.Context, sql string, params []any) (*connector.Result, error) {
	f.note(sql, params)
	return &connector.Result{Rows: f.rows}, nil
}

func (f *fakeDB) Exec(_ context.Context, sql string, params []any) (*connector.ExecResult, error) {
	f.note(sql, params)
	if f.err != nil {
		return nil, f.err
	}
	if f.noRow {
		return &connector.ExecResult{}, nil
	}
	return &connector.ExecResult{RowsAffected: 1}, nil
}

func (f *fakeDB) Begin(context.Context) (connector.Tx, error) {
	f.begun++
	return fakeTx{f}, nil
}

type fakeTx struct{ *fakeDB }

func (t fakeTx) Commit(context.Context) error   { t.ended = append(t.ended, "commit"); return nil }
func (t fakeTx) Rollback(context.Context) error { t.ended = append(t.ended, "rollback"); return nil }

// fakeAPI answers every request with status and body and remembers it.
type fakeAPI struct {
	status int
	body   string
	last   connector.HTTPRequest
	calls  int
}

func (f *fakeAPI) Name() string                { return "api" }
func (f *fakeAPI) Type() string                { return "http" }
func (f *fakeAPI) Target() string              { return "fake" }
func (f *fakeAPI) Check(context.Context) error { return nil }
func (f *fakeAPI) Close() error                { return nil }

func (f *fakeAPI) Do(_ context.Context, req connector.HTTPRequest) (*connector.HTTPResponse, error) {
	f.last = req
	f.calls++
	return &connector.HTTPResponse{Status: f.status, Headers: map[string]string{"content-type": "application/json; charset=utf-8"}, Body: []byte(f.body)}, nil
}

func wantCalls(t *testing.T, db *fakeDB, want ...string) {
	t.Helper()
	if got, exp := strings.Join(db.calls, "\n"), strings.Join(want, "\n"); got != exp {
		t.Errorf("statements:\n%s\nwant:\n%s", got, exp)
	}
}
