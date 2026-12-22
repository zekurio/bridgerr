package sandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fastschema/qjs"

	"github.com/zekurio/bridgerr/internal/connector"
)

// The Go half of the host boundary. The JavaScript half is a convenience for
// adapter authors, not a guard: a hostile script can send any operation with
// any payload, so every limit and every permission is enforced here.

// Limits on a single host call.
const (
	maxPayload = 8 << 20
	// maxPayloadValues caps how many JSON values a payload may hold. Decoded,
	// "[0,0,0,…]" takes twenty times the memory it took as text.
	maxPayloadValues = 200_000
	// maxExcerpt is how much of a response an HttpError quotes, in characters.
	maxExcerpt = 300
)

// hostError is the JSON shape of an error crossing into the sandbox.
type hostError struct {
	Name       string `json:"name,omitempty"`
	Message    string `json:"message"`
	Code       string `json:"code,omitempty"`
	Constraint string `json:"constraint,omitempty"`
}

// hostFunc is the single function exported to the sandbox:
// (op string, payload JSON string) → JSON string {"ok": …} | {"err": …}.
func (r *run) hostFunc(this *qjs.This) (*qjs.Value, error) {
	c := this.Context()
	reply := func(v any) (*qjs.Value, error) {
		b, err := encodeJSON(v)
		if err != nil {
			b = []byte(`{"err":{"message":"host result is not serialisable"}}`)
		}
		// The library's NewString leaks its copy of the text into the
		// sandbox's memory, which a few large responses would exhaust, and
		// does not notice when there is no room for it.
		buf := c.Malloc(uint64(len(b)) + 1)
		if buf == 0 {
			return nil, errors.New("out of memory")
		}
		defer c.FreeHandle(buf)
		c.MemWrite(uint32(buf), append(b, 0))
		return c.Call("QJS_NewString", c.Raw(), buf), nil
	}
	args := this.Args()
	// Arguments are duplicated for us; without this every payload would stay
	// allocated until the hook ends.
	defer func() {
		for _, a := range args {
			a.Free()
		}
	}()
	// Reading an object as a string would run its toString().
	if len(args) < 2 || !args[0].IsString() || !args[1].IsString() {
		return reply(map[string]any{"err": hostError{Message: "malformed host call"}})
	}
	res, err := r.dispatch(text(args[0]), []byte(text(args[1])))
	if err != nil {
		he := hostError{Message: err.Error()}
		var se *connector.SQLError
		if errors.As(err, &se) {
			he.Name, he.Message, he.Code, he.Constraint = "SqlError", se.Message, se.Code, se.Constraint
		}
		return reply(map[string]any{"err": he})
	}
	return reply(map[string]any{"ok": res})
}

// decode parses a payload whose size dispatch has already checked.
func decode(payload []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return errors.New("malformed arguments")
	}
	return nil
}

// countValues counts the separators outside strings, which is the number of
// values in a JSON text give or take the nesting.
func countValues(payload []byte) int {
	n, inString := 0, false
	for i := 0; i < len(payload); i++ {
		switch c := payload[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case !inString && (c == ',' || c == '[' || c == '{'):
			n++
		}
	}
	return n
}

func (r *run) dispatch(op string, payload []byte) (any, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, errors.New("deadline exceeded")
	}
	if len(payload) > maxPayload {
		return nil, fmt.Errorf("host call with %s of arguments; the limit is %s", fmtBytes(int64(len(payload))), fmtBytes(maxPayload))
	}
	if countValues(payload) > maxPayloadValues {
		return nil, fmt.Errorf("host call with more than %d values", maxPayloadValues)
	}
	switch op {
	case "init":
		return r.init(), nil
	case "log":
		var p struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		r.log(p.Level, p.Msg)
		return nil, nil
	}
	// Everything below is only reachable through ctx, which the pure hooks
	// (describe, options) never receive.
	if r.inv.Hook == HookDescribe || r.inv.Hook == HookOptions {
		return nil, errors.New("not available outside a hook")
	}
	switch {
	case strings.HasPrefix(op, "sql."):
		return r.sqlOp(op, payload)
	case op == "http.request":
		return r.httpOp(payload)
	case strings.HasPrefix(op, "crypto."):
		return r.cryptoOp(op, payload)
	}
	return nil, fmt.Errorf("unknown host operation %q", op)
}

func (r *run) init() any {
	inv := r.inv
	type connInfo struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	conns := make([]connInfo, 0, len(inv.Conns))
	for name, c := range inv.Conns {
		conns = append(conns, connInfo{Name: name, Type: c.Type()})
	}
	sort.Slice(conns, func(i, j int) bool { return conns[i].Name < conns[j].Name })
	keys := make([]string, 0, len(inv.Keys))
	for name := range inv.Keys {
		keys = append(keys, name)
	}
	sort.Strings(keys)

	user := inv.User
	if user.Groups == nil {
		user.Groups = []string{}
	}
	if user.Claims == nil {
		user.Claims = map[string]any{}
	}
	link := inv.Link
	if link.State == nil {
		link.State = map[string]any{}
	}
	if link.Status == "" {
		link.Status = "unlinked"
	}
	settings := inv.Service.Settings
	if settings == nil {
		settings = map[string]any{}
	}
	input := inv.Input // null outside actions
	if input == nil && inv.Hook == HookAction {
		input = map[string]any{}
	}
	raw := func(m json.RawMessage, fallback string) json.RawMessage {
		if len(m) == 0 {
			return json.RawMessage(fallback)
		}
		return m
	}
	return map[string]any{
		"hook":        inv.Hook,
		"action":      inv.Action,
		"event":       inv.Event,
		"user":        user,
		"options":     raw(inv.Options, "{}"),
		"prevOptions": raw(inv.PrevOptions, "null"),
		"input":       input,
		"link":        link,
		"settings":    settings,
		"service":     inv.Service,
		"conns":       conns,
		"keys":        keys,
	}
}

// ---------------------------------------------------------------------------
// SQL
// ---------------------------------------------------------------------------

func (r *run) sqlConn(name string) (connector.SQL, error) {
	c, ok := r.inv.Conns[name]
	if !ok {
		return nil, fmt.Errorf("connection %q is not bound to this service", name)
	}
	db, ok := c.(connector.SQL)
	if !ok {
		return nil, fmt.Errorf("connection %q is not a database", name)
	}
	return db, nil
}

// freeConn is sqlConn for work outside a transaction. While one is open on
// the same connection that is nearly always a slip: the statement would not
// be part of the transaction, and on SQLite it would wait for the lock the
// transaction holds until the hook times out.
func (r *run) freeConn(name string) (connector.SQL, error) {
	for _, t := range r.txs {
		if t.conn == name {
			return nil, fmt.Errorf("a transaction is open on ctx.conn.%s: use the tx argument of tx(fn) until fn returns", name)
		}
	}
	return r.sqlConn(name)
}

var errTxClosed = errors.New("this transaction has already ended: tx is only valid inside the function passed to tx(fn)")

func (r *run) sqlOp(op string, payload []byte) (any, error) {
	var p struct {
		Conn   string `json:"conn"`
		Tx     string `json:"tx"`
		SQL    string `json:"sql"`
		Params []any  `json:"params"`
	}
	if err := decode(payload, &p); err != nil {
		return nil, err
	}
	switch op {
	case "sql.begin":
		if len(r.txs) >= maxOpenTx {
			return nil, fmt.Errorf("too many open transactions (limit %d)", maxOpenTx)
		}
		db, err := r.freeConn(p.Conn)
		if err != nil {
			return nil, err
		}
		tx, err := db.Begin(r.ctx)
		if err != nil {
			return nil, err
		}
		r.txSeq++
		id := "tx" + strconv.Itoa(r.txSeq)
		r.txs[id] = &openTx{conn: p.Conn, tx: tx}
		return id, nil
	case "sql.commit", "sql.rollback":
		t, ok := r.txs[p.Tx]
		if !ok {
			return nil, errTxClosed
		}
		delete(r.txs, p.Tx)
		if op == "sql.rollback" {
			return nil, t.tx.Rollback(r.ctx)
		}
		err := t.tx.Commit(r.ctx)
		if t.writes {
			r.note(connector.StatementEffect("", "COMMIT", err))
		}
		return nil, err
	case "sql.query", "sql.exec":
		if op == "sql.exec" && r.inv.Hook == HookFind {
			return nil, errors.New("find(ctx) must not change anything: use query or queryOne")
		}
		var ex connector.Executor
		note := r.note
		if p.Tx != "" {
			t, ok := r.txs[p.Tx]
			if !ok || t.conn != p.Conn {
				return nil, errTxClosed
			}
			ex = t.tx
			note = func(e connector.Effect, _ string) { t.writes = t.writes || e != connector.NoEffect }
		} else {
			db, err := r.freeConn(p.Conn)
			if err != nil {
				return nil, err
			}
			ex = db
		}
		dbType := r.inv.Conns[p.Conn].Type()
		if strings.TrimSpace(p.SQL) == "" {
			return nil, errors.New("empty SQL statement")
		}
		if op == "sql.query" {
			res, err := ex.Query(r.ctx, p.SQL, p.Params)
			note(connector.StatementEffect(dbType, p.SQL, err))
			if err != nil {
				return nil, err
			}
			rows := make([]any, len(res.Rows))
			for i, row := range res.Rows {
				rows[i] = connector.EscapeMark(row, row)
			}
			return rows, nil
		}
		res, err := ex.Exec(r.ctx, p.SQL, p.Params)
		note(connector.StatementEffect(dbType, p.SQL, err))
		if err != nil {
			return nil, err
		}
		out := map[string]any{"rowsAffected": res.RowsAffected}
		if res.LastInsertID != nil {
			out["lastInsertId"] = connector.ToJSON(*res.LastInsertID)
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown host operation %q", op)
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

func (r *run) httpOp(payload []byte) (any, error) {
	var p struct {
		Conn        string      `json:"conn"`
		Method      string      `json:"method"`
		Path        string      `json:"path"`
		Query       [][2]string `json:"query"`
		Headers     [][2]string `json:"headers"`
		Body        *string     `json:"body"`
		ContentType string      `json:"contentType"`
	}
	if err := decode(payload, &p); err != nil {
		return nil, err
	}
	c, ok := r.inv.Conns[p.Conn]
	if !ok {
		return nil, fmt.Errorf("connection %q is not bound to this service", p.Conn)
	}
	api, ok := c.(connector.HTTP)
	if !ok {
		return nil, fmt.Errorf("connection %q is not an HTTP connection", p.Conn)
	}
	req := connector.HTTPRequest{Method: p.Method, Path: p.Path, Query: map[string][]string{}, Headers: map[string]string{}}
	for _, q := range p.Query {
		req.Query[q[0]] = append(req.Query[q[0]], q[1])
	}
	hasContentType := false
	for _, h := range p.Headers {
		req.Headers[h[0]] = h[1]
		hasContentType = hasContentType || strings.EqualFold(h[0], "Content-Type")
	}
	if p.Body != nil {
		req.Body = []byte(*p.Body)
		if !hasContentType && p.ContentType != "" {
			req.Headers["Content-Type"] = p.ContentType
		}
	}
	resp, err := api.Do(r.ctx, req)
	r.hide(c)
	r.note(req.Effect(resp, err))
	if err != nil {
		return nil, err
	}
	// The start of the body for an HttpError. It is cut here because only
	// here half a secret at the end can be avoided.
	body := string(resp.Body[:min(len(resp.Body), longestSecret)])
	excerpt := strings.Join(strings.Fields(strings.ToValidUTF8(r.known.clean(body), "\uFFFD")), " ")
	if chars := []rune(excerpt); len(chars) > maxExcerpt {
		excerpt = string(chars[:maxExcerpt])
	}
	return map[string]any{
		"excerpt": excerpt,
		"status":  resp.Status,
		"headers": resp.Headers,
		"body":    strings.ToValidUTF8(string(resp.Body), "\uFFFD"),
	}, nil
}
