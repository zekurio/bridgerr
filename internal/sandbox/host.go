package sandbox

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/fastschema/qjs"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/zekurio/bridgerr/internal/connector"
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
	args := this.Args()
	reply := func(v any) (*qjs.Value, error) {
		b, err := encodeJSON(v)
		if err != nil {
			b = []byte(`{"err":{"message":"host result is not serialisable"}}`)
		}
		return this.Context().NewString(string(b)), nil
	}
	if len(args) < 2 {
		return reply(map[string]any{"err": hostError{Message: "malformed host call"}})
	}
	op, payload := args[0].String(), args[1].String()
	res, err := r.dispatch(op, []byte(payload))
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

func decode(payload []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return errors.New("malformed arguments")
	}
	return nil
}

func (r *run) dispatch(op string, payload []byte) (any, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, errors.New("deadline exceeded")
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
	svc := inv.Service
	if svc.Settings == nil {
		svc.Settings = map[string]any{}
	}
	input := inv.Input
	if input == nil {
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
		"service":     svc,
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
		db, err := r.sqlConn(p.Conn)
		if err != nil {
			return nil, err
		}
		if len(r.txs) >= maxOpenTx {
			return nil, fmt.Errorf("too many open transactions (limit %d)", maxOpenTx)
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
			return nil, errors.New("transaction is not open")
		}
		delete(r.txs, p.Tx)
		if op == "sql.commit" {
			return nil, t.tx.Commit(r.ctx)
		}
		return nil, t.tx.Rollback(r.ctx)
	case "sql.query", "sql.exec":
		var ex connector.Executor
		if p.Tx != "" {
			t, ok := r.txs[p.Tx]
			if !ok || t.conn != p.Conn {
				return nil, errors.New("transaction is not open")
			}
			ex = t.tx
		} else {
			db, err := r.sqlConn(p.Conn)
			if err != nil {
				return nil, err
			}
			ex = db
		}
		if strings.TrimSpace(p.SQL) == "" {
			return nil, errors.New("empty SQL statement")
		}
		if op == "sql.query" {
			res, err := ex.Query(r.ctx, p.SQL, p.Params)
			if err != nil {
				return nil, err
			}
			return res.Rows, nil
		}
		res, err := ex.Exec(r.ctx, p.SQL, p.Params)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"rowsAffected": res.RowsAffected}
		if res.LastInsertID != nil {
			out["lastInsertId"] = *res.LastInsertID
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
		Conn        string              `json:"conn"`
		Method      string              `json:"method"`
		Path        string              `json:"path"`
		Query       map[string][]string `json:"query"`
		Headers     map[string]string   `json:"headers"`
		Body        *string             `json:"body"`
		ContentType string              `json:"contentType"`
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
	req := connector.HTTPRequest{Method: p.Method, Path: p.Path, Query: p.Query, Headers: map[string]string{}}
	hasContentType := false
	for k, v := range p.Headers {
		req.Headers[k] = v
		if strings.EqualFold(k, "Content-Type") {
			hasContentType = true
		}
	}
	if p.Body != nil {
		req.Body = []byte(*p.Body)
		if !hasContentType && p.ContentType != "" {
			req.Headers["Content-Type"] = p.ContentType
		}
	}
	resp, err := api.Do(r.ctx, req)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"status":  resp.Status,
		"headers": resp.Headers,
		"body":    strings.ToValidUTF8(string(resp.Body), "\uFFFD"),
	}, nil
}

// ---------------------------------------------------------------------------
// crypto
// ---------------------------------------------------------------------------

// track remembers a generated value so it can be scrubbed from logs.
func (r *run) track(v string) string {
	if len(v) >= minRedactLen {
		r.secrets = append(r.secrets, v)
	}
	return v
}

// keyArg accepts key material from the script (a string or Uint8Array) or a
// handle to one of the service's keys ({"$key": name}), which only the host
// can turn into bytes.
func (r *run) keyArg(v any) ([]byte, error) {
	if m, ok := v.(map[string]any); ok {
		if name, ok := m[keyHandle].(string); ok && len(m) == 1 {
			key, ok := r.inv.Keys[name]
			if !ok {
				return nil, fmt.Errorf("key %q is not bound to this service", name)
			}
			return key, nil
		}
	}
	return bytesArg(v, "key")
}

// keyHandle is the single property of a `ctx.keys.<name>` handle.
const keyHandle = "$key"

// bytesArg accepts a JS string or a Uint8Array ({"$bytes": base64}).
func bytesArg(v any, what string) ([]byte, error) {
	switch x := v.(type) {
	case string:
		return []byte(x), nil
	case map[string]any:
		if s, ok := x[connector.BytesKey].(string); ok && len(x) == 1 {
			b, err := base64.StdEncoding.DecodeString(s)
			if err == nil {
				return b, nil
			}
		}
	}
	return nil, fmt.Errorf("%s must be a string or Uint8Array", what)
}

func intArg(n json.Number, what string, min, max int) (int, error) {
	if n == "" {
		return 0, fmt.Errorf("%s is required", what)
	}
	i, err := strconv.Atoi(n.String())
	if err != nil {
		f, ferr := n.Float64()
		if ferr != nil || f != float64(int(f)) {
			return 0, fmt.Errorf("%s must be an integer", what)
		}
		i = int(f)
	}
	if i < min || i > max {
		return 0, fmt.Errorf("%s must be between %d and %d", what, min, max)
	}
	return i, nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, errors.New("system random source failed")
	}
	return b, nil
}

func (r *run) cryptoOp(op string, payload []byte) (any, error) {
	switch op {
	case "crypto.randomPassword":
		var p passwordOptions
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		pw, err := randomPassword(p)
		if err != nil {
			return nil, err
		}
		return r.track(pw), nil

	case "crypto.randomHex", "crypto.randomBase64Url", "crypto.randomBytes":
		var p struct {
			N json.Number `json:"n"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		n, err := intArg(p.N, "n", 1, 1024)
		if err != nil {
			return nil, err
		}
		b, err := randomBytes(n)
		if err != nil {
			return nil, err
		}
		switch op {
		case "crypto.randomHex":
			return r.track(hex.EncodeToString(b)), nil
		case "crypto.randomBase64Url":
			return r.track(base64.RawURLEncoding.EncodeToString(b)), nil
		}
		return map[string]any{connector.BytesKey: base64.StdEncoding.EncodeToString(b)}, nil

	case "crypto.randomUUID":
		b, err := randomBytes(16)
		if err != nil {
			return nil, err
		}
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil

	case "crypto.bcryptHash":
		var p struct {
			Password string      `json:"password"`
			Cost     json.Number `json:"cost"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		cost := 10
		if p.Cost != "" {
			var err error
			if cost, err = intArg(p.Cost, "cost", bcrypt.MinCost, 15); err != nil {
				return nil, err
			}
		}
		if len(p.Password) > 72 {
			return nil, errors.New("bcrypt cannot hash passwords longer than 72 bytes")
		}
		h, err := bcrypt.GenerateFromPassword([]byte(p.Password), cost)
		if err != nil {
			return nil, errors.New("bcrypt failed")
		}
		return r.track(string(h)), nil

	case "crypto.bcryptVerify":
		var p struct {
			Password string `json:"password"`
			Hash     string `json:"hash"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		return bcrypt.CompareHashAndPassword([]byte(p.Hash), []byte(p.Password)) == nil, nil

	case "crypto.argon2idHash":
		var p struct {
			Password string        `json:"password"`
			Options  argon2Options `json:"options"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		h, err := argon2idHash(p.Password, p.Options)
		if err != nil {
			return nil, err
		}
		return r.track(h), nil

	case "crypto.argon2idVerify":
		var p struct {
			Password string `json:"password"`
			Hash     string `json:"hash"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		return argon2idVerify(p.Password, p.Hash), nil

	case "crypto.sha256":
		var p struct {
			Data any `json:"data"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		data, err := bytesArg(p.Data, "data")
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil

	case "crypto.hmacSha256":
		var p struct {
			Key  any `json:"key"`
			Data any `json:"data"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		key, err := r.keyArg(p.Key)
		if err != nil {
			return nil, err
		}
		data, err := bytesArg(p.Data, "data")
		if err != nil {
			return nil, err
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(data)
		return hex.EncodeToString(mac.Sum(nil)), nil
	}
	return nil, fmt.Errorf("unknown host operation %q", op)
}

type passwordOptions struct {
	Length    json.Number `json:"length"`
	Lower     *bool       `json:"lower"`
	Upper     *bool       `json:"upper"`
	Digits    *bool       `json:"digits"`
	Symbols   *bool       `json:"symbols"`
	SymbolSet *string     `json:"symbolSet"`
	Charset   *string     `json:"charset"`
}

const (
	lowerSet   = "abcdefghijklmnopqrstuvwxyz"
	upperSet   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitSet   = "0123456789"
	defSymbols = "!@#$%^&*-_=+"
)

func pick(set []rune) (rune, error) {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
	if err != nil {
		return 0, errors.New("system random source failed")
	}
	return set[i.Int64()], nil
}

// randomPassword draws uniformly from the chosen alphabet and guarantees at
// least one character of every enabled class.
func randomPassword(o passwordOptions) (string, error) {
	length := 24
	if o.Length != "" {
		var err error
		if length, err = intArg(o.Length, "length", 4, 256); err != nil {
			return "", err
		}
	}
	if o.Charset != nil {
		set := dedupeRunes(*o.Charset)
		if len(set) < 2 {
			return "", errors.New("charset needs at least 2 distinct characters")
		}
		out := make([]rune, length)
		for i := range out {
			c, err := pick(set)
			if err != nil {
				return "", err
			}
			out[i] = c
		}
		return string(out), nil
	}
	on := func(b *bool, def bool) bool {
		if b == nil {
			return def
		}
		return *b
	}
	var classes [][]rune
	if on(o.Lower, true) {
		classes = append(classes, []rune(lowerSet))
	}
	if on(o.Upper, true) {
		classes = append(classes, []rune(upperSet))
	}
	if on(o.Digits, true) {
		classes = append(classes, []rune(digitSet))
	}
	if on(o.Symbols, false) {
		syms := defSymbols
		if o.SymbolSet != nil {
			syms = *o.SymbolSet
		}
		set := dedupeRunes(syms)
		if len(set) == 0 {
			return "", errors.New("symbolSet is empty")
		}
		classes = append(classes, set)
	}
	if len(classes) == 0 {
		return "", errors.New("at least one character class must be enabled")
	}
	var all []rune
	for _, c := range classes {
		all = append(all, c...)
	}
	out := make([]rune, length)
	for i := range out {
		var set []rune
		if i < len(classes) {
			set = classes[i] // one guaranteed character per class…
		} else {
			set = all
		}
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		out[i] = c
	}
	// …then shuffle so their positions are not predictable (Fisher–Yates).
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", errors.New("system random source failed")
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}

func dedupeRunes(s string) []rune {
	seen := map[rune]bool{}
	var out []rune
	for _, c := range s {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

type argon2Options struct {
	Memory     json.Number `json:"memory"`
	Time       json.Number `json:"time"`
	Threads    json.Number `json:"threads"`
	KeyLength  json.Number `json:"keyLength"`
	SaltLength json.Number `json:"saltLength"`
}

func argon2idHash(password string, o argon2Options) (string, error) {
	get := func(n json.Number, what string, def, min, max int) (int, error) {
		if n == "" {
			return def, nil
		}
		return intArg(n, what, min, max)
	}
	memory, err := get(o.Memory, "memory", 64*1024, 8, 256*1024)
	if err != nil {
		return "", err
	}
	iters, err := get(o.Time, "time", 3, 1, 16)
	if err != nil {
		return "", err
	}
	threads, err := get(o.Threads, "threads", 2, 1, 16)
	if err != nil {
		return "", err
	}
	keyLen, err := get(o.KeyLength, "keyLength", 32, 16, 128)
	if err != nil {
		return "", err
	}
	saltLen, err := get(o.SaltLength, "saltLength", 16, 8, 64)
	if err != nil {
		return "", err
	}
	if memory < 8*threads {
		return "", errors.New("memory must be at least 8 KiB per thread")
	}
	salt, err := randomBytes(saltLen)
	if err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, uint32(iters), uint32(memory), uint8(threads), uint32(keyLen))
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, iters, threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func argon2idVerify(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory, iters, threads int
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iters, &threads); err != nil {
		return false
	}
	if memory < 8 || memory > 1024*1024 || iters < 1 || iters > 64 || threads < 1 || threads > 64 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, uint32(iters), uint32(memory), uint8(threads), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}
