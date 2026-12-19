// Package connector owns the host side of `ctx.conn.<name>`: pooled handles
// to app databases and APIs. Connectors hold the secrets (DSNs, tokens);
// scripts only ever get to call the narrow methods defined here.
package connector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
)

// Limits protecting the sandbox from oversized results.
const (
	MaxRows       = 10000
	MaxResultSize = 8 << 20 // encoded JSON bytes
)

// Connector is a named handle to an external system.
type Connector interface {
	Name() string
	// Type is "postgres", "sqlite" or "http".
	Type() string
	// Target is a non-secret description (host/database, file, base URL).
	Target() string
	// Check verifies the system is reachable.
	Check(ctx context.Context) error
	Close() error
}

// Result of a row-returning statement. Values are JSON-encodable.
type Result struct {
	Columns []string
	Rows    []map[string]any
}

// ExecResult of a statement without rows.
type ExecResult struct {
	RowsAffected int64
	// LastInsertID is set by SQLite only.
	LastInsertID *int64
}

// Executor runs parameterised SQL.
type Executor interface {
	Query(ctx context.Context, sql string, params []any) (*Result, error)
	Exec(ctx context.Context, sql string, params []any) (*ExecResult, error)
}

// Tx is an open transaction.
type Tx interface {
	Executor
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// SQL is a database connector.
type SQL interface {
	Connector
	Executor
	Begin(ctx context.Context) (Tx, error)
}

// HTTPRequest is a request relative to the connection's base URL.
type HTTPRequest struct {
	Method  string
	Path    string
	Query   map[string][]string
	Headers map[string]string
	Body    []byte
}

// HTTPResponse is what a script gets back.
type HTTPResponse struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

// HTTP is an API connector locked to a base URL.
type HTTP interface {
	Connector
	Do(ctx context.Context, req HTTPRequest) (*HTTPResponse, error)
}

// Open creates the connector described by cfg. Secrets must already be
// resolved (config.Validate does that). Opening is lazy: an unreachable
// database does not fail here, only on first use or Check.
func Open(cfg *config.Connection) (Connector, error) {
	switch cfg.Type {
	case config.ConnPostgres:
		return openPostgres(cfg)
	case config.ConnSQLite:
		return openSQLite(cfg)
	case config.ConnHTTP:
		return openHTTP(cfg)
	}
	return nil, fmt.Errorf("connection %s: unknown type %q", cfg.Name, cfg.Type)
}

// Registry holds every configured connector by name.
type Registry struct {
	conns map[string]Connector
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{conns: map[string]Connector{}} }

// OpenAll opens every connection in the config.
func OpenAll(cfg *config.Config) (*Registry, error) {
	r := NewRegistry()
	names := make([]string, 0, len(cfg.Connections))
	for name := range cfg.Connections {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c, err := Open(cfg.Connections[name])
		if err != nil {
			r.Close()
			return nil, fmt.Errorf("connection %s: %w", name, err)
		}
		r.conns[name] = c
	}
	return r, nil
}

// Set registers (or replaces) a connector.
func (r *Registry) Set(name string, c Connector) { r.conns[name] = c }

// Get returns the connector with that name.
func (r *Registry) Get(name string) (Connector, bool) {
	c, ok := r.conns[name]
	return c, ok
}

// Names lists registered connectors, sorted.
func (r *Registry) Names() []string {
	out := make([]string, 0, len(r.conns))
	for n := range r.conns {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Close closes every connector.
func (r *Registry) Close() {
	for _, c := range r.conns {
		_ = c.Close()
	}
}

// ---------------------------------------------------------------------------
// value conversion
// ---------------------------------------------------------------------------

// BytesKey marks a binary value crossing the JS boundary as
// {"$bytes": "<base64>"}.
const BytesKey = "$bytes"

const maxSafeInt = 1<<53 - 1

// ToJSON converts a database value into something encoding/json can encode
// and JavaScript can consume without surprises.
func ToJSON(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case bool, string, json.Number:
		return x
	case int:
		return safeInt(int64(x))
	case int8:
		return int64(x)
	case int16:
		return int64(x)
	case int32:
		return int64(x)
	case int64:
		return safeInt(x)
	case uint8:
		return int64(x)
	case uint16:
		return int64(x)
	case uint32:
		return int64(x)
	case uint:
		return safeUint(uint64(x))
	case uint64:
		return safeUint(x)
	case float32:
		return safeFloat(float64(x))
	case float64:
		return safeFloat(x)
	case []byte:
		return map[string]any{BytesKey: base64.StdEncoding.EncodeToString(x)}
	case [16]byte: // uuid
		return fmt.Sprintf("%x-%x-%x-%x-%x", x[0:4], x[4:6], x[6:8], x[8:10], x[10:16])
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case *time.Time:
		if x == nil {
			return nil
		}
		return x.UTC().Format(time.RFC3339Nano)
	case time.Duration:
		return x.String()
	case netip.Prefix:
		return x.String()
	case netip.Addr:
		return x.String()
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = ToJSON(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = ToJSON(e)
		}
		return out
	case []string:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = e
		}
		return out
	case json.Marshaler:
		b, err := x.MarshalJSON()
		if err == nil {
			var out any
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.UseNumber()
			if dec.Decode(&out) == nil {
				return ToJSON(out)
			}
		}
		return fmt.Sprint(v)
	case fmt.Stringer:
		return x.String()
	}
	// Last resort: anything encoding/json understands, else its text form.
	if b, err := json.Marshal(v); err == nil {
		var out any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if dec.Decode(&out) == nil {
			return out
		}
	}
	return fmt.Sprint(v)
}

func safeInt(v int64) any {
	if v > maxSafeInt || v < -maxSafeInt {
		return fmt.Sprintf("%d", v)
	}
	return v
}

func safeUint(v uint64) any {
	if v > maxSafeInt {
		return fmt.Sprintf("%d", v)
	}
	return int64(v)
}

func safeFloat(v float64) any {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Sprint(v)
	}
	return v
}

// errTooLarge is returned when a result exceeds MaxRows / MaxResultSize.
var errTooLarge = errors.New("result too large for the sandbox (limit 10000 rows / 8 MiB): add a WHERE clause or LIMIT")

// sizeGuard tracks the approximate encoded size of a growing result.
type sizeGuard struct{ size int }

func (g *sizeGuard) add(row map[string]any) error {
	for k, v := range row {
		g.size += len(k) + 4 + approxSize(v)
	}
	if g.size > MaxResultSize {
		return errTooLarge
	}
	return nil
}

func approxSize(v any) int {
	switch x := v.(type) {
	case nil:
		return 4
	case string:
		return len(x) + 2
	case map[string]any:
		n := 2
		for k, e := range x {
			n += len(k) + 4 + approxSize(e)
		}
		return n
	case []any:
		n := 2
		for _, e := range x {
			n += approxSize(e) + 1
		}
		return n
	default:
		return 12
	}
}
