package connector

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// memoryTimeout bounds a statement on an in-memory database. Nothing else
// uses the database, so a lock that is not free at once never will be: the
// script is waiting for its own transaction.
const memoryTimeout = 250 * time.Millisecond

var memorySeq atomic.Int64

// MemorySQLite is a real SQLite database that lives in memory. Scripts see an
// ordinary sqlite connection.
type MemorySQLite struct {
	*sqliteConn
	// pin keeps one connection open: SQLite frees a memory database with its
	// last connection. It also runs the schema.
	pin   *session
	pinDB *sql.DB
}

// NewMemorySQLite creates an empty in-memory database.
func NewMemorySQLite(name string) (*MemorySQLite, error) {
	// The memdb VFS shares a database between the connections that name it
	// and locks it like a file. foreign_keys and _txlock match openSQLite.
	dsn := fmt.Sprintf("file:/bridgerr-test-%d?vfs=memdb&_pragma=busy_timeout(%d)&_pragma=foreign_keys(1)&_txlock=immediate",
		memorySeq.Add(1), memoryTimeout.Milliseconds())
	// The dump of a virtual table writes to sqlite_schema, which _defensive
	// forbids to scripts.
	pinDB := openLiteDB(dsn)
	pin, err := openSession(context.Background(), pinDB)
	if err != nil {
		_ = pinDB.Close()
		return nil, err
	}
	pin.guard.role = bySchema
	return &MemorySQLite{
		sqliteConn: &sqliteConn{name: name, path: "in memory", timeout: 10 * time.Second, db: openLiteDB(dsn + "&_defensive=1")},
		pin:        pin,
		pinDB:      pinDB,
	}, nil
}

// ScriptError is the statement of a script that failed.
type ScriptError struct {
	// Line is where the statement starts.
	Line int
	Err  error
}

func (e *ScriptError) Error() string { return e.Err.Error() }
func (e *ScriptError) Unwrap() error { return e.Err }

// ownTableRe finds the tables SQLite keeps for itself. `.schema` lists them,
// but only SQLite may create them, and does when they are needed.
var ownTableRe = regexp.MustCompile(`(?i)^CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?["'\x60[]?sqlite_`)

// Script runs any number of statements, e.g. a schema file. A statement that
// fails is a *ScriptError, and the ones after it do not run.
func (m *MemorySQLite) Script(ctx context.Context, script string) error {
	for _, st := range splitSQL(script) {
		if ownTableRe.MatchString(st.sql) {
			continue
		}
		// On one connection, so that a dump may open a transaction.
		if _, err := m.pin.exec(ctx, st.sql, nil); err != nil {
			return &ScriptError{Line: st.line, Err: err}
		}
	}
	return nil
}

type statement struct {
	sql  string
	line int
}

// sqlTokenRe takes a script apart as far as finding the end of a statement
// needs: comments, quoted text and names, words, semicolons.
var sqlTokenRe = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?(?:\*/|$)|'[^']*'?|"[^"]*"?|\x60[^\x60]*\x60?|\[[^\]]*\]?|\w+|\S`)

// splitSQL splits a script into statements. Like the sqlite3 shell it takes
// a trigger, which has statements inside, to end at `; END;`.
func splitSQL(script string) []statement {
	var out []statement
	var tokens []string
	start := 0
	for _, at := range sqlTokenRe.FindAllStringIndex(script, -1) {
		tok := script[at[0]:at[1]]
		if strings.HasPrefix(tok, "--") || strings.HasPrefix(tok, "/*") {
			continue
		}
		if tok != ";" || len(tokens) > 0 {
			if len(tokens) == 0 {
				start = at[0]
			}
			tokens = append(tokens, strings.ToUpper(tok))
		}
		if tok == ";" && len(tokens) > 0 && !insideTrigger(tokens) {
			out = append(out, statement{script[start:at[1]], 1 + strings.Count(script[:start], "\n")})
			tokens = tokens[:0]
		}
	}
	if len(tokens) > 0 {
		out = append(out, statement{script[start:], 1 + strings.Count(script[:start], "\n")})
	}
	return out
}

func insideTrigger(tokens []string) bool {
	n := len(tokens)
	if n < 4 || tokens[0] != "CREATE" || tokens[1] != "TRIGGER" && (tokens[2] != "TRIGGER" || !strings.HasPrefix(tokens[1], "TEMP")) {
		return false
	}
	return tokens[n-3] != ";" || tokens[n-2] != "END"
}

func (m *MemorySQLite) Close() error {
	err := m.db.Close()
	_ = m.pin.close()
	_ = m.pinDB.Close()
	return err
}
