package connector

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	sqlite "modernc.org/sqlite"

	"github.com/zekurio/bridgerr/internal/config"
)

type sqliteConn struct {
	name    string
	path    string
	timeout time.Duration
	db      *sql.DB
}

func openSQLite(cfg *config.Connection) (Connector, error) {
	q := url.Values{}
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", cfg.BusyTimeout.Std().Milliseconds()))
	q.Add("_pragma", "foreign_keys(1)")
	if cfg.ReadOnly {
		q.Set("mode", "ro")
	} else {
		q.Set("mode", "rw") // never create an app's database by accident
		q.Set("_txlock", "immediate")
	}
	dsn := "file:" + (&url.URL{Path: cfg.Path}).EscapedPath() + "?" + q.Encode()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return &sqliteConn{name: cfg.Name, path: cfg.Path, timeout: cfg.Timeout.Std(), db: db}, nil
}

func (s *sqliteConn) Name() string   { return s.name }
func (s *sqliteConn) Type() string   { return config.ConnSQLite }
func (s *sqliteConn) Target() string { return s.path }
func (s *sqliteConn) Close() error   { return s.db.Close() }

func (s *sqliteConn) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var one int
	return cleanSQLiteErr(s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one))
}

type sqlQuerier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func sqliteQuery(ctx context.Context, q sqlQuerier, timeout time.Duration, query string, params []any) (*Result, error) {
	args, err := DecodeParams(params, false)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, cleanSQLiteErr(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, cleanSQLiteErr(err)
	}
	res := &Result{Columns: cols, Rows: []map[string]any{}}
	var guard sizeGuard
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, cleanSQLiteErr(err)
		}
		row := make(map[string]any, len(cols))
		for i, c := range cols {
			row[c] = ToJSON(vals[i])
		}
		if len(res.Rows) >= MaxRows {
			return nil, errTooLarge
		}
		if err := guard.add(row); err != nil {
			return nil, err
		}
		res.Rows = append(res.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return nil, cleanSQLiteErr(err)
	}
	return res, nil
}

func sqliteExec(ctx context.Context, q sqlQuerier, timeout time.Duration, query string, params []any) (*ExecResult, error) {
	args, err := DecodeParams(params, false)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, cleanSQLiteErr(err)
	}
	out := &ExecResult{}
	out.RowsAffected, _ = r.RowsAffected()
	if id, err := r.LastInsertId(); err == nil {
		out.LastInsertID = &id
	}
	return out, nil
}

func (s *sqliteConn) Query(ctx context.Context, q string, params []any) (*Result, error) {
	return sqliteQuery(ctx, s.db, s.timeout, q, params)
}

func (s *sqliteConn) Exec(ctx context.Context, q string, params []any) (*ExecResult, error) {
	return sqliteExec(ctx, s.db, s.timeout, q, params)
}

func (s *sqliteConn) Begin(ctx context.Context) (Tx, error) {
	// The transaction must outlive the per-statement timeout, so it is bound
	// to the hook's context; the sandbox rolls back whatever is left open.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, cleanSQLiteErr(err)
	}
	return &sqliteTx{tx: tx, timeout: s.timeout}, nil
}

type sqliteTx struct {
	tx      *sql.Tx
	timeout time.Duration
}

func (t *sqliteTx) Query(ctx context.Context, q string, params []any) (*Result, error) {
	return sqliteQuery(ctx, t.tx, t.timeout, q, params)
}

func (t *sqliteTx) Exec(ctx context.Context, q string, params []any) (*ExecResult, error) {
	return sqliteExec(ctx, t.tx, t.timeout, q, params)
}

func (t *sqliteTx) Commit(context.Context) error { return cleanSQLiteErr(t.tx.Commit()) }

func (t *sqliteTx) Rollback(context.Context) error {
	err := t.tx.Rollback()
	if errors.Is(err, sql.ErrTxDone) {
		return nil
	}
	return cleanSQLiteErr(err)
}

// sqliteCodeNames maps SQLite result codes to their symbolic names so
// scripts can write `e.code === "SQLITE_CONSTRAINT_UNIQUE"`.
var sqliteCodeNames = map[int]string{
	1: "SQLITE_ERROR", 2: "SQLITE_INTERNAL", 3: "SQLITE_PERM", 4: "SQLITE_ABORT", 5: "SQLITE_BUSY",
	6: "SQLITE_LOCKED", 7: "SQLITE_NOMEM", 8: "SQLITE_READONLY", 9: "SQLITE_INTERRUPT", 10: "SQLITE_IOERR",
	11: "SQLITE_CORRUPT", 12: "SQLITE_NOTFOUND", 13: "SQLITE_FULL", 14: "SQLITE_CANTOPEN", 15: "SQLITE_PROTOCOL",
	17: "SQLITE_SCHEMA", 18: "SQLITE_TOOBIG", 19: "SQLITE_CONSTRAINT", 20: "SQLITE_MISMATCH", 21: "SQLITE_MISUSE",
	23: "SQLITE_AUTH", 25: "SQLITE_RANGE", 26: "SQLITE_NOTADB",
	275: "SQLITE_CONSTRAINT_CHECK", 787: "SQLITE_CONSTRAINT_FOREIGNKEY", 1299: "SQLITE_CONSTRAINT_NOTNULL",
	1555: "SQLITE_CONSTRAINT_PRIMARYKEY", 1811: "SQLITE_CONSTRAINT_TRIGGER", 2067: "SQLITE_CONSTRAINT_UNIQUE",
	2579: "SQLITE_CONSTRAINT_ROWID", 261: "SQLITE_BUSY_RECOVERY", 517: "SQLITE_BUSY_SNAPSHOT",
}

func cleanSQLiteErr(err error) error {
	if err == nil {
		return nil
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		name := sqliteCodeNames[se.Code()]
		if name == "" {
			name = sqliteCodeNames[se.Code()&0xff]
		}
		if name == "" {
			name = fmt.Sprintf("SQLITE_%d", se.Code())
		}
		return &SQLError{Code: name, Message: se.Error()}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("statement timed out")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("statement cancelled")
	}
	return err
}
