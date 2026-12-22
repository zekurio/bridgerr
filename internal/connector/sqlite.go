package connector

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"time"

	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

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
	// No statement may write to SQLite's own tables and corrupt the file.
	q.Set("_defensive", "1")
	if cfg.ReadOnly {
		q.Set("mode", "ro")
	} else {
		q.Set("mode", "rw") // never create an app's database by accident
		q.Set("_txlock", "immediate")
	}
	db := openLiteDB("file:" + (&url.URL{Path: cfg.Path}).EscapedPath() + "?" + q.Encode())
	db.SetMaxOpenConns(2)
	return &sqliteConn{name: cfg.Name, path: cfg.Path, timeout: cfg.Timeout.Std(), db: db}, nil
}

// ---------------------------------------------------------------------------
// connections
// ---------------------------------------------------------------------------

// appDriver opens databases for scripts. What some package registers with the
// "sqlite" driver, such as a function, does not reach them.
var appDriver = &sqlite.Driver{}

// openLiteDB returns a pool whose connections have a guard. It keeps no idle
// ones: a connection carries settings, temporary tables and open transactions
// from one statement to the next, which may be another hook's. Opening one
// takes 0.2 ms, and 1.4 ms if the app has a hundred tables.
func openLiteDB(dsn string) *sql.DB {
	db := sql.OpenDB(liteOpener{dsn})
	db.SetMaxIdleConns(0)
	return db
}

type liteOpener struct{ dsn string }

func (o liteOpener) Driver() driver.Driver { return appDriver }

func (o liteOpener) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := appDriver.Open(o.dsn)
	if err != nil {
		return nil, err
	}
	lite := &liteConn{driverConn: c.(driverConn), guard: &guard{}}
	if err := lite.RegisterAuthorizer(lite.guard.authorize); err != nil {
		_ = c.Close()
		return nil, err
	}
	lite.RegisterRollbackHook(func() { lite.guard.rolledBack = true })
	lite.RegisterCommitHook(func() int32 { lite.guard.committed = true; return 0 })
	return lite, nil
}

// driverConn is what database/sql and we use of the driver's connection.
type driverConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.SessionResetter
	driver.Validator
	sqlite.AuthorizerRegisterer
	sqlite.HookRegisterer
}

type liteConn struct {
	driverConn
	guard *guard
}

// Unwrap is how sqlite.Limit finds the driver's connection.
func (c *liteConn) Unwrap() driver.Conn { return c.driverConn }

func (c *liteConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.driverConn.QueryContext(ctx, q, args)
	if err == nil {
		keepDates(rows)
	}
	return rows, err
}

// keepDates makes the driver return the text of a DATE, DATETIME or TIMESTAMP
// column as it is stored. It would parse it, and no setting turns that off.
// Formatted again the value looks different, so `WHERE d = <the value read>`
// would find nothing. The driver goes by the column types it noted down in a
// private field. TestSQLiteValues fails when an update moves that field.
func keepDates(rows driver.Rows) {
	v := reflect.ValueOf(rows)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return
	}
	field := v.Elem().FieldByName("decltypes")
	if !field.IsValid() || field.Type() != reflect.TypeFor[[]string]() {
		return
	}
	types := *(*[]string)(field.Addr().UnsafePointer())
	for i, t := range types {
		if t == "DATE" || t == "DATETIME" || t == "TIMESTAMP" {
			types[i] = ""
		}
	}
}

// maxLiteValue limits a value and a row. It is above MaxResultSize because an
// UPDATE loads the whole row, with an avatar in it that nobody asked for.
const maxLiteValue = 32 << 20

// liteLimits apply to every connection. SQLite's own allow a value of 1 GB.
var liteLimits = map[int]int{
	sqlite3.SQLITE_LIMIT_LENGTH: maxLiteValue,
	// The guard refuses ATTACH. This refuses it again.
	sqlite3.SQLITE_LIMIT_ATTACHED: 0,
	// The time a LIKE takes grows with the pattern times the text.
	sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH: 1000,
}

// session is a connection for one statement or one transaction. Closing it
// ends what is still open in it.
type session struct {
	conn  *sql.Conn
	lite  *liteConn
	guard *guard
	// left means that a statement did not stop at its deadline. It still
	// uses the connection, which closes when the statement is done.
	left bool
}

func openSession(ctx context.Context, db *sql.DB) (*session, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, cleanSQLiteErr(err)
	}
	s := &session{conn: conn}
	err = conn.Raw(func(c any) error {
		s.lite = c.(*liteConn)
		s.guard = s.lite.guard
		return nil
	})
	for id, limit := range liteLimits {
		if err == nil {
			_, err = sqlite.Limit(conn, id, limit)
		}
	}
	if err != nil {
		_ = conn.Close()
		return nil, cleanSQLiteErr(err)
	}
	return s, nil
}

func (s *session) close() error {
	if s.left {
		return nil
	}
	if err := s.conn.Close(); err != nil && !errors.Is(err, sql.ErrConnDone) {
		return cleanSQLiteErr(err)
	}
	return nil
}

// patience is how long a statement may take to stop after its deadline.
const patience = 200 * time.Millisecond

// await runs f, which uses the session, and stops waiting for it soon after
// ctx ends. SQLite looks for an interrupt between two steps of a statement.
// One instr() or LIKE on a large text is a single step and can take minutes,
// in which the hook would block a slot that all services share.
func await[T any](ctx context.Context, s *session, f func() (T, error)) (T, error) {
	type outcome struct {
		value T
		err   error
		panic any
	}
	done := make(chan outcome, 1)
	go func() {
		var o outcome
		defer func() {
			o.panic = recover()
			done <- o
		}()
		o.value, o.err = f()
	}()
	var o outcome
	select {
	case o = <-done:
	case <-ctx.Done():
		select {
		case o = <-done:
		case <-time.After(patience):
			s.left = true
			go func() {
				<-done
				_ = s.conn.Close()
			}()
			return o.value, ctx.Err()
		}
	}
	if o.panic != nil {
		panic(o.panic) // where the caller can recover it
	}
	return o.value, o.err
}

func (s *session) clean(err error) error {
	switch {
	case err == nil:
		return nil
	case s.left: // the guard is still in use
		return lostError{cleanSQLiteErr(err)}
	case s.guard.refused != "":
		return &SQLError{Code: "SQLITE_AUTH", Message: s.guard.refused}
	case s.guard.committed:
		return lostError{cleanSQLiteErr(err)}
	}
	return cleanSQLiteErr(err)
}

func (s *session) query(ctx context.Context, query string, params []any) (*Result, error) {
	args, err := DecodeParams(params, false)
	if err != nil {
		return nil, err
	}
	s.guard.start(query)
	res, err := await(ctx, s, func() (*Result, error) { return readRows(ctx, s.conn, query, args) })
	return res, s.clean(err)
}

func readRows(ctx context.Context, conn *sql.Conn, query string, args []any) (*Result, error) {
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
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
			return nil, err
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
	return res, rows.Err()
}

func (s *session) exec(ctx context.Context, query string, params []any) (*ExecResult, error) {
	args, err := DecodeParams(params, false)
	if err != nil {
		return nil, err
	}
	s.guard.start(query)
	res, err := await(ctx, s, func() (*ExecResult, error) {
		r, err := s.conn.ExecContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		out := &ExecResult{}
		out.RowsAffected, _ = r.RowsAffected()
		if id, err := r.LastInsertId(); err == nil {
			out.LastInsertID = &id
		}
		return out, nil
	})
	return res, s.clean(err)
}

// ---------------------------------------------------------------------------
// the connector
// ---------------------------------------------------------------------------

func (s *sqliteConn) Name() string   { return s.name }
func (s *sqliteConn) Type() string   { return config.ConnSQLite }
func (s *sqliteConn) Target() string { return s.path }
func (s *sqliteConn) Close() error   { return s.db.Close() }

func (s *sqliteConn) Check(ctx context.Context) error {
	_, err := s.Query(ctx, `SELECT 1`, nil)
	return err
}

func (s *sqliteConn) Query(ctx context.Context, q string, params []any) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	c, err := openSession(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer c.close()
	return c.query(ctx, q, params)
}

func (s *sqliteConn) Exec(ctx context.Context, q string, params []any) (*ExecResult, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	c, err := openSession(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer c.close()
	return c.exec(ctx, q, params)
}

func (s *sqliteConn) Begin(ctx context.Context) (Tx, error) {
	wait, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	c, err := openSession(wait, s.db)
	if err != nil {
		return nil, err
	}
	// The transaction must outlive the per-statement timeout, so it is bound
	// to the hook's context; the sandbox rolls back whatever is left open.
	c.guard.role = byUs
	tx, err := c.lite.BeginTx(ctx, driver.TxOptions{})
	if err != nil {
		_ = c.close()
		return nil, cleanSQLiteErr(err)
	}
	c.guard.role = inTx
	return &sqliteTx{session: c, tx: tx, timeout: s.timeout}, nil
}

type sqliteTx struct {
	session *session
	tx      driver.Tx
	timeout time.Duration
}

// lost reports that SQLite has ended the transaction by itself: after a
// timeout, an INSERT OR ROLLBACK or a full disk. The next statement would
// run outside of it, and its rows would stay.
func (t *sqliteTx) lost() error {
	if t.session.left || t.session.guard.rolledBack {
		return errTxLost
	}
	return nil
}

func (t *sqliteTx) Query(ctx context.Context, q string, params []any) (*Result, error) {
	if err := t.lost(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	return t.session.query(ctx, q, params)
}

func (t *sqliteTx) Exec(ctx context.Context, q string, params []any) (*ExecResult, error) {
	if err := t.lost(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	return t.session.exec(ctx, q, params)
}

func (t *sqliteTx) Commit(context.Context) error {
	defer t.session.close()
	if err := t.lost(); err != nil {
		return err
	}
	t.session.guard.role = byUs
	return t.session.clean(t.tx.Commit())
}

// Rollback closes the connection, which also works when a ROLLBACK would not.
func (t *sqliteTx) Rollback(context.Context) error { return t.session.close() }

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
		msg := se.Error()
		if se.Code() == sqlite3.SQLITE_TOOBIG {
			msg = fmt.Sprintf("a value or a row is larger than %d MiB, the limit for a statement", maxLiteValue>>20)
		}
		return &SQLError{Code: name, Message: msg}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("statement timed out")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("statement cancelled")
	}
	return err
}
