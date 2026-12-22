package connector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zekurio/bridgerr/internal/config"
)

type postgres struct {
	name    string
	target  string
	timeout time.Duration
	pool    *pgxpool.Pool
}

func openPostgres(cfg *config.Connection) (Connector, error) {
	dsn, err := cfg.DSN.Resolve()
	if err != nil {
		return nil, fmt.Errorf("dsn: %w", err)
	}
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		// pgx error messages may quote the DSN; never let that escape.
		return nil, errors.New("dsn: cannot parse PostgreSQL connection string")
	}
	pc.MaxConns = int32(cfg.MaxConns)
	pc.MinConns = 0
	pc.MaxConnIdleTime = 5 * time.Minute
	pc.ConnConfig.ConnectTimeout = cfg.Timeout.Std()
	// A row arrives in one message and would be in memory before anything
	// could measure it. A little more than the limit, for the framing.
	pc.ConnConfig.MaxProtocolMessageBodyLen = MaxResultSize + 64<<10
	pc.AfterConnect = useExactJSON
	if pc.ConnConfig.RuntimeParams == nil {
		pc.ConnConfig.RuntimeParams = map[string]string{}
	}
	if _, ok := pc.ConnConfig.RuntimeParams["application_name"]; !ok {
		pc.ConnConfig.RuntimeParams["application_name"] = "bridgerr"
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		return nil, errors.New("cannot create PostgreSQL pool")
	}
	target := fmt.Sprintf("%s:%d/%s", pc.ConnConfig.Host, pc.ConnConfig.Port, pc.ConnConfig.Database)
	return &postgres{name: cfg.Name, target: target, timeout: cfg.Timeout.Std(), pool: pool}, nil
}

func (p *postgres) Name() string   { return p.name }
func (p *postgres) Type() string   { return config.ConnPostgres }
func (p *postgres) Target() string { return p.target }
func (p *postgres) Close() error   { p.pool.Close(); return nil }

func (p *postgres) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	return cleanPgErr(p.pool.Ping(ctx))
}

// with runs f on a connection for one statement or one transaction.
func (p *postgres) with(ctx context.Context, f func(conn *pgx.Conn) error) error {
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return cleanPgErr(err)
	}
	defer release(conn)
	if err := f(conn.Conn()); err != nil {
		return cleanPgErr(err)
	}
	if conn.Conn().PgConn().TxStatus() != 'I' {
		return errors.New("the statement started a transaction, which was rolled back: use db.tx(fn)")
	}
	return nil
}

// release returns a connection as it was when it was opened. A script can
// change the search_path or the role, hold advisory locks and create temporary
// tables, and the next statement may be another hook's. What the DSN and the
// database set for the role stays. The pool drops a connection that is closed
// or still in a transaction, and release closes one that DISCARD ALL would not
// clean.
func release(conn *pgxpool.Conn) {
	defer conn.Release()
	c := conn.Conn()
	if c.IsClosed() || c.PgConn().TxStatus() != 'I' {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if c.PgConn().CustomData()[keepsState] != nil {
		_ = c.Close(ctx)
	} else if _, err := c.Exec(ctx, "DISCARD ALL"); err != nil {
		_ = c.Close(ctx)
	}
}

func pgQuery(ctx context.Context, conn *pgx.Conn, sql string, params []any) (_ *Result, err error) {
	rows, err := sendPG(ctx, conn, sql, params)
	if err != nil {
		return nil, err
	}
	defer func() {
		rows.Close()
		err = unanswered(err)
	}()
	fields := rows.FieldDescriptions()
	res := &Result{Columns: make([]string, len(fields)), Rows: []map[string]any{}}
	for i, f := range fields {
		res.Columns[i] = f.Name
	}
	var guard sizeGuard
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, err
		}
		row := make(map[string]any, len(vals))
		for i, v := range vals {
			row[res.Columns[i]] = pgToJSON(v)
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

func pgExec(ctx context.Context, conn *pgx.Conn, sql string, params []any) (*ExecResult, error) {
	rows, err := sendPG(ctx, conn, sql, params)
	if err != nil {
		return nil, err
	}
	rows.Close()
	return &ExecResult{RowsAffected: rows.CommandTag().RowsAffected()}, unanswered(rows.Err())
}

// unanswered marks the error of a statement that went out, unless the server
// has answered with it.
func unanswered(err error) error {
	var pgErr *pgconn.PgError
	if err == nil || errors.As(err, &pgErr) || errors.Is(err, pgx.ErrTxCommitRollback) || pgconn.SafeToRetry(err) {
		return err
	}
	return lostError{err}
}

func (p *postgres) Query(ctx context.Context, sql string, params []any) (res *Result, err error) {
	if err := refusePG(sql, false); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	err = p.with(ctx, func(conn *pgx.Conn) (err error) {
		res, err = pgQuery(ctx, conn, sql, params)
		return err
	})
	return res, err
}

func (p *postgres) Exec(ctx context.Context, sql string, params []any) (res *ExecResult, err error) {
	if err := refusePG(sql, false); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	err = p.with(ctx, func(conn *pgx.Conn) (err error) {
		res, err = pgExec(ctx, conn, sql, params)
		return err
	})
	return res, err
}

func (p *postgres) Begin(ctx context.Context) (Tx, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return nil, cleanPgErr(err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		release(conn)
		return nil, cleanPgErr(err)
	}
	return &pgTx{conn: conn, tx: tx, timeout: p.timeout}, nil
}

type pgTx struct {
	conn    *pgxpool.Conn
	tx      pgx.Tx
	timeout time.Duration
	ended   bool
}

// lost reports that the transaction is over although nobody called Commit or
// Rollback, e.g. because a timeout closed the connection.
func (t *pgTx) lost() error {
	if t.ended || t.conn.Conn().IsClosed() || t.conn.Conn().PgConn().TxStatus() == 'I' {
		return errTxLost
	}
	return nil
}

func (t *pgTx) Query(ctx context.Context, sql string, params []any) (*Result, error) {
	if err := cmp.Or(refusePG(sql, true), t.lost()); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	res, err := pgQuery(ctx, t.conn.Conn(), sql, params)
	if err != nil {
		return nil, cleanPgErr(err)
	}
	return res, t.lost()
}

func (t *pgTx) Exec(ctx context.Context, sql string, params []any) (*ExecResult, error) {
	if err := cmp.Or(refusePG(sql, true), t.lost()); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	res, err := pgExec(ctx, t.conn.Conn(), sql, params)
	if err != nil {
		return nil, cleanPgErr(err)
	}
	return res, t.lost()
}

func (t *pgTx) Commit(ctx context.Context) error {
	if err := t.lost(); err != nil {
		t.end()
		return err
	}
	defer t.end()
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	return cleanPgErr(unanswered(t.tx.Commit(ctx)))
}

func (t *pgTx) Rollback(ctx context.Context) error {
	if t.lost() != nil {
		t.end()
		return nil
	}
	defer t.end()
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	return cleanPgErr(t.tx.Rollback(ctx))
}

func (t *pgTx) end() {
	if !t.ended {
		t.ended = true
		release(t.conn)
	}
}

// pgToJSON handles pgtype values rows.Values() can return before falling
// back to the generic conversion.
func pgToJSON(v any) any {
	switch x := v.(type) {
	case pgtype.Numeric:
		if !x.Valid {
			return nil
		}
		if x.NaN {
			return "NaN"
		}
		if x.InfinityModifier != pgtype.Finite {
			return fmt.Sprint(x.InfinityModifier)
		}
		// 1e131071 takes a few bytes on the wire and 128 kB in full.
		if digits := x.Int.String(); max(x.Exp, -x.Exp) > int32(len(digits))+400 {
			return digits + "e" + strconv.Itoa(int(x.Exp))
		}
		if b, err := x.MarshalJSON(); err == nil {
			return exactNumber(string(b))
		}
	case pgtype.InfinityModifier:
		return fmt.Sprint(x)
	case pgtype.Interval:
		if !x.Valid {
			return nil
		}
		d := time.Duration(x.Microseconds) * time.Microsecond
		return fmt.Sprintf("%d mons %d days %s", x.Months, x.Days, d)
	case pgtype.Time:
		if !x.Valid {
			return nil
		}
		d := time.Duration(x.Microseconds) * time.Microsecond
		return (time.Time{}).Add(d).Format("15:04:05.999999")
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = pgToJSON(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = pgToJSON(e)
		}
		return EscapeMark(x, out)
	}
	return ToJSON(v)
}

// rowInDetail lists the errors whose detail quotes columns nobody asked for:
// "Failing row contains (…)" has the password hash in it, and an exclusion
// constraint shows the row it conflicts with. The message names the table and
// the column or constraint. The detail of a unique or foreign key violation
// holds only the key, which is what the script passed.
var rowInDetail = map[string]bool{
	"23502": true, // not_null_violation
	"23514": true, // check_violation, also a row without a partition
	"23P01": true, // exclusion_violation
	"44000": true, // with_check_option_violation
}

// cleanPgErr reduces a pgx error to a message that is useful in a script
// and free of connection details.
func cleanPgErr(err error) error {
	if err == nil {
		return nil
	}
	var lost lostError
	if errors.As(err, &lost) {
		return lostError{cleanPgErr(lost.error)}
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		msg := pgErr.Message
		if pgErr.Detail != "" && !rowInDetail[pgErr.Code] {
			msg += " (" + pgErr.Detail + ")"
		}
		return &SQLError{Code: pgErr.Code, Message: msg, Constraint: pgErr.ConstraintName}
	}
	var tooLong *pgproto3.ExceededMaxBodyLenErr
	if errors.As(err, &tooLong) || errors.Is(err, errTooLarge) {
		return errTooLarge
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("statement timed out")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("statement cancelled")
	}
	var connErr *pgconn.ConnectError
	if errors.As(err, &connErr) {
		return fmt.Errorf("cannot connect to PostgreSQL: %v", unwrapAll(connErr))
	}
	return errors.New(scrub(err.Error()))
}

func unwrapAll(err error) error {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err
		}
		err = next
	}
}
