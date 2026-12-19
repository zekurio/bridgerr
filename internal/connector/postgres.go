package connector

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

type pgQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func pgQuery(ctx context.Context, q pgQuerier, timeout time.Duration, sql string, params []any) (*Result, error) {
	args, err := DecodeParams(params, true)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, cleanPgErr(err)
	}
	defer rows.Close()
	fields := rows.FieldDescriptions()
	res := &Result{Columns: make([]string, len(fields)), Rows: []map[string]any{}}
	for i, f := range fields {
		res.Columns[i] = f.Name
	}
	var guard sizeGuard
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, cleanPgErr(err)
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
	if err := rows.Err(); err != nil {
		return nil, cleanPgErr(err)
	}
	return res, nil
}

func pgExec(ctx context.Context, q pgQuerier, timeout time.Duration, sql string, params []any) (*ExecResult, error) {
	args, err := DecodeParams(params, true)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tag, err := q.Exec(ctx, sql, args...)
	if err != nil {
		return nil, cleanPgErr(err)
	}
	return &ExecResult{RowsAffected: tag.RowsAffected()}, nil
}

func (p *postgres) Query(ctx context.Context, sql string, params []any) (*Result, error) {
	return pgQuery(ctx, p.pool, p.timeout, sql, params)
}

func (p *postgres) Exec(ctx context.Context, sql string, params []any) (*ExecResult, error) {
	return pgExec(ctx, p.pool, p.timeout, sql, params)
}

func (p *postgres) Begin(ctx context.Context) (Tx, error) {
	bctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	tx, err := p.pool.Begin(bctx)
	if err != nil {
		return nil, cleanPgErr(err)
	}
	return &pgTx{tx: tx, timeout: p.timeout}, nil
}

type pgTx struct {
	tx      pgx.Tx
	timeout time.Duration
}

func (t *pgTx) Query(ctx context.Context, sql string, params []any) (*Result, error) {
	return pgQuery(ctx, t.tx, t.timeout, sql, params)
}

func (t *pgTx) Exec(ctx context.Context, sql string, params []any) (*ExecResult, error) {
	return pgExec(ctx, t.tx, t.timeout, sql, params)
}

func (t *pgTx) Commit(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	return cleanPgErr(t.tx.Commit(ctx))
}

func (t *pgTx) Rollback(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	err := t.tx.Rollback(ctx)
	if errors.Is(err, pgx.ErrTxClosed) {
		return nil
	}
	return cleanPgErr(err)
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
		if b, err := x.MarshalJSON(); err == nil {
			return jsonNumberOrString(string(b))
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
		return out
	}
	return ToJSON(v)
}

// cleanPgErr reduces a pgx error to a message that is useful in a script
// and free of connection details.
func cleanPgErr(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		msg := pgErr.Message
		if pgErr.Detail != "" {
			msg += " (" + pgErr.Detail + ")"
		}
		return &SQLError{Code: pgErr.Code, Message: msg, Constraint: pgErr.ConstraintName}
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
