package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zekurio/bridgerr/internal/config"
)

// pgServer gives a test a schema of its own on the server that
// BRIDGERR_TEST_POSTGRES names, e.g.
//
//	BRIDGERR_TEST_POSTGRES='postgres://postgres@127.0.0.1:5432/scratch' go test ./internal/connector
//
// Without it the tests are skipped. It returns a DSN whose search_path is
// that schema, and a function that runs statements past bridgerr.
func pgServer(t testing.TB) (string, func(sql string) []string) {
	t.Helper()
	server := os.Getenv("BRIDGERR_TEST_POSTGRES")
	if server == "" {
		t.Skip("BRIDGERR_TEST_POSTGRES is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("bridgerr_test_%d", time.Now().UnixNano())
	run := func(sql string) []string {
		t.Helper()
		rows, err := admin.Query(ctx, sql, pgx.QueryExecModeSimpleProtocol)
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (string, error) {
			vals, err := r.Values()
			return fmt.Sprint(vals...), err
		})
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return out
	}
	run("CREATE SCHEMA " + schema)
	run("SET search_path TO " + schema)
	run("SET lock_timeout = '1s'") // a lock left behind fails the test and does not hang it
	t.Cleanup(func() {
		run("DROP SCHEMA " + schema + " CASCADE")
		admin.Close(ctx)
	})
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String(), run
}

func openPG(t testing.TB, dsn string, mod func(*config.Connection)) SQL {
	t.Helper()
	// One connection, so that what a statement leaves behind meets the next.
	cfg := &config.Connection{Name: "db", Type: config.ConnPostgres, DSN: config.NewLiteralSecret(dsn),
		MaxConns: 1, Timeout: config.Duration(2 * time.Second)}
	if mod != nil {
		mod(cfg)
	}
	c, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(SQL)
}

// begin starts a transaction that ends with the test. Closing the pool would
// wait for one left open.
func begin(t *testing.T, db SQL) Tx {
	t.Helper()
	tx, err := db.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

// Nothing a script does to its session may reach the next statement: it can
// belong to another hook, or to another service with the same connection.
func TestPostgresKeepsNoState(t *testing.T) {
	dsn, admin := pgServer(t)
	ctx := context.Background()
	admin("CREATE TABLE users (id serial PRIMARY KEY, name text)")
	admin("CREATE TABLE names (name text)")
	const state = `SELECT current_user::text AS who, current_setting('search_path') AS path,
		current_setting('application_name') AS app, current_setting('default_transaction_read_only') AS ro,
		coalesce(current_setting('app.user', true), '') AS var, -- '' after a reset, as PostgreSQL has it
		(SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()) AS locks,
		(SELECT count(*) FROM pg_listening_channels()) AS listening,
		(SELECT count(*) FROM pg_prepared_statements) AS prepared,
		(SELECT count(*) FROM pg_cursors) AS cursors`
	fresh, err := openPG(t, dsn, nil).Query(ctx, state, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"BEGIN",
		"BEGIN; INSERT INTO users (name) VALUES ('half')",
		"START TRANSACTION",
		"CREATE TEMP TABLE users (id serial, name text)",
		"SET search_path TO nowhere",
		"SET default_transaction_read_only = on",
		"SET ROLE pg_monitor",
		"SET SESSION AUTHORIZATION pg_monitor",
		"SELECT set_config('app.user', 'ada', false), set_config('search_path', 'nowhere', false)",
		"SELECT pg_advisory_lock(7)",
		"LISTEN news",
		"PREPARE mine AS SELECT 1",
		"DECLARE c CURSOR WITH HOLD FOR SELECT 1",
	} {
		t.Run(stmt, func(t *testing.T) {
			db := openPG(t, dsn, nil)
			_, _ = db.Exec(ctx, stmt, nil)
			if got, err := db.Query(ctx, state, nil); err != nil || fmt.Sprint(got.Rows) != fmt.Sprint(fresh.Rows) {
				t.Errorf("after %q the session is\n%v (%v), want\n%v", stmt, got, err, fresh.Rows)
			}
			if _, err := db.Exec(ctx, "INSERT INTO users (name) VALUES ('ada')", nil); err != nil {
				t.Errorf("after %q an INSERT fails: %v", stmt, err)
			}
			if got := admin("SELECT name FROM users"); len(got) != 1 || got[0] != "ada" {
				t.Errorf("after %q the table holds %q", stmt, got)
			}
			admin("TRUNCATE users")

			// The same inside a transaction, however it ends.
			for _, end := range []func(Tx) error{
				func(tx Tx) error { return tx.Commit(ctx) },
				func(tx Tx) error { return tx.Rollback(ctx) },
			} {
				tx := begin(t, db)
				_, _ = tx.Exec(ctx, stmt, nil)
				_ = end(tx)
				if got, err := db.Query(ctx, state, nil); err != nil || fmt.Sprint(got.Rows) != fmt.Sprint(fresh.Rows) {
					t.Errorf("after %q in a transaction the session is\n%v (%v), want\n%v", stmt, got, err, fresh.Rows)
				}
			}
			admin("TRUNCATE users")
		})
	}
}

// Only tx(fn) ends a transaction. A script that could do it by hand would
// keep the rows of a hook that threw.
func TestPostgresTransactionsAreOurs(t *testing.T) {
	dsn, admin := pgServer(t)
	ctx := context.Background()
	admin("CREATE TABLE users (name text)")
	db := openPG(t, dsn, nil)
	for _, stmt := range []string{
		"COMMIT", "END", " ;; commit work", "/* a /* nested */ comment */ COMMIT", "-- x\rCOMMIT", "-- x\nCOMMIT", "COMMIT AND CHAIN",
		"COMMIT; BEGIN", "SELECT 1; COMMIT; BEGIN", "DELETE FROM users; COMMIT", "ROLLBACK", "ABORT", "PREPARE TRANSACTION 'x'",
		"COMMIT PREPARED 'x'", "ROLLBACK PREPARED 'x'", "ROLLBACK AND CHAIN", "BEGIN", "START TRANSACTION",
	} {
		tx := begin(t, db)
		if _, err := tx.Exec(ctx, "INSERT INTO users VALUES ('half')", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, stmt, nil); err == nil {
			t.Errorf("%q was accepted", stmt)
		} else if !strings.Contains(stmt, "; ") && !strings.Contains(err.Error(), "db.tx(") {
			t.Errorf("%q: %q does not name db.tx(…)", stmt, err)
		}
		_, _ = tx.Exec(ctx, "INSERT INTO users VALUES ('after')", nil)
		if err := tx.Rollback(ctx); err != nil {
			t.Errorf("rollback after %q: %v", stmt, err)
		}
		if got := admin("SELECT name FROM users"); len(got) != 0 {
			t.Errorf("%q left %q of a transaction that was rolled back", stmt, got)
			admin("TRUNCATE users")
		}
		if got := admin("SELECT gid FROM pg_prepared_xacts"); len(got) != 0 {
			t.Errorf("%q left a prepared transaction", stmt)
			admin("ROLLBACK PREPARED 'x'")
		}
	}
	var se *SQLError
	if _, err := db.Exec(ctx, "SELEC 1", nil); !errors.As(err, &se) || se.Code != "42601" {
		t.Errorf("an ordinary error is %v", err)
	}
}

// What the DSN sets is the administrator's and survives the reset.
func TestPostgresKeepsSettingsOfDSN(t *testing.T) {
	dsn, admin := pgServer(t)
	ctx := context.Background()
	admin("CREATE TABLE users (name text)")
	db := openPG(t, dsn+"&default_transaction_read_only=on&application_name=mine", nil)
	for range 2 {
		_, _ = db.Query(ctx, "SELECT set_config('default_transaction_read_only', 'off', false), set_config('application_name', 'x', false)", nil)
		var se *SQLError
		if _, err := db.Exec(ctx, "INSERT INTO users VALUES ('ada')", nil); !errors.As(err, &se) || se.Code != "25006" {
			t.Errorf("a write on a read-only connection: %v", err)
		}
		if res, err := db.Query(ctx, "SELECT current_setting('application_name') AS name", nil); err != nil || res.Rows[0]["name"] != "mine" {
			t.Errorf("application_name: %v, %v", res, err)
		}
	}
}

// A connection that could not be reset must not go back into the pool.
// DISCARD ALL leaves these two alone. A known seed makes the next hook's
// random() predictable, and a dblink connection is open to whoever comes next.
func TestPostgresDropsConnectionThatKeepsState(t *testing.T) {
	dsn, _ := pgServer(t)
	ctx := context.Background()
	db := openPG(t, dsn, nil)
	ask := func(sql string) any {
		t.Helper()
		res, err := db.Query(ctx, sql, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Rows[0]["x"]
	}
	const pid, seed = "SELECT pg_backend_pid() AS x", "SELECT 1 AS x FROM (SELECT SetSeed(0.5)) s"
	random := func() any { ask(seed); return ask("SELECT random() AS x") }
	if random() == random() {
		t.Error("the next statement has the seed")
	}
	if ask(pid) != ask(pid) {
		t.Error("the connection is not reused after an ordinary statement")
	}
	before := ask(pid)
	if ask("SELECT 'dblink_connect' AS x"); ask(pid) == before {
		t.Error("the connection is reused after dblink")
	}
	before = ask(pid)
	tx := begin(t, db)
	if _, err := tx.Query(ctx, seed, nil); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if ask(pid) == before {
		t.Error("the connection is reused after setseed() in a transaction")
	}
}

func TestPostgresDropsConnectionWithoutReset(t *testing.T) {
	dsn, _ := pgServer(t)
	ctx := context.Background()
	const pid = "SELECT pg_backend_pid() AS pid, (SELECT count(*) FROM pg_class WHERE relpersistence = 't' AND pg_table_is_visible(oid)) AS temp"
	// Dropping the tables takes longer than the server gives a statement.
	db := openPG(t, dsn+"&statement_timeout=5", nil)
	before, err := db.Query(ctx, pid, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx := begin(t, db)
	for i := range 400 {
		if _, err := tx.Exec(ctx, fmt.Sprintf("CREATE TEMP TABLE t%d (a text, b text)", i), nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := db.Query(ctx, pid, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after.Rows[0]["pid"] == before.Rows[0]["pid"] || after.Rows[0]["temp"] != int64(0) {
		t.Errorf("the next statement got %v, the first was %v", after.Rows, before.Rows)
	}
}

// Statements that would seem to work and have no effect, or hang.
func TestPostgresRefusals(t *testing.T) {
	dsn, admin := pgServer(t)
	ctx := context.Background()
	admin("CREATE TABLE users (id serial PRIMARY KEY, name text)")
	db := openPG(t, dsn, nil)
	for stmt, want := range map[string]string{
		"BEGIN":                          "BEGIN is refused: use db.tx(fn), which commits when fn returns and rolls back when it throws",
		"/* x */ Commit":                 "COMMIT is refused: use db.tx(fn), which commits when fn returns and rolls back when it throws",
		"SAVEPOINT s":                    "SAVEPOINT can only be used in transaction blocks [25P01]",
		"SET search_path = x":            "SET is refused outside db.tx(fn): the setting would be gone before the next statement",
		"CREATE TEMP TABLE t (x int)":    "CREATE TEMP is refused outside db.tx(fn): what it creates would be gone before the next statement",
		"create local temporary table t": "CREATE TEMP is refused outside db.tx(fn): what it creates would be gone before the next statement",
		"CREATE OR REPLACE TEMP VIEW v":  "CREATE TEMP is refused outside db.tx(fn): what it creates would be gone before the next statement",
		"COPY users FROM STDIN":          "COPY is refused: an adapter has no stream to send or receive the data with",
		"SELECT 1; SELECT 2":             "cannot insert multiple commands into a prepared statement [42601]",
	} {
		if _, err := db.Exec(ctx, stmt, nil); err == nil || err.Error() != want {
			t.Errorf("%s:\n got %v\nwant %s", stmt, err, want)
		}
	}
	ordinary := []string{
		"", ";", "-- nothing", "/* nothing */", "INSERT INTO users (name) VALUES ('ada') RETURNING id;", "CREATE TABLE begin_ (x int)", "DROP TABLE begin_",
		"CREATE OR REPLACE VIEW v AS SELECT name FROM users", "(SELECT 1)", "PREPARE p AS SELECT 1", "WITH x AS (SELECT 1) SELECT * FROM x",
		"DO $$ BEGIN INSERT INTO users (name) VALUES ('grace'); END $$", "VALUES (1)", "SHOW search_path",
	}
	for _, stmt := range ordinary {
		if _, err := db.Query(ctx, stmt, nil); err != nil {
			t.Errorf("%q: %v", stmt, err)
		}
	}
	tx := begin(t, db)
	for _, stmt := range append(ordinary, "SET LOCAL lock_timeout = '1s'", "CREATE TEMP TABLE t (x int)", "INSERT INTO t VALUES (1)", "DROP TABLE t") {
		if _, err := tx.Query(ctx, stmt, nil); err != nil {
			t.Fatalf("%q in a transaction: %v", stmt, err)
		}
	}
	// A savepoint is how a transaction goes on after an error.
	for _, stmt := range []string{"SAVEPOINT s", "INSERT INTO users VALUES (1, 'again')", "ROLLBACK TRANSACTION TO SAVEPOINT s", "RELEASE s", "INSERT INTO users (name) VALUES ('last')"} {
		if _, err := tx.Exec(ctx, stmt, nil); err != nil && !strings.Contains(stmt, "again") {
			t.Errorf("%q: %v", stmt, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := admin("SELECT count(*) FROM users WHERE name = 'last'"); got[0] != "1" {
		t.Errorf("the row after the savepoint is there %s times", got[0])
	}
}

// A transaction can end without Commit or Rollback. The rest of fn must not
// write outside of it.
func TestPostgresLostTransaction(t *testing.T) {
	dsn, admin := pgServer(t)
	ctx := context.Background()
	admin("CREATE TABLE users (name text)")
	db := openPG(t, dsn, func(c *config.Connection) { c.Timeout = config.Duration(300 * time.Millisecond) })
	for _, stmt := range []string{"SELECT pg_sleep(5)", "SELECT pg_terminate_backend(pg_backend_pid())"} {
		tx := begin(t, db)
		if _, err := tx.Exec(ctx, "INSERT INTO users VALUES ('half')", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, stmt, nil); err == nil {
			t.Errorf("%q was accepted", stmt)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO users VALUES ('after')", nil); !errors.Is(err, errTxLost) {
			t.Errorf("a statement after %q: %v", stmt, err)
		}
		if err := tx.Commit(ctx); !errors.Is(err, errTxLost) {
			t.Errorf("commit after %q: %v", stmt, err)
		}
	}
	// A block cannot commit either, and fn cannot commit after an error.
	tx := begin(t, db)
	if _, err := tx.Exec(ctx, "DO $$ BEGIN INSERT INTO users VALUES ('half'); COMMIT; END $$", nil); err == nil {
		t.Error("a COMMIT in a DO block was accepted")
	}
	if err := tx.Commit(ctx); err == nil {
		t.Error("a failed transaction was committed")
	}
	if got := admin("SELECT name FROM users"); len(got) != 0 {
		t.Errorf("rows were left: %q", got)
	}
}

// Values come into the host's memory, where the limit of the sandbox does not
// apply.
func TestPostgresLargeValues(t *testing.T) {
	dsn, _ := pgServer(t)
	ctx := context.Background()
	db := openPG(t, dsn, func(c *config.Connection) { c.Timeout = config.Duration(20 * time.Second) })
	for _, q := range []string{
		"SELECT repeat('x', 300000000) AS x",
		"SELECT repeat('x', 9000000) AS x",
		"SELECT convert_to(repeat('x', 100000000), 'UTF8') AS x",
		"SELECT repeat('x', 1000000) AS x FROM generate_series(1, 300)",
		// Small on the wire, large as Go values.
		"SELECT ('[0' || repeat(',0', 4000000) || ']')::json AS x",
		`SELECT ('[{"a":0}' || repeat(',{"a":0}', 900000) || ']')::json AS x`,
		`SELECT array[('[{"a":0}' || repeat(',{"a":0}', 900000) || ']')::json] AS x`,
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := db.Query(ctx, q, nil); !errors.Is(err, errTooLarge) {
			t.Errorf("%.80s: %v", q, err)
		}
		runtime.ReadMemStats(&after)
		if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 150 {
			t.Errorf("%.80s: took %d MiB", q, used)
		}
	}
	res, err := db.Query(ctx, "SELECT array_agg(1e131071::numeric) AS big, array_agg(1e-16000::numeric) AS small FROM generate_series(1, 10000)", nil)
	if err != nil {
		t.Fatal(err)
	}
	if big, small := res.Rows[0]["big"].([]any)[0], res.Rows[0]["small"].([]any)[0]; big != "1000e131068" && big != "1e131071" || small != "1e-16000" {
		t.Errorf("large exponents are %.40v and %.40v", big, small)
	}
	if res, err := db.Query(ctx, "SELECT repeat('x', 5000000) AS x, ('[0' || repeat(',0', 200000) || ']')::jsonb AS y", nil); err != nil || len(res.Rows[0]["x"].(string)) != 5000000 {
		t.Errorf("5 MB in a result: %v", err)
	}
}

// The detail of an error can quote the whole row, password hash included.
func TestPostgresErrorsHideTheRow(t *testing.T) {
	dsn, admin := pgServer(t)
	ctx := context.Background()
	admin("CREATE TABLE teams (id int PRIMARY KEY)")
	admin(`CREATE TABLE users (name text UNIQUE, hash text, age int NOT NULL CONSTRAINT grown CHECK (age > 17), team int REFERENCES teams(id),
		EXCLUDE USING btree (age WITH =))`)
	admin("CREATE VIEW adults AS SELECT * FROM users WHERE age > 20 WITH CHECK OPTION")
	admin("CREATE TABLE parts (name text, hash text) PARTITION BY LIST (name)")
	admin("INSERT INTO users VALUES ('ada', '$2b$hash', 30)")
	db := openPG(t, dsn, nil)
	for _, c := range []struct{ stmt, code, constraint, says string }{
		{"INSERT INTO users VALUES ('grace', '$2b$hash', NULL)", "23502", "", `"age"`},
		{"INSERT INTO users VALUES ('grace', '$2b$hash', 5)", "23514", "grown", `"grown"`},
		{"UPDATE users SET age = NULL", "23502", "", `"age"`},
		{"INSERT INTO parts VALUES ('grace', '$2b$hash')", "23514", "", `"parts"`},
		{"INSERT INTO adults VALUES ('grace', '$2b$hash', 19)", "44000", "", `"adults"`},
		{"INSERT INTO users VALUES ('grace', '$2b$hash', 30)", "23P01", "users_age_excl", `"users_age_excl"`},
		{"INSERT INTO users VALUES ('ada', '$2b$hash', 31)", "23505", "users_name_key", "(name)=(ada)"},
		{"INSERT INTO users VALUES ('grace', '$2b$hash', 32, 7)", "23503", "users_team_fkey", "(team)=(7)"},
	} {
		_, err := db.Exec(ctx, c.stmt, nil)
		var se *SQLError
		if !errors.As(err, &se) || se.Code != c.code || se.Constraint != c.constraint || !strings.Contains(se.Message, c.says) {
			t.Errorf("%s: %#v", c.stmt, err)
		} else if strings.Contains(se.Message, "hash") {
			t.Errorf("%s shows the hash: %v", c.stmt, err)
		}
	}
}

// JavaScript rounds numbers beyond 2^53 and long decimals. Those are strings.
func TestPostgresNumbers(t *testing.T) {
	dsn, _ := pgServer(t)
	ctx := context.Background()
	db := openPG(t, dsn, nil)
	for expr, want := range map[string]string{
		"9007199254740993::int8":                         `"9007199254740993"`,
		"9007199254740991::int8":                         `9007199254740991`,
		"9007199254740993::numeric":                      `"9007199254740993"`,
		"-9007199254740993::numeric":                     `"-9007199254740993"`,
		"12::numeric":                                    `12`,
		"1200::numeric":                                  `1200`,
		"0::numeric":                                     `0`,
		"1.50::numeric(9,2)":                             `1.50`,
		"0.1::numeric":                                   `0.1`,
		"-0.00001::numeric":                              `-0.00001`,
		"0.1234567890123456789::numeric":                 `"0.1234567890123456789"`,
		"'NaN'::numeric":                                 `"NaN"`,
		"array[1.5, 9007199254740993]::numeric[]":        `[1.5,"9007199254740993"]`,
		`'{"id":9007199254740993,"n":[1,1.5,-3]}'::json`: `{"id":"9007199254740993","n":[1,1.5,-3]}`,
		`'{"id":9007199254740993,"n":[1,1.5]}'::jsonb`:   `{"id":"9007199254740993","n":[1,1.5]}`,
		`array['[9007199254740993]'::jsonb]`:             `[["9007199254740993"]]`,
		`array['[9007199254740993, 1]'::json]`:           `[["9007199254740993",1]]`,
		`'{"$bytes":"x"}'::jsonb`:                        `{"$json":"{\"$bytes\":\"x\"}"}`,
		"'null'::jsonb":                                  `null`,
		"1.5::float8":                                    `1.5`,
		"'2024-01-02 03:04:05.678+02'::timestamptz":      `"2024-01-02T01:04:05.678Z"`,
		"'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid":   `"a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"`,
		"'10.0.0.1'::inet":                               `"10.0.0.1/32"`,
		"'happy'::text":                                  `"happy"`,
		"NULL::int":                                      `null`,
	} {
		res, err := db.Query(ctx, "SELECT "+expr+" AS x", nil)
		if err != nil {
			t.Errorf("%s: %v", expr, err)
			continue
		}
		if got, err := json.Marshal(res.Rows[0]["x"]); err != nil || string(got) != want {
			t.Errorf("%s = %s, want %s (%v)", expr, got, want, err)
		}
	}
}

// A value that does not fit the column is an error and never another value.
func TestPostgresParameters(t *testing.T) {
	dsn, admin := pgServer(t)
	ctx := context.Background()
	admin("CREATE TABLE v (i int, b bigint, s smallint, f float8, n numeric, t text, vc varchar(9), j jsonb, y bytea, o boolean, d timestamptz, ia int[], ta text[], fa float8[], u uuid)")
	admin("SET timezone TO 'UTC'")
	db := openPG(t, dsn, nil)
	num := func(s string) any { return json.Number(s) }
	for _, c := range []struct {
		column string
		param  any
		want   string // what the table then holds, or the error
	}{
		{"i", num("5"), "5"}, {"i", num("5.0"), "5"}, {"i", "5", "5"}, {"i", nil, "<nil>"},
		{"b", "9007199254740993", "9007199254740993"}, {"s", num("7"), "7"},
		{"f", num("5.5"), "5.5"}, {"f", num("5"), "5"}, {"n", num("5.5"), "5.5"}, {"n", "9007199254740993.25", "9007199254740993.25"},
		{"j", num("5.5"), "5.5"}, {"j", map[string]any{"a": num("5.5")}, `{"a": 5.5}`}, {"j", []any{num("1"), num("2")}, "[1, 2]"}, {"j", true, "true"},
		{"o", true, "true"}, {"y", map[string]any{"$bytes": "aGk="}, `\x6869`}, {"t", "x", "x"}, {"vc", "x", "x"},
		{"ia", []any{num("1"), nil}, "{1,NULL}"}, {"ta", []any{"a", "b"}, "{a,b}"}, {"fa", []any{num("1"), num("2.5")}, "{1,2.5}"}, {"ia", []any{}, "{}"},
		{"d", "2024-01-02T03:04:05Z", "2024-01-02 03:04:05+00"}, {"u", "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"},

		{"i", num("5.5"), "!parameter 1: PostgreSQL expects int4 here, and 5.5 is not a whole number"},
		{"b", num("5.5"), "!parameter 1: PostgreSQL expects int8 here, and 5.5 is not a whole number"},
		{"s", num("-0.5"), "!parameter 1: PostgreSQL expects int2 here, and -0.5 is not a whole number"},
		{"ia", []any{num("1"), num("2.5")}, "!parameter 1: PostgreSQL expects _int4 here, and 2.5 is not a whole number"},
		{"ia", []any{num("1"), nil, num("2.5")}, "!parameter 1: PostgreSQL expects _int4 here, and 2.5 is not a whole number"},
		{"i", num("99999999999"), "!parameter 1: PostgreSQL expects int4 here, and a number of this kind or size does not fit"},
		{"i", true, "!parameter 1: PostgreSQL expects int4 here, and a boolean of this kind or size does not fit"},
		{"t", num("5"), "!parameter 1: PostgreSQL expects text here, and a number of this kind or size does not fit. Pass String(value)"},
		{"vc", true, "!parameter 1: PostgreSQL expects varchar here, and a boolean of this kind or size does not fit. Pass String(value)"},
		{"o", num("1"), "!parameter 1: PostgreSQL expects bool here, and a number of this kind or size does not fit"},
		{"o", "maybe", `!invalid input syntax for type boolean: "maybe" [22P02]`},
	} {
		admin("TRUNCATE v")
		_, err := db.Exec(ctx, "INSERT INTO v ("+c.column+") VALUES ($1)", []any{c.param})
		got := ""
		if err != nil {
			got = "!" + err.Error()
		} else {
			got = admin("SELECT " + c.column + "::text FROM v")[0]
		}
		if got != c.want {
			t.Errorf("%v into %s:\n got %s\nwant %s", c.param, c.column, got, c.want)
		}
	}
	if _, err := db.Query(ctx, "SELECT $1::int", nil); err == nil || !strings.Contains(err.Error(), "1 parameters, and 0 values") {
		t.Errorf("a missing parameter: %v", err)
	}
	// The value can be a password, and the error goes to the log.
	if _, err := db.Exec(ctx, "INSERT INTO v (i) VALUES ($1)", []any{[]any{"hunter2"}}); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error repeats the value: %v", err)
	}
}
