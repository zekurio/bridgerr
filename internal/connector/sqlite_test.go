package connector

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
)

// file creates a database file with the ordinary driver, as an app would.
func file(t *testing.T, name, schema string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	db := asApp(t, path)
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	return path
}

// asApp opens a database file past bridgerr.
func asApp(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func count(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func openLite(t testing.TB, path string, mod func(*config.Connection)) SQL {
	t.Helper()
	cfg := &config.Connection{Name: "db", Type: config.ConnSQLite, Path: path,
		Timeout: config.Duration(10 * time.Second), BusyTimeout: config.Duration(200 * time.Millisecond)}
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

// attempt runs one statement in each of the ways a script can run it.
func attempt(t *testing.T, db SQL, stmt string) map[string]error {
	t.Helper()
	ctx := context.Background()
	out := map[string]error{}
	_, out["exec"] = db.Exec(ctx, stmt, nil)
	_, out["query"] = db.Query(ctx, stmt, nil)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	_, out["tx.exec"] = tx.Exec(ctx, stmt, nil)
	_, out["tx.query"] = tx.Query(ctx, stmt, nil)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	return out
}

// everyLite calls f with each kind of SQLite connection a script can get.
// They all hold the table users(id, name).
func everyLite(t *testing.T, f func(t *testing.T, db SQL)) {
	const schema = "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)"
	t.Run("file", func(t *testing.T) { f(t, openLite(t, file(t, "app.db", schema), nil)) })
	t.Run("read only", func(t *testing.T) {
		f(t, openLite(t, file(t, "app.db", schema), func(c *config.Connection) { c.ReadOnly = true }))
	})
	t.Run("memory", func(t *testing.T) {
		db, err := NewMemorySQLite("db")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if err := db.Script(context.Background(), schema); err != nil {
			t.Fatal(err)
		}
		f(t, db)
	})
}

// A script holds one database file. Reaching a second one is reaching
// bridgerr's own, where a row in sessions makes anybody an administrator.
func TestSQLiteStaysInItsFile(t *testing.T) {
	everyLite(t, func(t *testing.T, db SQL) {
		other := file(t, "bridgerr.db", "CREATE TABLE sessions (id TEXT); INSERT INTO sessions VALUES ('admin')")
		dir := t.TempDir()
		out := filepath.Join(dir, "written.db")
		for _, stmt := range []string{
			"ATTACH '" + other + "' AS o",
			"ATTACH DATABASE 'file:" + other + "?vfs=unix' AS o",
			"attach/**/database\n'file:" + other + "?mode=rw&vfs=unix' as o",
			"-- a comment\nATTACH '" + other + "' AS o",
			"SELECT 1; ATTACH '" + other + "' AS o",
			"ATTACH 'file:" + out + "?mode=rwc&vfs=unix' AS o",
			"ATTACH '" + out + "' AS o",
			"ATTACH ':memory:' AS o",
			"ATTACH '' AS o",
			"EXPLAIN ATTACH '" + other + "' AS o",
			"DETACH main",
			"VACUUM INTO '" + out + "'",
			"VACUUM INTO 'file:" + out + "?vfs=unix'",
			"VACUUM main INTO '" + out + "'",
		} {
			for how, err := range attempt(t, db, stmt) {
				if err == nil {
					t.Errorf("%s: %q was accepted", how, stmt)
				}
			}
		}
		res, err := db.Query(context.Background(), "PRAGMA database_list", nil)
		if err != nil || len(res.Rows) != 1 {
			t.Errorf("databases on the connection: %v, %v", res, err)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("files were written: %v", left)
		}
		if n := count(t, asApp(t, other), "SELECT count(*) FROM sessions"); n != 1 {
			t.Errorf("the other database has %d rows", n)
		}
	})
}

// Nothing a script does to its session may reach the next statement: it can
// belong to another hook, or to another service with the same connection.
func TestSQLiteKeepsNoState(t *testing.T) {
	ctx := context.Background()
	for _, stmt := range []string{
		"BEGIN IMMEDIATE",
		"BEGIN; INSERT INTO users (name) VALUES ('half')",
		"SAVEPOINT s; INSERT INTO users (name) VALUES ('half')",
		"CREATE TEMP TABLE users (id, name)",
		"PRAGMA foreign_keys = OFF",
		"PRAGMA query_only = ON",
		"PRAGMA locking_mode = EXCLUSIVE; INSERT INTO log VALUES (1)",
	} {
		path := file(t, "app.db", `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT); CREATE TABLE log (n);
			CREATE TABLE mail (user_id INTEGER REFERENCES users(id))`)
		db := openLite(t, path, nil)
		_, _ = db.Exec(ctx, stmt, nil)
		app := asApp(t, path)

		if _, err := app.Exec("INSERT INTO users (name) VALUES ('from the app')"); err != nil {
			t.Errorf("after %q the app itself gets %v", stmt, err)
		}
		if _, err := db.Exec(ctx, "INSERT INTO users (name) VALUES ('ada')", nil); err != nil {
			t.Errorf("after %q an INSERT fails: %v", stmt, err)
		}
		if n := count(t, app, "SELECT count(*) FROM users WHERE name <> 'half'"); n != 2 {
			t.Errorf("after %q the table has %d rows, want 2", stmt, n)
		}
		var se *SQLError
		if _, err := db.Exec(ctx, "INSERT INTO mail VALUES (99)", nil); !errors.As(err, &se) || se.Code != "SQLITE_CONSTRAINT_FOREIGNKEY" {
			t.Errorf("after %q a dangling reference gives %v", stmt, err)
		}
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Errorf("after %q a transaction fails: %v", stmt, err)
			continue
		}
		_ = tx.Rollback(ctx)
	}
}

// Only tx(fn) ends a transaction. A script that could do it by hand would
// keep the rows of a hook that threw.
func TestSQLiteTransactionsAreOurs(t *testing.T) {
	ctx := context.Background()
	for _, stmt := range []string{"COMMIT", "END", "/* x */ commit transaction", "COMMIT; BEGIN", "ROLLBACK; BEGIN", "ROLLBACK", "RELEASE nothing"} {
		path := file(t, "app.db", "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
		db := openLite(t, path, nil)
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO users (name) VALUES ('half')", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, stmt, nil); err == nil {
			t.Errorf("%q was accepted", stmt)
		} else if !strings.Contains(err.Error(), "db.tx(") && !strings.HasPrefix(stmt, "RELEASE") {
			t.Errorf("%q: %q does not name db.tx(…)", stmt, err)
		}
		_, _ = tx.Exec(ctx, "INSERT INTO users (name) VALUES ('after')", nil)
		if err := tx.Rollback(ctx); err != nil {
			t.Errorf("rollback after %q: %v", stmt, err)
		}
		if n := count(t, asApp(t, path), "SELECT count(*) FROM users"); n != 0 {
			t.Errorf("%q left %d rows of a transaction that was rolled back", stmt, n)
		}
	}
}

// SQLite ends a transaction by itself after some errors. What the script then
// writes would be outside of it, and stay although fn throws.
func TestSQLiteLostTransaction(t *testing.T) {
	ctx := context.Background()
	const slow = "INSERT INTO users (name) WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT i FROM n"
	for _, stmt := range []string{"INSERT OR ROLLBACK INTO users VALUES (1, 'again')", "UPDATE users SET name = 'roll back'", slow} {
		path := file(t, "app.db", `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
			CREATE TRIGGER tr BEFORE UPDATE ON users BEGIN SELECT RAISE(ROLLBACK, 'no'); END`)
		db := openLite(t, path, func(c *config.Connection) { c.Timeout = config.Duration(200 * time.Millisecond) })
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO users VALUES (1, 'half')", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, stmt, nil); err == nil {
			t.Errorf("%q was accepted", stmt)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO users (name) VALUES ('after')", nil); !errors.Is(err, errTxLost) {
			t.Errorf("a statement after %q: %v", stmt, err)
		}
		if _, err := tx.Query(ctx, "SELECT 1", nil); !errors.Is(err, errTxLost) {
			t.Errorf("a query after %q: %v", stmt, err)
		}
		if err := tx.Commit(ctx); !errors.Is(err, errTxLost) {
			t.Errorf("commit after %q: %v", stmt, err)
		}
		if n := count(t, asApp(t, path), "SELECT count(*) FROM users"); n != 0 {
			t.Errorf("%q left %d rows", stmt, n)
		}
	}
}

// An error that leaves the transaction open can be caught in fn.
func TestSQLiteTransactionSurvivesError(t *testing.T) {
	ctx := context.Background()
	path := file(t, "app.db", "CREATE TABLE users (name TEXT UNIQUE)")
	tx, err := openLite(t, path, nil).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"INSERT INTO users VALUES ('ada')", "INSERT INTO users VALUES ('ada')", "INSERT INTO users VALUES ('grace')"} {
		_, _ = tx.Exec(ctx, stmt, nil)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, asApp(t, path), "SELECT count(*) FROM users"); n != 2 {
		t.Errorf("%d rows, want 2", n)
	}
}

// Values come from the host's memory, where the limit of the sandbox does not
// apply.
func TestSQLiteLargeValues(t *testing.T) {
	ctx := context.Background()
	everyLite(t, func(t *testing.T, db SQL) {
		for _, q := range []string{
			"SELECT zeroblob(300000000) AS x", "SELECT hex(zeroblob(150000000)) AS x", "SELECT length(randomblob(300000000)) AS x",
			"SELECT printf('%300000000d', 1) AS x", "SELECT replace(hex(zeroblob(1000)), '0', hex(zeroblob(100000))) AS x",
			"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) SELECT group_concat(hex(zeroblob(100000))) FROM n",
		} {
			var se *SQLError
			if _, err := db.Query(ctx, q, nil); !errors.As(err, &se) || se.Code != "SQLITE_TOOBIG" || !strings.Contains(se.Message, "32 MiB") {
				t.Errorf("%s: %v", q, err)
			}
		}
		if _, err := db.Query(ctx, "SELECT zeroblob(10000000) AS x", nil); !errors.Is(err, errTooLarge) {
			t.Errorf("10 MB in a result: %v", err)
		}
		// An UPDATE of a row with a large value in it is fine.
		if res, err := db.Query(ctx, "SELECT length(zeroblob(20000000)) AS n", nil); err != nil || res.Rows[0]["n"] != int64(20000000) {
			t.Errorf("20 MB inside a statement: %v, %v", res, err)
		}
	})
}

// SQLite cannot be interrupted inside one function call. The hook must get
// its deadline all the same, and the connection must stay usable.
func TestSQLiteDeadline(t *testing.T) {
	ctx := context.Background()
	// Takes about two seconds.
	const slow = `SELECT instr(replace(hex(zeroblob(262144)), '0', 'a'), replace(hex(zeroblob(131072)), '0', 'a') || 'b') AS x`
	short := func(c *config.Connection) { c.Timeout = config.Duration(300 * time.Millisecond) }
	path := file(t, "app.db", "CREATE TABLE users (name TEXT)")
	db := openLite(t, path, short)

	start := time.Now()
	if _, err := db.Query(ctx, slow, nil); err == nil || err.Error() != "statement timed out" {
		t.Errorf("query: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("a statement with a deadline of 300 ms took %v", took)
	}
	if _, err := db.Exec(ctx, "INSERT INTO users VALUES ('ada')", nil); err != nil {
		t.Errorf("the next statement: %v", err)
	}

	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO users VALUES ('half')", nil); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if _, err := tx.Query(ctx, slow, nil); err == nil {
		t.Error("the query in the transaction finished")
	}
	if err := tx.Commit(ctx); !errors.Is(err, errTxLost) {
		t.Errorf("commit: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Errorf("rollback: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("the transaction took %v", took)
	}
	// Its connection closes when the call ends, and the lock goes with it.
	app := asApp(t, path)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := app.Exec("INSERT INTO users VALUES ('grace')"); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the lock stays: %v", err)
		}
	}
	if n := count(t, app, "SELECT count(*) FROM users"); n != 2 {
		t.Errorf("%d rows, want 2", n)
	}

	// A long LIKE pattern is refused, whatever the text.
	if _, err := db.Query(ctx, "SELECT 'x' LIKE ?", []any{strings.Repeat("%a", 600)}); err == nil {
		t.Error("a LIKE pattern of 1200 bytes was accepted")
	}
}

// A value read from a row must find that row again.
func TestSQLiteValues(t *testing.T) {
	ctx := context.Background()
	path := file(t, "app.db", `CREATE TABLE v (id INTEGER PRIMARY KEY, day DATE, at DATETIME, ts TIMESTAMP, n INTEGER, b BOOLEAN);
		INSERT INTO v VALUES (1, '2024-01-02', '2024-01-02 03:04:05', '2024-01-02T03:04:05+02:00', 9007199254740993, 1);
		INSERT INTO v VALUES (2, '2024-01-02 00:00:00', '2024-01-02 03:04:05.120', '2024-01-02 03:04:05.1234567+02:00', 9007199254740991, 0);
		INSERT INTO v VALUES (3, 'never', 1704164645, 1704164645.5, -9007199254740993, NULL)`)
	db := openLite(t, path, nil)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	want := map[int64]string{
		1: "2024-01-02|2024-01-02 03:04:05|2024-01-02T03:04:05+02:00|string 9007199254740993|1",
		2: "2024-01-02 00:00:00|2024-01-02 03:04:05.120|2024-01-02 03:04:05.1234567+02:00|int64 9007199254740991|0",
		3: "never|1704164645|1.7041646455e+09|string -9007199254740993|<nil>",
	}
	for _, ex := range []Executor{db, tx} {
		res, err := ex.Query(ctx, "SELECT * FROM v", nil)
		if err != nil || len(res.Rows) != 3 {
			t.Fatalf("%v, %v", res, err)
		}
		for _, r := range res.Rows {
			if got := fmt.Sprintf("%v|%v|%v|%T %v|%v", r["day"], r["at"], r["ts"], r["n"], r["n"], r["b"]); got != want[r["id"].(int64)] {
				t.Errorf("row %v is %s", r["id"], got)
			}
			same, err := ex.Query(ctx, "SELECT id FROM v WHERE day = ? AND at = ? AND ts = ? AND n = ?", []any{r["day"], r["at"], r["ts"], r["n"]})
			if err != nil || len(same.Rows) != 1 {
				t.Errorf("row %v is not found by its values: %v, %v", r["id"], same, err)
			}
		}
	}
}
