package connector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/config"
)

// refusedByGuard reports whether err is a refusal of the guard: by its code,
// and with a reason and not SQLite's bare "not authorized".
func refusedByGuard(err error) bool {
	var se *SQLError
	return errors.As(err, &se) && se.Code == "SQLITE_AUTH" && strings.Contains(se.Message, " refused")
}

// Every pragma this SQLite knows is either one that describes the database, a
// setting that can only be read, or refused. An update that brings a new one
// must not open it.
func TestSQLitePragmas(t *testing.T) {
	ctx := context.Background()
	everyLite(t, func(t *testing.T, db SQL) {
		list, err := db.Query(ctx, "PRAGMA pragma_list", nil)
		if err != nil || len(list.Rows) < 60 {
			t.Fatalf("pragma_list: %v, %v", list, err)
		}
		for _, row := range list.Rows {
			name := row["name"].(string)
			read := slices.Contains(queryPragmas, name) || slices.Contains(settingPragmas, name)
			if _, err := db.Query(ctx, "PRAGMA "+name, nil); refusedByGuard(err) == read {
				t.Errorf("PRAGMA %s: %v", name, err)
			}
			// As a table, SQLite compiles the pragma while the query runs. The
			// error is then SQLite's own, and some have no table.
			if _, err := db.Query(ctx, "SELECT * FROM pragma_"+name, nil); err == nil && !read {
				t.Errorf("pragma_%s was accepted", name)
			}
			if slices.Contains(queryPragmas, name) {
				continue
			}
			for _, stmt := range []string{
				"PRAGMA " + name + " = 1", "pragma main." + strings.ToUpper(name) + "(1)", "PRAGMA \"" + name + "\" = 'x'",
				"PRAGMA/**/" + name + " = ''", "PRAGMA " + name + "=[]", "PRAGMA " + name + "(\"\")", "PRAGMA " + name + " = ``",
				"EXPLAIN PRAGMA " + name + " = 1", "SELECT 1; PRAGMA " + name + " = 1",
			} {
				if _, err := db.Exec(ctx, stmt, nil); !refusedByGuard(err) {
					t.Errorf("%s: %v", stmt, err)
				}
			}
		}
	})
}

// Other ways out of the file, or to what the process shares.
func TestSQLiteRefusals(t *testing.T) {
	everyLite(t, func(t *testing.T, db SQL) {
		out := filepath.Join(t.TempDir(), "out")
		for _, stmt := range []string{
			"SELECT load_extension('" + out + "')",
			"SELECT load_extension('" + out + "', 'init')",
			"WITH x AS (SELECT load_extension('x')) SELECT * FROM x",
			"CREATE TRIGGER tr AFTER INSERT ON users BEGIN SELECT load_extension('x'); END; INSERT INTO users (name) VALUES ('ada')",
			"CREATE VIEW v AS SELECT load_extension('x'); SELECT * FROM v",
			"CREATE VIRTUAL TABLE v USING csv(filename='/etc/passwd')",
			"CREATE VIRTUAL TABLE v USING dbstat(main)",
			"CREATE VIRTUAL TABLE temp.v USING fsdir()",
			"PRAGMA temp_store_directory = '" + out + "'",
			"PRAGMA data_store_directory = '" + out + "'",
			"PRAGMA hard_heap_limit = 1",
			"PRAGMA writable_schema = ON",
			"PRAGMA trusted_schema = ON",
			"PRAGMA key = 'x'; PRAGMA rekey = 'y'; PRAGMA writable_schema = RESET",
			"UPDATE sqlite_schema SET sql = 'x'",
			"INSERT INTO sqlite_schema VALUES ('table', 'x', 'x', 0, 'CREATE VIRTUAL TABLE x USING csv(1)')",
			"DELETE FROM sqlite_master",
			"CREATE VIRTUAL TABLE pages USING fts5(body); UPDATE pages_data SET block = x'00'",
			"SELECT writefile('" + out + "', 'x')",
			"SELECT readfile('/etc/passwd')",
			"EXPLAIN QUERY PLAN ATTACH '" + out + "' AS o",
			"CREATE TRIGGER tr AFTER INSERT ON users BEGIN ATTACH '" + out + "' AS o; END",
		} {
			for how, err := range attempt(t, db, stmt) {
				if err == nil {
					t.Errorf("%s: %q was accepted", how, stmt)
				}
			}
		}
		_, _ = db.Exec(context.Background(), "EXPLAIN VACUUM INTO '"+out+"'", nil) // only prints the program
		if _, err := os.Stat(out); err == nil {
			t.Error("a file was written")
		}
	})
}

// The app's own schema can hold what a script may not create. It runs when
// the script uses it.
func TestSQLiteGuardsTheAppsSchema(t *testing.T) {
	ctx := context.Background()
	db := openLite(t, file(t, "app.db", `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
		CREATE VIEW v AS SELECT load_extension('x') AS x;
		CREATE TRIGGER tr AFTER INSERT ON users BEGIN SELECT load_extension('x'); END`), nil)
	if _, err := db.Query(ctx, "SELECT * FROM v", nil); err == nil {
		t.Error("the view ran")
	}
	if _, err := db.Exec(ctx, "INSERT INTO users (name) VALUES ('ada')", nil); !refusedByGuard(err) {
		t.Errorf("trigger: %v", err)
	}
}

// SQLite compiles a prepared statement again when the schema has changed. The
// guard must be asked then, and not only the first time.
func TestSQLiteGuardsAgainAfterSchemaChange(t *testing.T) {
	ctx := context.Background()
	path := file(t, "app.db", "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
	db := openLite(t, path, nil).(*sqliteConn)
	s, err := openSession(ctx, db.db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	s.guard.role = inTx
	stmt, err := s.conn.PrepareContext(ctx, "CREATE TEMP TABLE copy AS SELECT * FROM users")
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	s.guard.start("")
	s.guard.role = alone
	if _, err := asApp(t, path).Exec("ALTER TABLE users ADD COLUMN email TEXT"); err != nil {
		t.Fatal(err)
	}
	if _, err := stmt.ExecContext(ctx); !refusedByGuard(s.clean(err)) {
		t.Errorf("the statement ran: %v", err)
	}
}

// What an author sees names the way that works.
func TestSQLiteRefusalText(t *testing.T) {
	ctx := context.Background()
	db := openLite(t, file(t, "app.db", "CREATE TABLE users (name TEXT)"), nil)
	for stmt, want := range map[string]string{
		"ATTACH 'x' AS y":                     "ATTACH, DETACH and VACUUM are refused: a connection reaches its own database file and no other [SQLITE_AUTH]",
		"VACUUM":                              "ATTACH, DETACH and VACUUM are refused: a connection reaches its own database file and no other [SQLITE_AUTH]",
		"BEGIN":                               "BEGIN is refused: use db.tx(fn), which commits when fn returns and rolls back when it throws [SQLITE_AUTH]",
		"commit":                              "COMMIT is refused: use db.tx(fn), which commits when fn returns and rolls back when it throws [SQLITE_AUTH]",
		"SAVEPOINT s":                         "SAVEPOINT is refused outside db.tx(fn): it would start a transaction that nothing ends [SQLITE_AUTH]",
		"CREATE TEMP TABLE t (x)":             "CREATE TEMP is refused outside db.tx(fn): what it creates would be gone before the next statement [SQLITE_AUTH]",
		"PRAGMA foreign_keys = OFF":           "PRAGMA foreign_keys with a value is refused: an adapter may read the database's settings and not change them [SQLITE_AUTH]",
		"PRAGMA synchronous":                  "PRAGMA synchronous is refused: an adapter may read the schema and a few settings, and change none [SQLITE_AUTH]",
		"CREATE VIRTUAL TABLE v USING csv(x)": `a virtual table of the module "csv" is refused: it could reach outside the database file [SQLITE_AUTH]`,
	} {
		if _, err := db.Exec(ctx, stmt, nil); err == nil || err.Error() != want {
			t.Errorf("%s:\n got %v\nwant %s", stmt, err, want)
		}
	}
	// A refusal must not stick to the next error.
	if _, err := db.Exec(ctx, "SELEC", nil); err == nil || refusedByGuard(err) {
		t.Errorf("a syntax error is %v", err)
	}
}

// Everything an adapter does today must keep working.
func TestSQLiteOrdinaryStatements(t *testing.T) {
	ctx := context.Background()
	const schema = `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE, team INTEGER REFERENCES teams(id) DEFERRABLE);
		CREATE TABLE teams (id INTEGER PRIMARY KEY, name TEXT); CREATE TABLE log (what TEXT)`
	statements := []string{
		"INSERT INTO teams VALUES (1, 'a')",
		"INSERT INTO users (name, team) VALUES ('ada', 1) RETURNING id",
		"INSERT INTO users (name) VALUES ('ada') ON CONFLICT (name) DO UPDATE SET name = excluded.name || '!'",
		"INSERT OR IGNORE INTO users (name) VALUES ('ada!')",
		"REPLACE INTO teams VALUES (2, 'b')",
		"UPDATE users SET team = 2 FROM teams WHERE teams.id = 2",
		"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5) INSERT INTO log SELECT i FROM n",
		"SELECT name, row_number() OVER (ORDER BY id), json_extract('{\"a\":1}', '$.a'), datetime('now'), group_concat(name) FROM users",
		"CREATE TRIGGER tr AFTER INSERT ON users BEGIN INSERT INTO log VALUES (new.name); END",
		"INSERT INTO users (name) VALUES ('grace'); DELETE FROM users WHERE name = 'grace'",
		"CREATE TABLE extra (x); ALTER TABLE extra ADD COLUMN y; ALTER TABLE extra RENAME COLUMN y TO z; ALTER TABLE extra DROP COLUMN z",
		"ALTER TABLE extra RENAME TO more", "CREATE INDEX i ON more (x)", "REINDEX i", "ANALYZE", "DROP INDEX i", "DROP TABLE more",
		"CREATE VIEW v AS SELECT name FROM users", "SELECT * FROM v", "DROP VIEW v", "DROP TRIGGER tr",
		"CREATE VIRTUAL TABLE pages USING fts5(body)", "INSERT INTO pages VALUES ('hello world')",
		"SELECT * FROM pages WHERE pages MATCH 'hello'", "INSERT INTO pages(pages) VALUES ('optimize')", "DROP TABLE pages",
		"CREATE VIRTUAL TABLE boxes USING rtree(id, a, b)", "INSERT INTO boxes VALUES (1, 2, 3)", "DROP TABLE boxes",
		"PRAGMA table_info(users)", "PRAGMA table_info('users')", "SELECT * FROM pragma_table_info('users')", "PRAGMA foreign_key_list(users)",
		"PRAGMA user_version", "PRAGMA main.user_version", "PRAGMA foreign_keys", "PRAGMA journal_mode", "PRAGMA integrity_check",
		"PRAGMA foreign_key_check", "EXPLAIN QUERY PLAN SELECT * FROM users", "SELECT * FROM sqlite_schema", ";", "-- nothing",
		"SELECT * FROM users WHERE name LIKE '%a%' AND name GLOB '*'",
	}
	inTx := []string{
		"SAVEPOINT s", "ROLLBACK TO s", "RELEASE s",
		"PRAGMA defer_foreign_keys = ON",
		"CREATE TEMP TABLE ids (id)", "INSERT INTO ids VALUES (1)", "CREATE INDEX temp.i ON ids (id)",
		"CREATE TEMP TRIGGER tt AFTER INSERT ON ids BEGIN SELECT 1; END", "SELECT * FROM users JOIN temp.ids USING (id)", "DROP TABLE ids",
	}
	open := map[string]func(t *testing.T) SQL{
		"file": func(t *testing.T) SQL { return openLite(t, file(t, "app.db", schema), nil) },
		"wal": func(t *testing.T) SQL {
			return openLite(t, file(t, "app.db", "PRAGMA journal_mode = WAL; "+schema), nil)
		},
		"memory": func(t *testing.T) SQL {
			db, err := NewMemorySQLite("db")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			if err := db.Script(ctx, schema); err != nil {
				t.Fatal(err)
			}
			return db
		},
	}
	for name, open := range open {
		t.Run(name, func(t *testing.T) {
			db := open(t)
			for _, stmt := range statements {
				if _, err := db.Query(ctx, stmt, nil); err != nil {
					t.Errorf("%s: %v", stmt, err)
				}
			}
		})
		t.Run(name+" in a transaction", func(t *testing.T) {
			db := open(t)
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, stmt := range slices.Concat(statements, inTx) {
				if _, err := tx.Query(ctx, stmt, nil); err != nil {
					t.Errorf("%s: %v", stmt, err)
				}
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if res, err := db.Query(ctx, "SELECT name FROM users", nil); err != nil || len(res.Rows) != 1 || res.Rows[0]["name"] != "ada!" {
				t.Errorf("users after the commit: %v, %v", res, err)
			}
		})
	}
	t.Run("read only", func(t *testing.T) {
		db := openLite(t, file(t, "app.db", schema), func(c *config.Connection) { c.ReadOnly = true })
		if _, err := db.Query(ctx, "SELECT * FROM users", nil); err != nil {
			t.Error(err)
		}
		var se *SQLError
		if _, err := db.Exec(ctx, "INSERT INTO log VALUES ('x')", nil); !errors.As(err, &se) || se.Code != "SQLITE_READONLY" {
			t.Errorf("a write gives %v", err)
		}
	})
}

// The schema file of a test database comes from the adapter's repository. It
// may set up its database as it likes, dump of a virtual table included, but
// it stays in memory too.
func TestMemorySQLiteSchemaFile(t *testing.T) {
	ctx := context.Background()
	db, err := NewMemorySQLite("db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	out := filepath.Join(t.TempDir(), "out")
	for _, stmt := range []string{
		"ATTACH '" + out + "' AS o", "ATTACH 'file:" + out + "?vfs=unix' AS o", "VACUUM INTO '" + out + "'", "VACUUM INTO 'file:" + out + "?vfs=unix'",
		"PRAGMA temp_store_directory = '/'", "PRAGMA hard_heap_limit = 1", "PRAGMA soft_heap_limit = 1",
		"SELECT load_extension('x')", "CREATE VIRTUAL TABLE v USING csv(x)",
	} {
		if err := db.Script(ctx, stmt); err == nil {
			t.Errorf("%q was accepted", stmt)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a file was written")
	}
	// What `.dump` writes.
	if err := db.Script(ctx, `PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
INSERT INTO users VALUES(1,'ada');
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql)VALUES('table','pages','pages',0,'CREATE VIRTUAL TABLE pages USING fts5(body)');
CREATE TABLE IF NOT EXISTS 'pages_data'(id INTEGER PRIMARY KEY, block BLOB);
INSERT INTO pages_data VALUES(1,X'');
INSERT INTO pages_data VALUES(10,X'00000000000000');
CREATE TABLE IF NOT EXISTS 'pages_idx'(segid, term, pgno, PRIMARY KEY(segid, term)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS 'pages_content'(id INTEGER PRIMARY KEY, c0);
CREATE TABLE IF NOT EXISTS 'pages_docsize'(id INTEGER PRIMARY KEY, sz BLOB);
CREATE TABLE IF NOT EXISTS 'pages_config'(k PRIMARY KEY, v) WITHOUT ROWID;
INSERT INTO pages_config VALUES('version',4);
PRAGMA writable_schema=OFF;
COMMIT;`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO pages VALUES ('hello world')", nil); err != nil {
		t.Error(err)
	}
	if res, err := db.Query(ctx, "SELECT * FROM pages WHERE pages MATCH 'hello'", nil); err != nil || len(res.Rows) != 1 {
		t.Errorf("%v, %v", res, err)
	}
	if _, err := db.Exec(ctx, "UPDATE pages_data SET block = x'00'", nil); err == nil {
		t.Error("a script wrote to the tables behind a virtual one")
	}
}
