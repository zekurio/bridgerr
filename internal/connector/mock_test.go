package connector

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixturesJSON = `{
  "db": {
    "query": [
      { "match": "FROM users", "rows": [], "times": 1 },
      { "match": "from USERS", "rows": [ { "email": "ada" } ] }
    ],
    "exec": [
      { "match": "^INSERT", "error": "duplicate key", "code": "23505", "constraint": "users_pkey", "times": 2 },
      { "match": "^DELETE", "rowsAffected": 3 }
    ]
  },
  "api": { "request": [
    { "method": "GET", "path": "/users/\\d+", "status": 404, "times": 1 },
    { "path": "/users/\\d+", "json": { "id": 7 } }
  ] }
}`

func loadFixtures(t *testing.T, name, content string) (Fixtures, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadFixtures(path)
}

func TestMockFixtures(t *testing.T) {
	fx, err := loadFixtures(t, "fixtures.json", fixturesJSON)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rec := &Recorder{}
	db := NewMockSQL("db", "postgres", fx["db"], rec)

	// The first lookup finds nothing, the second one finds the row.
	for i, want := range []int{0, 1, 1} {
		res, err := db.Query(ctx, "SELECT email\n  FROM users WHERE email = $1", []any{"ada"})
		if err != nil || len(res.Rows) != want {
			t.Fatalf("query %d: %d rows, %v; want %d", i, len(res.Rows), err, want)
		}
	}
	// Two failures, then the default answer.
	for i := 0; i < 2; i++ {
		_, err := db.Exec(ctx, "INSERT INTO users VALUES ($1)", []any{"ada"})
		se, ok := err.(*SQLError)
		if !ok || se.Code != "23505" || se.Constraint != "users_pkey" {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	if res, err := db.Exec(ctx, "INSERT INTO users VALUES ($1)", []any{"ada"}); err != nil || res.RowsAffected != 1 {
		t.Fatalf("third insert: %+v, %v", res, err)
	}
	tx, _ := db.Begin(ctx)
	if res, err := tx.Exec(ctx, "DELETE FROM users", nil); err != nil || res.RowsAffected != 3 {
		t.Fatalf("delete: %+v, %v", res, err)
	}
	_ = tx.Commit(ctx)

	api := NewMockHTTP("api", fx["api"], rec)
	for i, want := range []int{404, 200} {
		resp, err := api.Do(ctx, HTTPRequest{Method: "GET", Path: "/users/7?x=1"})
		if err != nil || resp.Status != want {
			t.Fatalf("request %d: %+v, %v; want %d", i, resp, err, want)
		}
	}
	if resp, _ := api.Do(ctx, HTTPRequest{Method: "POST", Path: "/other"}); resp.Status != 200 || string(resp.Body) != "{}" {
		t.Fatalf("unmatched request: %+v", resp)
	}

	calls := rec.Calls()
	if len(calls) != 3+3+1+1+1+3 {
		t.Fatalf("recorded %d calls: %+v", len(calls), calls)
	}
	if calls[0].SQL != "SELECT email FROM users WHERE email = $1" || !calls[7].InTx {
		t.Errorf("recorded calls: %+v / %+v", calls[0], calls[7])
	}
	// Each call says what it was answered, and whether a fixture said so.
	if *calls[0].Rows != 0 || *calls[1].Rows != 1 || calls[3].Error == "" || *calls[7].RowsAffected != 3 || calls[9].Status != 404 {
		t.Errorf("recorded answers: %+v", calls)
	}
	if calls[1].Default || !calls[5].Default || !calls[11].Default {
		t.Errorf("default answers are not marked: %+v", calls)
	}
}

func TestStrictFixtures(t *testing.T) {
	fx, err := loadFixtures(t, "fixtures.json", fixturesJSON)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rec := &Recorder{}
	strict := func(name string) *ConnFixtures {
		f := fx[name].Join(nil)
		f.Strict = true
		return f
	}
	db, api := NewMockSQL("db", "postgres", strict("db"), rec), NewMockHTTP("api", strict("api"), rec)

	_, _ = db.Query(ctx, "SELECT 1 FROM users", nil) // uses up the first fixture
	for name, tc := range map[string]struct {
		call func() error
		want []string
	}{
		"query":   {func() error { _, err := db.Query(ctx, "SELECT * FROM playlists", nil); return err }, []string{"query on db", "FROM playlists", "FROM users | from USERS"}},
		"exec":    {func() error { _, err := db.Exec(ctx, "UPDATE users", nil); return err }, []string{"exec on db", "UPDATE users", "^INSERT | ^DELETE"}},
		"request": {func() error { _, err := api.Do(ctx, HTTPRequest{Method: "post", Path: "/users"}); return err }, []string{"request on api", "POST /users", `GET /users/\d+ | * /users/\d+`}},
	} {
		err := tc.call()
		var ue *UnmatchedError
		if !errors.As(err, &ue) {
			t.Errorf("%s: %v, want an UnmatchedError", name, err)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q does not mention %q", name, err, want)
			}
		}
		calls := rec.Calls()
		if last := calls[len(calls)-1]; !last.Unmatched || len(last.Tried) != 2 {
			t.Errorf("%s: recorded as %+v", name, last)
		}
	}
	// A pattern that would match but is used up says so.
	fx["db"].Exec[0].Times = 1
	_, _ = db.Exec(ctx, "INSERT INTO users", nil)
	if _, err := db.Exec(ctx, "INSERT INTO users", nil); err == nil || !strings.Contains(err.Error(), "^INSERT (used up: times 1)") {
		t.Errorf("a used-up fixture is reported as %v", err)
	}
	if got := strings.Join(fx["db"].Unused(), ","); got != "query from USERS,exec ^DELETE" {
		t.Errorf("unused fixtures: %s", got)
	}
}

func TestFixtureFiles(t *testing.T) {
	if fx, err := loadFixtures(t, "f.yaml", "db: { exec: [{ match: ^INSERT, rowsAffected: 2 }] }"); err != nil || *fx["db"].Exec[0].RowsAffected != 2 {
		t.Errorf("YAML fixtures: %+v, %v", fx, err)
	}
	for name, content := range map[string]string{
		"unknown.json": `{"db":{"query":[{"match":"x","tymes":1}]}}`,
		"unknown.yaml": `db: { query: [{ match: x, tymes: 1 }] }`,
		"regexp.json":  `{"db":{"query":[{"match":"("}]}}`,
		"times.json":   `{"api":{"request":[{"path":"/","times":-1}]}}`,
		"null.json":    `{"db":{"query":[null]}}`,
	} {
		if _, err := loadFixtures(t, name, content); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestMemorySQLite(t *testing.T) {
	ctx := context.Background()
	open := func() *MemorySQLite {
		db, err := NewMemorySQLite("db")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if err := db.Script(ctx, `CREATE TABLE a (id INTEGER PRIMARY KEY); CREATE TABLE b (a INTEGER REFERENCES a(id));`); err != nil {
			t.Fatal(err)
		}
		return db
	}
	first, second := open(), open()
	rec := &Recorder{}
	db := Record("db", first, rec).(SQL)

	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO a VALUES (?)", []any{json.Number("1")}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO a VALUES (2)", nil); err != nil {
		t.Fatal(err)
	}
	res, err := db.Query(ctx, "SELECT id FROM a", nil)
	if err != nil || len(res.Rows) != 1 || res.Rows[0]["id"] != int64(2) {
		t.Fatalf("after a rollback and an insert: %+v, %v", res, err)
	}
	// Constraints hold as in a database file, foreign keys included.
	_, err = db.Exec(ctx, "INSERT INTO b VALUES (99)", nil)
	var se *SQLError
	if !errors.As(err, &se) || se.Code != "SQLITE_CONSTRAINT_FOREIGNKEY" {
		t.Errorf("a dangling reference: %v", err)
	}
	if res, err := second.Query(ctx, "SELECT id FROM a", nil); err != nil || len(res.Rows) != 0 {
		t.Errorf("the databases share their rows: %+v, %v", res, err)
	}

	var ops []string
	for _, c := range rec.Calls() {
		ops = append(ops, c.Op)
	}
	if got := strings.Join(ops, " "); got != "begin exec rollback exec query exec" {
		t.Errorf("recorded %s", got)
	}
	if c := rec.Calls()[1]; !c.InTx || *c.RowsAffected != 1 {
		t.Errorf("the insert was recorded as %+v", c)
	}
}

// What `.schema` and `.dump` print has to run as it is, and a mistake in it
// has to be findable.
func TestSchemaScripts(t *testing.T) {
	ctx := context.Background()
	run := func(script string) (*MemorySQLite, error) {
		db, err := NewMemorySQLite("db")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db, db.Script(ctx, script)
	}
	db, err := run(`
/* a dump; with a semicolon */
BEGIN TRANSACTION;
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT DEFAULT 'it''s; fine');
CREATE TABLE sqlite_sequence(name,seq);
CREATE TABLE IF NOT EXISTS "sqlite_stat1"(tbl,idx,stat);
CREATE TABLE log ("who; when" TEXT, n INTEGER); -- one; two
CREATE TRIGGER trail AFTER INSERT ON users BEGIN
  INSERT INTO log VALUES (NEW.name, CASE WHEN NEW.id > 1 THEN 2 ELSE 1 END);
  UPDATE log SET n = n * 10;
END;
CREATE VIRTUAL TABLE pages USING fts5(body)
/* pages(body) */;
CREATE TABLE IF NOT EXISTS 'pages_data'(id INTEGER PRIMARY KEY, block BLOB);
INSERT INTO users DEFAULT VALUES;
COMMIT;
-- the end`)
	if err != nil {
		t.Fatal(err)
	}
	res, err := db.Query(ctx, `SELECT "who; when" AS who, n FROM log`, nil)
	if err != nil || len(res.Rows) != 1 || res.Rows[0]["who"] != "it's; fine" || res.Rows[0]["n"] != int64(10) {
		t.Errorf("after the script: %+v, %v", res, err)
	}

	for script, line := range map[string]int{
		"CREATE TABLE a (x);\n\n-- two\nCREATE TABLE b (\n  y,,\n);\nCREATE TABLE c (z);": 4,
		"CREATE TABLE a (x);\nINSERT INTO nope VALUES (1)":                                2,
	} {
		var se *ScriptError
		if _, err := run(script); !errors.As(err, &se) || se.Line != line {
			t.Errorf("want line %d, got %+v (%v) for\n%s", line, se, err, script)
		}
	}
}
