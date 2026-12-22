package devmode

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
)

// A fixtures file answers as strictly as in `bridgerr test`. Without one the
// answers are made up.
func TestFixturesHaveToAnswerEveryCall(t *testing.T) {
	dir, path := writeReal(t)
	file := filepath.Join(dir, "fixtures.json")
	if err := os.WriteFile(file, []byte(`{ "db": { "query": [ { "match": "FROM users", "rows": [ { "id": 1 } ] } ] } }`), 0o600); err != nil {
		t.Fatal(err)
	}
	query := func(fixtures, sql string) (int, error) {
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		p := &playground{Options: Options{Config: path, Mock: true, Fixtures: fixtures, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}}
		reg, err := p.connections(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		c, ok := reg.Get(cfg.Services.Get("app").Connections[0].Connection)
		if !ok {
			t.Fatal("the service's connection is missing")
		}
		res, err := c.(connector.SQL).Query(context.Background(), sql, nil)
		if err != nil {
			return 0, err
		}
		return len(res.Rows), nil
	}
	if n, err := query(file, "SELECT id FROM users"); err != nil || n != 1 {
		t.Errorf("a covered call: %d rows, %v", n, err)
	}
	var ue *connector.UnmatchedError
	if _, err := query(file, "SELECT id FROM people"); !errors.As(err, &ue) {
		t.Errorf("a call the file does not cover: %v", err)
	}
	if n, err := query("", "SELECT id FROM people"); err != nil || n != 0 {
		t.Errorf("without a file: %d rows, %v", n, err)
	}
}

// The scenario beside a script is the one description of the app.
func TestMocksComeFromTheScenarios(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"notes", "wiki", "blog", "chat"} {
		write("scripts/"+name+".js", "export function register() { return { externalId: 1 }; }")
	}
	write("config.yaml", `
connections:
  notes_db: { type: sqlite, path: notes.db }
  wiki_db: { type: postgres, dsn: { file: nope } }
  chat_api: { type: http, base_url: "http://chat.invalid" }
services:
  notes: { script: notes.js, on_revoke: ignore, connections: { db: notes_db, spare: notes_db } }
  wiki: { script: wiki.js, on_revoke: ignore, connections: { db: wiki_db } }
  blog: { script: blog.js, on_revoke: ignore, connections: { main: wiki_db } }
  chat: { script: chat.js, on_revoke: ignore, connections: { api: chat_api } }
`)
	write("scripts/notes.sql", "CREATE TABLE users (id INTEGER PRIMARY KEY);")
	write("scripts/notes.test.yaml", `
script: notes.js
connections: { db: { schema: notes.sql, seed: INSERT INTO users VALUES (4) } }
steps: [register]`)
	write("scripts/wiki.test.yaml", `
script: wiki.js
fixtures: { db: { query: [{ match: FROM users, rows: [{ id: 1 }] }] } }
steps: [{ run: register, fixtures: { db: { query: [{ match: FROM secrets }] } } }]`)
	write("scripts/blog.test.yml", `
script: blog.js
fixtures: { main: { query: [{ match: FROM posts, rows: [{}, {}] }] } }
steps: [register]`)

	open := func() (*playground, *connector.Registry, error) {
		cfg, err := config.Load(filepath.Join(dir, "config.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		p := &playground{Options: Options{Config: cfg.Path, Mock: true, Listen: "127.0.0.1:0", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}}
		p.idp = &idp{issuer: "http://127.0.0.1/dev/idp", clientID: "dev"}
		p.base = "http://127.0.0.1"
		p.override(cfg)
		reg, err := p.connections(t.Context(), cfg)
		if err == nil {
			t.Cleanup(reg.Close)
		}
		return p, reg, err
	}
	p, reg, err := open()
	if err != nil {
		t.Fatal(err)
	}
	query := func(conn, sql string) (int, error) {
		c, _ := reg.Get(conn)
		res, err := c.(connector.SQL).Query(t.Context(), sql, nil)
		if err != nil {
			return 0, err
		}
		return len(res.Rows), nil
	}
	for sql, conn := range map[string]string{
		"SELECT id FROM users WHERE id = 4": "notes_db", "SELECT id FROM users": "wiki_db",
	} {
		if n, err := query(conn, sql); err != nil || n != 1 {
			t.Errorf("%s: %q found %d rows, %v", conn, sql, n, err)
		}
	}
	// Two services share this one, so both descriptions count.
	if n, err := query("wiki_db", "SELECT 1 FROM posts"); err != nil || n != 2 {
		t.Errorf("the second service of a shared connection: %d rows, %v", n, err)
	}
	// Answers of single steps are exceptions, not the app.
	var ue *connector.UnmatchedError
	if _, err := query("wiki_db", "SELECT 1 FROM secrets"); !errors.As(err, &ue) {
		t.Errorf("a call the scenario does not cover: %v", err)
	}
	chat, _ := reg.Get("chat_api")
	if res, err := chat.(connector.HTTP).Do(t.Context(), connector.HTTPRequest{Method: "GET", Path: "/x"}); err != nil || res.Status != 200 {
		t.Errorf("without a scenario: %+v, %v", res, err)
	}
	var said []string
	for _, m := range p.mocks {
		said = append(said, m.conn+": "+m.what)
	}
	for i, want := range []string{
		"chat_api: made-up answers: no scenario beside the script describes it",
		"notes_db: a database in memory, from scripts/notes.test.yaml",
		"wiki_db: the answers in scripts/wiki.test.yaml and scripts/blog.test.yml, the same for everybody, so one account at a time",
	} {
		if len(said) != 3 || said[i] != want {
			t.Errorf("stand-ins: %q, want %q", said, want)
		}
	}

	write("scripts/notes.sql", "CREATE TABLE users (id);\nCREATE TABEL x;")
	if _, _, err := open(); err == nil || !strings.Contains(err.Error(), "notes.test.yaml: connections.db.schema: notes.sql line 2") {
		t.Errorf("a schema that does not run: %v", err)
	}
	write("scripts/notes.test.yaml", "script: notes.js\nstep: [register]")
	if _, _, err := open(); err == nil || !strings.Contains(err.Error(), `notes.test.yaml: line 2: unknown key "step"`) {
		t.Errorf("a scenario that does not load: %v", err)
	}
}
