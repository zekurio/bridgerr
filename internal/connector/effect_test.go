package connector

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
)

func wantEffect(t *testing.T, what string, want Effect, wantLost string) func(Effect, string) {
	return func(got Effect, lost string) {
		t.Helper()
		if got != want || !strings.Contains(lost, wantLost) || (lost == "") != (want != Unknown) {
			t.Errorf("%s: effect %d %q, want %d %q", what, got, lost, want, wantLost)
		}
	}
}

func TestHTTPEffect(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			time.Sleep(600 * time.Millisecond)
		case "/closed":
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		case "/404":
			w.WriteHeader(404)
		case "/500":
			w.WriteHeader(500)
		case "/503":
			w.WriteHeader(503)
		case "/302":
			w.Header().Set("Location", "/")
			w.WriteHeader(302)
		}
	}))
	t.Cleanup(app.Close)
	short := func(c *config.Connection) { c.Timeout = config.Duration(300 * time.Millisecond) }
	up, down := openTestHTTP(t, app.URL, short), openTestHTTP(t, "http://127.0.0.1:1", short)
	for _, tc := range []struct {
		conn         HTTP
		method, path string
		want         Effect
		lost         string
	}{
		{up, "POST", "/", Changed, ""},
		{up, "DELETE", "/302", Changed, ""},
		{up, "post", "/slow?key=1", Unknown, "POST /slow got no usable answer (request timed out)"},
		{up, "PUT", "/closed", Unknown, "PUT /closed got no usable answer"},
		{up, "PATCH", "/503", Unknown, "PATCH /503 answered 503"},
		{up, "POST", "/404", NoEffect, ""},
		{up, "POST", "/500", NoEffect, ""},
		{up, "GET", "/", NoEffect, ""},
		{up, "GET", "/slow", NoEffect, ""},
		{up, "HEAD", "/503", NoEffect, ""},
		{up, "POST", "/../x", NoEffect, ""},
		{down, "POST", "/", NoEffect, ""},
	} {
		req := HTTPRequest{Method: tc.method, Path: tc.path}
		wantEffect(t, tc.method+" "+tc.path, tc.want, tc.lost)(req.Effect(tc.conn.Do(t.Context(), req)))
	}
}

// Only the script's own request counts, not the login in front of it.
func TestHTTPEffectOfAFailedLogin(t *testing.T) {
	h := openLogin(t, &loginApp{password: "hunter2", slow: 600 * time.Millisecond}, tokenLogin)
	req := HTTPRequest{Method: "POST", Path: "/users"}
	resp, err := h.Do(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "could not log in") {
		t.Fatalf("got %v, %v", resp, err)
	}
	wantEffect(t, "a login that times out", NoEffect, "")(req.Effect(resp, err))
}

func TestStatementsThatOnlyRead(t *testing.T) {
	for sql, want := range map[string]bool{
		"SELECT 1": true,
		"-- a lookup\nselect id FROM users WHERE lower(name) = lower($1) AND id IN (1, 2)":          true,
		"SELECT count(*) FROM users u WHERE EXISTS (SELECT 1 FROM t WHERE coalesce(t.a, '') = u.a)": true,
		"SELECT create_account($1)":                                false,
		`SELECT * FROM app."create account"($1)`:                   false,
		"SELECT app.lower($1)":                                     false,
		"INSERT INTO users VALUES (1) RETURNING id":                false,
		"WITH u AS (INSERT INTO users VALUES (1)) SELECT * FROM u": false,
		"CALL create_account()":                                    false,
		"COMMIT":                                                   false,
	} {
		if got := onlyReads(config.ConnPostgres, sql); got != want {
			t.Errorf("%s: only reads: %v", sql, got)
		}
	}
	if !onlyReads(config.ConnSQLite, "SELECT hex(randomblob(8))") {
		t.Error("a function of SQLite cannot write")
	}
}

// proxy passes what clients say on to the server at sock. When match appears
// in it, the client loses its connection and the server still gets the text.
func proxy(t *testing.T, sock, match string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("unix", sock)
			if err != nil {
				client.Close()
				return
			}
			go func() { _, _ = io.Copy(client, server); client.Close() }()
			go func() {
				defer server.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := client.Read(buf)
					if err != nil {
						time.Sleep(200 * time.Millisecond) // until the server is done
						return
					}
					if bytes.Contains(buf[:n], []byte(match)) {
						client.Close()
					}
					_, _ = server.Write(buf[:n])
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestPostgresEffect(t *testing.T) {
	dsn, admin := pgServer(t)
	admin("CREATE TABLE users (name text PRIMARY KEY)")
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	socket := u.Query().Get("host")
	if !strings.HasPrefix(socket, "/") {
		t.Skip("needs a server on a socket")
	}
	through := func(match string) SQL {
		q := u.Query()
		q.Del("host")
		q.Set("sslmode", "disable")
		via := *u
		via.User, via.Host, via.RawQuery = url.User(q.Get("user")), proxy(t, socket+"/.s.PGSQL.5432", match), q.Encode()
		return openPG(t, via.String(), nil)
	}
	const insert = "INSERT INTO users VALUES ('ada')"
	exec := func(db SQL, sql string) error { _, err := db.Exec(t.Context(), sql, nil); return err }
	effect := func(sql string, err error) (Effect, string) { return StatementEffect(config.ConnPostgres, sql, err) }

	tx := begin(t, through("commit"))
	if _, err := tx.Exec(t.Context(), insert, nil); err != nil {
		t.Fatal(err)
	}
	wantEffect(t, "a lost COMMIT", Unknown, "COMMIT got no usable answer")(effect("COMMIT", tx.Commit(t.Context())))

	db := openPG(t, dsn, func(c *config.Connection) { c.Timeout = config.Duration(300 * time.Millisecond) })
	wantEffect(t, "an INSERT", Changed, "")(effect("INSERT", exec(db, "INSERT INTO users VALUES ('grace')")))
	wantEffect(t, "a refused INSERT", NoEffect, "")(effect("INSERT", exec(db, "INSERT INTO users VALUES ('grace')")))
	wantEffect(t, "a broken INSERT", NoEffect, "")(effect("INSERT", exec(db, "INSERT INTO nowhere VALUES (1)")))
	slow := "INSERT INTO users SELECT 'slow' || pg_sleep(1)::text"
	wantEffect(t, "a slow INSERT", Unknown, "statement timed out")(effect(slow, exec(db, slow)))
	big := "INSERT INTO users SELECT 'u' || i FROM generate_series(1, 10001) i RETURNING name"
	_, err = db.Query(t.Context(), big, nil)
	wantEffect(t, "an INSERT with a huge answer", Unknown, "result too large")(effect(big, err))
	if got := admin("SELECT count(*) FROM users WHERE name LIKE 'u%'"); got[0] != "10001" {
		t.Errorf("the server kept %s rows", got)
	}

	tx = begin(t, db)
	if _, err := tx.Exec(t.Context(), "SELECT nowhere()", nil); err == nil {
		t.Fatal("a function nobody has")
	}
	wantEffect(t, "COMMIT after an error", NoEffect, "")(effect("COMMIT", tx.Commit(t.Context())))
	wantEffect(t, "a server that is gone", NoEffect, "")(effect(insert, exec(openPG(t, "postgres://app@127.0.0.1:1/x", nil), insert)))
}

func TestSQLiteEffect(t *testing.T) {
	path := file(t, "app.db", "CREATE TABLE users (name TEXT PRIMARY KEY)")
	db := openLite(t, path, func(c *config.Connection) { c.Timeout = config.Duration(300 * time.Millisecond) })
	effect := func(sql string) (Effect, string) {
		_, err := db.Exec(context.Background(), sql, nil)
		return StatementEffect(config.ConnSQLite, sql, err)
	}
	wantEffect(t, "an INSERT", Changed, "")(effect("INSERT INTO users VALUES ('ada')"))
	wantEffect(t, "a refused INSERT", NoEffect, "")(effect("INSERT INTO users VALUES ('ada')"))
	wantEffect(t, "one parameter too few", NoEffect, "")(effect("INSERT INTO users VALUES (?)"))
	wantEffect(t, "a statement the guard refuses", NoEffect, "")(effect("ATTACH 'x' AS y"))

	// The hook goes on without this one, and nobody hears how it ends.
	const slow = `INSERT INTO users SELECT instr(replace(hex(zeroblob(262144)), '0', 'a'), replace(hex(zeroblob(131072)), '0', 'a') || 'b')`
	wantEffect(t, "an INSERT without an end", Unknown, "INSERT INTO users SELECT instr(")(effect(slow))

	// SQLite stops this one, and takes back what it did.
	app := asApp(t, path)
	before := count(t, app, "SELECT count(*) FROM users")
	loop := `INSERT INTO users WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT 'n' || i FROM n`
	wantEffect(t, "an endless INSERT", NoEffect, "")(effect(loop))
	if n := count(t, app, "SELECT count(*) FROM users"); n > before+1 {
		t.Errorf("%d rows stayed", n-before)
	}

	big := `INSERT INTO users WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10001) SELECT 'u' || i FROM n RETURNING name`
	roomy := openLite(t, path, nil)
	_, err := roomy.Query(context.Background(), big, nil)
	if err == nil {
		t.Fatal("10001 rows are too many")
	}
	wantEffect(t, "an INSERT with a huge answer", NoEffect, "")(StatementEffect(config.ConnSQLite, big, err))
	if n := count(t, app, "SELECT count(*) FROM users WHERE name LIKE 'u%'"); n != 0 {
		t.Errorf("SQLite kept %d rows", n)
	}
}
