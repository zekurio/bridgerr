package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/connector"
)

func TestColourOnlyOnATerminal(t *testing.T) {
	for name, tc := range map[string]struct {
		tty  bool
		env  map[string]string
		want bool
	}{
		"a terminal":        {true, nil, true},
		"a pipe":            {false, nil, false},
		"NO_COLOR":          {true, map[string]string{"NO_COLOR": "1"}, false},
		"an empty NO_COLOR": {true, map[string]string{"NO_COLOR": ""}, true},
		"a dumb terminal":   {true, map[string]string{"TERM": "dumb"}, false},
	} {
		if got := wantColor(tc.tty, func(k string) string { return tc.env[k] }); got != tc.want {
			t.Errorf("%s: colour %v, want %v", name, got, tc.want)
		}
	}
	var b bytes.Buffer
	p := &printer{w: &b, color: true}
	p.printf("%s", p.red("no"))
	if b.String() != "\x1b[31mno\x1b[0m" {
		t.Errorf("coloured text: %q", b.String())
	}
}

// The fixture suggested for an unanswered call answers it when pasted.
func TestSuggestedFixtureMatches(t *testing.T) {
	long := "UPDATE users SET a = 1, b = 2, c = 3, d = 4, e = 5, f = 6, g = 7, h = 8 WHERE id = $1"
	for _, c := range []connector.MockCall{
		{Conn: "db", Op: "query", SQL: "SELECT * FROM users WHERE id = $1"},
		{Conn: "db", Op: "query", SQL: "SELECT count(*)::int AS n FROM playlists"},
		{Conn: "db", Op: "exec", SQL: "INSERT INTO users (a, b) VALUES ($1, $2)"},
		{Conn: "db", Op: "exec", SQL: long},
		{Conn: "api", Op: "request", Method: "GET", Path: "/users/a.b?full=1"},
	} {
		for _, asYAML := range []bool{true, false} {
			text := suggestFixture(c, asYAML)
			name := "f.json"
			if asYAML {
				name = "f.yaml"
			} else if !json.Valid([]byte(text)) {
				t.Errorf("not JSON: %s", text)
			}
			path := t.TempDir() + "/" + name
			writeFile(t, path, text)
			fx, err := connector.LoadFixtures(path)
			if err != nil {
				t.Errorf("%s: %v\n%s", c.Text(), err, text)
				continue
			}
			f := fx[c.Conn].Join(nil)
			f.Strict = true
			ctx, rec := t.Context(), &connector.Recorder{}
			switch c.Op {
			case "query":
				_, err = connector.NewMockSQL("db", "postgres", f, rec).Query(ctx, c.SQL, nil)
			case "exec":
				_, err = connector.NewMockSQL("db", "postgres", f, rec).Exec(ctx, c.SQL, nil)
			default:
				_, err = connector.NewMockHTTP("api", f, rec).Do(ctx, connector.HTTPRequest{Method: c.Method, Path: c.Path})
			}
			if err != nil {
				t.Errorf("the suggestion does not answer %s: %v\n%s", c.Text(), err, text)
			}
		}
	}
}

func TestBlockKeepsEmptyLinesEmpty(t *testing.T) {
	var b strings.Builder
	(&printer{w: &b}).block("  ", "a\n\nb\n")
	if b.String() != "  a\n\n  b\n" {
		t.Errorf("%q", b.String())
	}
}
