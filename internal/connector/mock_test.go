package connector

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestMockFixtures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixtures.json")
	if err := os.WriteFile(path, []byte(`{
	  "db": {
	    "query": [
	      { "match": "FROM users", "rows": [], "times": 1 },
	      { "match": "from USERS", "rows": [ { "email": "ada" } ] }
	    ],
	    "exec": [
	      { "match": "^INSERT", "error": "duplicate key", "code": "23505", "times": 2 },
	      { "match": "^DELETE", "rowsAffected": 3 }
	    ]
	  },
	  "api": { "request": [
	    { "method": "GET", "path": "/users/\\d+", "status": 404, "times": 1 },
	    { "path": "/users/\\d+", "json": { "id": 7 } }
	  ] }
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fx, err := LoadFixtures(path)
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
		if !ok || se.Code != "23505" {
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

	if err := os.WriteFile(path, []byte(`{"db":{"query":[{"match":"x","tymes":1}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFixtures(path); err == nil {
		t.Error("an unknown fixture key was accepted")
	}
}
