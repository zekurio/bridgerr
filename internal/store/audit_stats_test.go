package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func addAudit(t *testing.T, s *Store, e AuditEntry) {
	t.Helper()
	if _, err := s.AddAudit(context.Background(), &e); err != nil {
		t.Fatal(err)
	}
}

func TestAccountHistoryShowsOnlyAccountEvents(t *testing.T) {
	s := open(t)
	for _, e := range []AuditEntry{
		{ActorType: "user", Event: "register", Outcome: "ok"},
		{ActorType: "admin", Event: "find", Outcome: "ok"},        // an admin looking around
		{ActorType: "system", Event: "options", Outcome: "error"}, // adapter internals
		{ActorType: "scim", Event: "update", Outcome: "skipped"},  // nothing happened
		{ActorType: "user", Event: "action:reset", Outcome: "error"},
		{ActorType: "admin", Event: "brand.new", Outcome: "ok"},
	} {
		e.UserSub, e.ServiceID = "u1", "demo"
		addAudit(t, s, e)
	}
	addAudit(t, s, AuditEntry{UserSub: "u2", ServiceID: "demo", ActorType: "user", Event: "register", Outcome: "ok"})
	addAudit(t, s, AuditEntry{UserSub: "u1", ServiceID: "wiki", ActorType: "user", Event: "register", Outcome: "ok"})

	got, err := s.AccountHistory(context.Background(), "u1", "demo", 20)
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	for _, e := range got {
		events = append(events, e.Event+"="+e.Outcome)
	}
	if want := "action:reset=error register=ok"; strings.Join(events, " ") != want {
		t.Fatalf("history: %v, want %s", events, want)
	}
	if one, _ := s.AccountHistory(context.Background(), "u1", "demo", 1); len(one) != 1 || one[0].Event != "action:reset" {
		t.Fatalf("limit 1: %+v", one)
	}
}

func TestServiceHookStats(t *testing.T) {
	s := open(t)
	now := time.Now()
	since := now.Add(-7 * 24 * time.Hour)
	if st, err := s.ServiceHookStats(context.Background(), "demo", since); err != nil || st.Runs != 0 || st.P50MS != nil {
		t.Fatalf("no runs: %+v %v", st, err)
	}
	for i, ms := range []int64{40, 10, 30, 20, 900} {
		outcome := "ok"
		if i == 4 {
			outcome = "error"
		}
		addAudit(t, s, AuditEntry{ServiceID: "demo", Event: "update", Outcome: outcome, DurationMS: ms})
	}
	addAudit(t, s, AuditEntry{ServiceID: "demo", Event: "unlink", Outcome: "ok"}) // no hook ran
	addAudit(t, s, AuditEntry{ServiceID: "wiki", Event: "update", Outcome: "ok", DurationMS: 5})
	addAudit(t, s, AuditEntry{ServiceID: "demo", Event: "update", Outcome: "error", DurationMS: 5, TS: since.Add(-time.Minute)})

	st, err := s.ServiceHookStats(context.Background(), "demo", since)
	if err != nil || st.Runs != 5 || st.Errors != 1 || st.P50MS == nil || *st.P50MS != 30 {
		t.Fatalf("stats: %+v %v", st, err)
	}
}

// The audit log is the one table that grows without limit. Every query on it
// that a page load or the sweep makes must be able to use an index.
func TestAuditQueriesUseAnIndex(t *testing.T) {
	s := open(t)
	for name, c := range map[string]struct {
		query string
		args  []any
	}{
		"history": {`SELECT ts FROM audit_log WHERE user_sub = ? AND service_id = ? AND outcome IN ('ok','error') AND ` + accountEvents + ` ORDER BY id DESC LIMIT 20`, []any{"u", "s"}},
		"stats":   {`SELECT COUNT(*) FROM audit_log WHERE service_id = ? AND ts >= ? AND duration_ms > 0`, []any{"s", "2026"}},
		"prune":   {`DELETE FROM audit_log WHERE ts < ?`, []any{"2026"}},
		"user":    {`SELECT ts FROM audit_log WHERE user_sub = ? ORDER BY id DESC LIMIT 50`, []any{"u"}},
	} {
		rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+c.query, c.args...)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var a, b, n int
			var detail string
			if err := rows.Scan(&a, &b, &n, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		p := fmt.Sprint(plan)
		if !strings.Contains(p, "USING") || strings.Contains(p, "TEMP B-TREE") {
			t.Errorf("%s: %s", name, p)
		}
	}
}
