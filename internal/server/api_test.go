package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/store"
)

func TestHelloTellsStrangersOnlyTheProviderName(t *testing.T) {
	f := newFixture(t)
	r := f.browser().get("/api/v1/hello")
	if r.status != 200 || strings.TrimSpace(string(r.raw)) != `{"idp_name":"Test IdP"}` {
		t.Fatalf("hello: %d %s", r.status, r.raw)
	}
	if r.header.Get("Cache-Control") != "no-store" {
		t.Fatal("hello may be cached")
	}
}

func TestHistory(t *testing.T) {
	f := newFixture(t)
	f.browser().want(f.browser().get("/api/v1/services/demo/history"), 401)

	root, ada, eve := f.browser(), f.browser(), f.browser()
	root.login(claimsOf("root-sub", "secretadmin", "admins"))
	ada.login(claimsOf("ada-sub", "ada", "users"))
	eve.login(claimsOf("eve-sub", "eve", "staff"))

	if r := ada.want(ada.get("/api/v1/services/demo/history"), 200); r.get("entries") == nil || len(r.list("entries")) != 0 {
		t.Fatalf("history before anything happened: %s", r.raw)
	}
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 200)
	root.want(root.post("/api/v1/admin/links/ada-sub/demo/suspend", nil), 200)
	root.want(root.post("/api/v1/admin/links/ada-sub/demo/resume", nil), 200)
	f.srv.Engine.Audit(t.Context(), engine.SCIM, "ada-sub", "demo", "update", "error", "duplicate key in db.internal", 5*time.Millisecond, nil)

	h := ada.want(ada.get("/api/v1/services/demo/history"), 200)
	var got []string
	for _, e := range h.list("entries") {
		m := e.(map[string]any)
		if len(m) != 4 || m["ts"] == "" {
			t.Fatalf("history entry has other fields: %v", m)
		}
		got = append(got, fmt.Sprintf("%v/%v/%v", m["event"], m["outcome"], m["by"]))
	}
	if want := "update/error/identity resume/ok/admin suspend/ok/admin register/ok/you"; strings.Join(got, " ") != want {
		t.Fatalf("history: %v\nwant %s", got, want)
	}
	for _, private := range []string{"secretadmin", "db.internal", "created account", "message", "logs"} {
		if strings.Contains(string(h.raw), private) {
			t.Fatalf("history leaks %q: %s", private, h.raw)
		}
	}
	if r := ada.want(ada.get("/api/v1/services/demo/history?limit=1"), 200); len(r.list("entries")) != 1 {
		t.Fatalf("limit: %s", r.raw)
	}
	ada.want(ada.get("/api/v1/services/demo/history?limit=0"), 400)
	ada.want(ada.get("/api/v1/services/demo/history?limit=999999"), 200)

	// eve may not use demo, so it looks like any service that does not exist.
	hidden := eve.want(eve.get("/api/v1/services/demo/history"), 404)
	if unknown := eve.want(eve.get("/api/v1/services/nope/history"), 404); string(unknown.raw) != string(hidden.raw) {
		t.Fatalf("a hidden service is told apart from a missing one: %s / %s", hidden.raw, unknown.raw)
	}
}

func TestCandidateRoute(t *testing.T) {
	f := newFixture(t)
	root, ada := f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	ada.login(claimsOf("ada-sub", "ada", "users"))
	f.browser().login(claimsOf("boom-sub", "boom", "users"))
	if _, err := f.app.Exec(`INSERT INTO accounts (name, email, password) VALUES ('ada_old', 'ada@example.com', 'keep')`); err != nil {
		t.Fatal(err)
	}
	const route = "/api/v1/admin/links/ada-sub/demo/candidate"
	ada.want(ada.get(route), 403)
	r := root.want(root.get(route), 200)
	if want := `{"supported":true,"candidate":{"external_id":"ada_old","state":null,"info":[{"label":"Username","value":"ada_old"}]},"taken_by":null}`; strings.TrimSpace(string(r.raw)) != want {
		t.Fatalf("candidate: %s\nwant %s", r.raw, want)
	}
	if r := root.want(root.get("/api/v1/admin/links/root-sub/demo/candidate"), 200); r.get("supported") != true || r.get("candidate") != nil {
		t.Fatalf("no match: %s", r.raw)
	}
	boom := root.want(root.get("/api/v1/admin/links/boom-sub/demo/candidate"), 422)
	if boom.get("error", "audit_id") == nil || !strings.Contains(fmt.Sprint(boom.get("error", "message")), "no such column") {
		t.Fatalf("find threw: %s", boom.raw)
	}
	root.want(root.post("/api/v1/admin/links/ada-sub/demo/adopt", map[string]any{"external_id": "ada_old"}), 200)
	root.want(root.get(route), 409)

	// Somebody with the same address is told whose account it is.
	twin := claimsOf("twin-sub", "twin", "users")
	twin["email"] = "ada@example.com"
	f.browser().login(twin)
	if r := root.want(root.get("/api/v1/admin/links/twin-sub/demo/candidate"), 200); r.get("taken_by", "sub") != "ada-sub" || r.get("taken_by", "username") != "ada" {
		t.Fatalf("taken account: %s", r.raw)
	}
}

func TestOverviewAndServiceStats(t *testing.T) {
	f := newFixture(t)
	root, ada := f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	ada.login(claimsOf("ada-sub", "ada", "users"))

	ov := root.want(root.get("/api/v1/admin/overview"), 200)
	if v, ok := ov.body["last_sweep_at"]; !ok || v != nil {
		t.Fatalf("last_sweep_at before a sweep: %s", ov.raw)
	}
	if v, ok := ov.body["next_sweep_at"]; !ok || v != nil {
		t.Fatalf("next_sweep_at while nothing is scheduled: %s", ov.raw)
	}
	f.srv.Sweep(t.Context())
	due := time.Now().Add(time.Hour)
	f.srv.nextSweep.Store(&due)
	ov = root.want(root.get("/api/v1/admin/overview"), 200)
	for _, key := range []string{"last_sweep_at", "next_sweep_at"} {
		if _, err := time.Parse(time.RFC3339, fmt.Sprint(ov.get(key))); err != nil {
			t.Fatalf("%s: %s", key, ov.raw)
		}
	}

	stats := func() (demo, wiki map[string]any) {
		r := root.want(root.get("/api/v1/admin/services"), 200)
		return r.get("services", 0).(map[string]any), r.get("services", 1).(map[string]any)
	}
	demo, _ := stats()
	if got := fmt.Sprint(demo["hook_stats"]); demo["has_find"] != true || got != "map[errors:0 p50_ms:<nil> runs:0]" {
		t.Fatalf("before any run: has_find %v, %s", demo["has_find"], got)
	}
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 200)
	if _, err := f.app.Exec(`DELETE FROM accounts`); err != nil {
		t.Fatal(err)
	}
	ada.want(ada.post("/api/v1/services/demo/sync", nil), 422)
	demo, wiki := stats()
	hs := demo["hook_stats"].(map[string]any)
	if hs["runs"] != 2.0 || hs["errors"] != 1.0 || hs["p50_ms"].(float64) < 1 {
		t.Fatalf("after two runs: %v", hs)
	}
	if fmt.Sprint(wiki["hook_stats"]) != "map[errors:0 p50_ms:<nil> runs:0]" {
		t.Fatalf("another service's runs were counted: %v", wiki["hook_stats"])
	}
}

func TestServiceThatDidNotLoadIsUnavailable(t *testing.T) {
	f := newFixture(t, func(dir string) {
		for name, body := range map[string]string{
			"scripts/broken.js":      "export function register(ctx) {",
			"services.d/broken.yaml": "name: Broken\nscript: broken.js\naccess: { groups: [users] }\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	})
	ada := f.browser()
	ada.login(claimsOf("ada-sub", "ada", "users"))
	if s := ada.service("demo"); s["available"] != true {
		t.Fatalf("demo: %v", s)
	}
	s := ada.service("broken")
	if s == nil || s["available"] != false || s["status"] != "unlinked" || s["status_message"] != nil {
		t.Fatalf("broken: %v", s)
	}
	if can := s["can"].(map[string]any); can["activate"] != false || can["sync"] != false || can["delete"] != false {
		t.Fatalf("a service without an adapter offers something: %v", can)
	}
}

func TestAdminLinkSaysWhatFailed(t *testing.T) {
	f := newFixture(t)
	root, ada := f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	ada.login(claimsOf("ada-sub", "ada", "users"))
	if _, err := f.app.Exec(`INSERT INTO accounts (name) VALUES ('ada')`); err != nil {
		t.Fatal(err)
	}
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 422)
	kind := func() any { return root.want(root.get("/api/v1/admin/links"), 200).get("links", 0, "error_kind") }
	if kind() != "register" {
		t.Fatalf("after a failed activation: %v", kind())
	}

	// Retry registers again, also with provision: manual.
	if _, err := f.app.Exec(`DELETE FROM accounts`); err != nil {
		t.Fatal(err)
	}
	r := root.want(root.post("/api/v1/admin/links/ada-sub/demo/retry", nil), 200)
	if r.get("link", "status") != "active" || r.get("link", "error_kind") != nil || f.appRow("accounts", "ada") == nil {
		t.Fatalf("retry: %s", r.raw)
	}
	if _, err := f.app.Exec(`DELETE FROM accounts`); err != nil {
		t.Fatal(err)
	}
	ada.want(ada.post("/api/v1/services/demo/sync", nil), 422)
	if kind() != "missing" {
		t.Fatalf("after the account vanished: %v", kind())
	}
}

func TestHeldAccountIsNotOfferedForDeletion(t *testing.T) {
	f := newFixture(t)
	root, ada := f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	ada.login(claimsOf("ada-sub", "ada", "users"))
	can := func() any { return ada.service("demo")["can"].(map[string]any)["delete"] }
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 200)
	if can() != true {
		t.Fatal("the owner may delete an active account")
	}
	root.want(root.post("/api/v1/admin/links/ada-sub/demo/suspend", nil), 200)
	if can() != false {
		t.Fatal("deletion is offered although it is refused")
	}
	ada.want(ada.post("/api/v1/services/demo/delete", nil), 409)
}

func TestAuditEventFilter(t *testing.T) {
	f := newFixture(t)
	root := f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	for _, event := range []string{"update", "scim.user.update", "action:reset", "action:rename", "transaction:x"} {
		f.srv.Engine.Audit(t.Context(), engine.System, "", "demo", event, "ok", "", 0, nil)
	}
	for filter, want := range map[string]string{
		"update": "update", "date": "", "action:*": "action:rename action:reset", "action:reset": "action:reset",
		"scim.*": "scim.user.update", "action:%25": "", "action:_eset": "",
	} {
		var got []string
		for _, e := range root.want(root.get("/api/v1/admin/audit?event="+filter), 200).list("entries") {
			got = append(got, e.(map[string]any)["event"].(string))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("event=%s: %v, want %q", filter, got, want)
		}
	}
}

func TestConnectionsSayWhatUsesThemAndHowTheyAre(t *testing.T) {
	f := newFixture(t)
	root := f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	svcs := root.want(root.get("/api/v1/admin/services"), 200)
	if got := fmt.Sprint(svcs.get("services", 0, "connections")); got != "[map[alias:db connection:appdb]]" {
		t.Fatalf("bindings: %s", got)
	}
	last := func() any {
		return root.want(root.get("/api/v1/admin/connections"), 200).get("connections", 0, "last_check")
	}
	if last() != nil {
		t.Fatalf("before a check: %v", last())
	}
	root.want(root.post("/api/v1/admin/connections/appdb/check", nil), 200)
	m, _ := last().(map[string]any)
	at, err := time.Parse(time.RFC3339, fmt.Sprint(m["checked_at"]))
	if m["ok"] != true || m["error"] != nil || m["latency_ms"] == nil || err != nil || time.Since(at) > time.Minute {
		t.Fatalf("after a check: %v", m)
	}
	if err := f.srv.Store.PutConnectionCheck(t.Context(), "appdb", store.ConnectionCheck{Error: "refused", LatencyMS: 3, At: at}); err != nil {
		t.Fatal(err)
	}
	if m, _ := last().(map[string]any); m["ok"] != false || m["error"] != "refused" || m["latency_ms"] != 3.0 {
		t.Fatalf("after a failed check: %v", m)
	}
}
