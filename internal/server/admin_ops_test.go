package server

import (
	"strings"
	"testing"
)

func TestAdminRetryTellsWhoGetsTheSecret(t *testing.T) {
	f := newFixture(t)
	root, ada := f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	ada.login(claimsOf("ada-sub", "ada", "users"))
	if _, err := f.app.Exec(`INSERT INTO accounts (name) VALUES ('ada')`); err != nil {
		t.Fatal(err)
	}
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 422)
	if _, err := f.app.Exec(`DELETE FROM accounts`); err != nil {
		t.Fatal(err)
	}
	r := root.want(root.post("/api/v1/admin/links/ada-sub/demo/retry", nil), 200)
	msg, _ := r.get("message").(string)
	if !strings.Contains(msg, "The owner will see") || r.get("link", "status") != "active" {
		t.Fatalf("retry: %s", r.raw)
	}
	mine := root.want(root.post("/api/v1/pending-secrets", nil), 200)
	if len(mine.list("items")) != 0 {
		t.Fatalf("the admin got the owner's secret: %s", mine.raw)
	}
	got := ada.want(ada.post("/api/v1/pending-secrets", nil), 200)
	value, _ := got.get("items", 0, "secrets", 0, "value").(string)
	if value == "" || got.get("items", 0, "service_id") != "demo" {
		t.Fatalf("the owner sees %s", got.raw)
	}
	if strings.Contains(string(r.raw), value) {
		t.Fatal("the admin's response holds the password")
	}
	// Nothing to hand over, nothing to say.
	if r := root.want(root.post("/api/v1/admin/links/ada-sub/demo/retry", nil), 200); r.get("message") != nil {
		t.Fatalf("second retry: %s", r.raw)
	}
}

func TestHoldWithoutAnAccount(t *testing.T) {
	f := newFixture(t)
	root, ada := f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	ada.login(claimsOf("ada-sub", "ada", "users"))
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 200)
	root.want(root.post("/api/v1/admin/links/ada-sub/demo/suspend", nil), 200)
	r := root.want(root.post("/api/v1/admin/links/ada-sub/demo/delete", nil), 200)
	if r.get("link", "status") != "unlinked" || r.get("link", "held") != true || !strings.Contains(r.get("message").(string), "hold") {
		t.Fatalf("delete: %s", r.raw)
	}

	card := ada.service("demo")
	if msg, _ := card["status_message"].(string); card["status"] != "unlinked" || card["can"].(map[string]any)["activate"] != false || !strings.Contains(msg, "administrator") {
		t.Fatalf("card: %v", card)
	}
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 409)
	ada.want(ada.post("/api/v1/services/demo/delete", nil), 409)
	ov := root.want(root.get("/api/v1/admin/overview"), 200)
	if ov.get("links", "unlinked") != 0.0 || ov.get("attention") != 0.0 {
		t.Fatalf("a hold counts as an account: %s", ov.raw)
	}

	r = root.want(root.post("/api/v1/admin/links/ada-sub/demo/resume", nil), 200)
	if r.get("link") != nil || r.get("message") == nil {
		t.Fatalf("resume: %s", r.raw)
	}
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 200)
}
