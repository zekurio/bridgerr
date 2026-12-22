package server

import (
	"net/http"
	"testing"
	"time"
)

// waiting returns what the portal shows after a reload.
func (b *browser) waiting() reply {
	b.f.t.Helper()
	return b.want(b.post("/api/v1/pending-secrets", nil), 200)
}

// The connection breaks before the answer to "set up" arrives. The app has the
// account, and the password exists nowhere else.
func TestLostAnswerDoesNotLoseThePassword(t *testing.T) {
	f := newFixture(t)
	ada, bob := f.browser(), f.browser()
	ada.login(claimsOf("ada-sub", "ada", "users"))
	bob.login(claimsOf("bob-sub", "bob", "users"))
	lost := ada.want(ada.post("/api/v1/services/demo/activate", nil), 200)
	id, _ := lost.get("secrets_id").(string)
	password := lost.get("secrets", 0, "value")
	if id == "" || password == nil {
		t.Fatalf("activate: %s", lost.raw)
	}

	first, again := ada.waiting(), ada.waiting()
	for _, r := range []reply{first, again} {
		if r.get("items", 0, "secrets", 0, "value") != password || r.get("items", 0, "secrets_id") != id || r.get("items", 0, "service_id") != "demo" {
			t.Fatalf("after a reload: %s", r.raw)
		}
	}

	// Only their owner can clear them, and not by following a link.
	confirm := map[string]any{"ids": []string{"unknown", id}}
	bob.want(bob.post("/api/v1/pending-secrets/confirm", confirm), 204)
	ada.want(ada.do(http.MethodPost, "/api/v1/pending-secrets/confirm", confirm, false), 403)
	ada.want(ada.get("/api/v1/pending-secrets/confirm"), 405)
	ada.want(ada.post("/api/v1/pending-secrets/confirm", map[string]any{"ids": id}), 400)
	if len(ada.waiting().list("items")) != 1 || len(bob.waiting().list("items")) != 0 {
		t.Fatal("somebody else cleared the queue")
	}
	ada.want(ada.post("/api/v1/pending-secrets/confirm", confirm), 204)
	ada.want(ada.post("/api/v1/pending-secrets/confirm", confirm), 204) // the first answer may be lost as well
	if r := ada.waiting(); len(r.list("items")) != 0 {
		t.Fatalf("after confirming: %s", r.raw)
	}

	// Nothing to confirm, no id.
	if r := ada.want(ada.post("/api/v1/services/demo/sync", nil), 200); r.get("secrets_id") != nil || len(r.list("secrets")) != 0 {
		t.Fatalf("sync: %s", r.raw)
	}
}

// An hour after the answer went out, whoever sits at the browser gets nothing.
func TestShownSecretsGoAfterAnHour(t *testing.T) {
	f := newFixture(t)
	ada := f.browser()
	ada.login(claimsOf("ada-sub", "ada", "users"))
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 200)
	f.srv.Store.SetClock(func() time.Time { return time.Now().Add(61 * time.Minute) })
	if r := ada.waiting(); len(r.list("items")) != 0 {
		t.Fatalf("still there: %s", r.raw)
	}
}
