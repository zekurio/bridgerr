package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/store"
)

// moody does what the table says: work, refuse in words meant for people, or
// break with words that are not.
const moody = `
function mood(ctx) {
  const m = ctx.conn.db.queryOne("SELECT email FROM wiki_users WHERE name = 'mood'").email;
  if (m === "refuses") throw new UserError("The kitchen is full. Ask Juno for a seat.");
  if (m === "breaks") throw new Error("duplicate key in db.internal");
}
export function options(user) { return { email: user.email }; }
export function register(ctx) { mood(ctx); return { externalId: ctx.user.sub }; }
export function update(ctx) { mood(ctx); }
export function suspend(ctx) { mood(ctx); }
export function resume(ctx) { mood(ctx); }
`

func TestUserErrorStaysOnTheCard(t *testing.T) {
	f := newFixture(t, func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "scripts", "app.js"), []byte(moody), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	mood := func(s string) {
		t.Helper()
		if _, err := f.app.Exec(`INSERT OR REPLACE INTO wiki_users (name, email) VALUES ('mood', ?)`, s); err != nil {
			t.Fatal(err)
		}
	}
	ada := f.browser()
	mood("works")
	who := claimsOf("ada-sub", "ada", "users")
	ada.login(who)

	const words = "The kitchen is full. Ask Juno for a seat."
	card := func(step string, status string, needsAdmin bool, want string) {
		t.Helper()
		s := ada.service("demo")
		msg, _ := s["status_message"].(string)
		if s["status"] != status || s["needs_admin"] != needsAdmin || !strings.Contains(msg, want) || (want == "") != (msg == "") {
			t.Errorf("%s: status %v, needs_admin %v, message %q", step, s["status"], s["needs_admin"], msg)
		}
		if needsAdmin && strings.Contains(strings.ToLower(msg), "try again") {
			t.Errorf("%s: sends the person to a button that does not help: %q", step, msg)
		}
		if strings.Contains(fmt.Sprint(s), "db.internal") {
			t.Errorf("%s: the script's own error reached the person: %v", step, s)
		}
	}
	try := func(op string) { ada.post("/api/v1/services/demo/"+op, nil) }

	card("nothing yet", "unlinked", false, "")
	mood("refuses")
	try("activate")
	card("register refuses", "error", true, words)
	if can := ada.service("demo")["can"].(map[string]any); can["activate"] != true {
		t.Errorf("another attempt has to stay possible: %v", can)
	}
	mood("breaks")
	try("activate")
	card("register breaks", "error", false, "Try again")
	mood("refuses")
	try("activate")
	mood("works")
	try("activate")
	card("register works", "active", false, "")

	mood("refuses")
	who["email"] = "ada@new.example.com"
	ada.login(who)
	card("update refuses", "error", true, words)
	mood("breaks")
	try("sync")
	card("update breaks", "error", false, "Try again")
	mood("refuses")
	try("sync")
	mood("works")
	try("sync")
	card("update works", "active", false, "")

	mood("refuses")
	who["groups"] = []string{}
	ada.login(who)
	card("suspend refuses", "error", true, words)
	card("suspend refuses", "error", true, "Your access ended")
	mood("breaks")
	try("sync")
	card("suspend breaks", "error", true, "Your access ended")
	if msg := ada.service("demo")["status_message"].(string); strings.Contains(msg, words) {
		t.Errorf("the old reason is still there: %q", msg)
	}
	mood("works")
	try("sync")
	card("suspend works", "suspended", false, "You no longer have access")

	mood("refuses")
	who["groups"] = []string{"users"}
	ada.login(who)
	card("resume refuses", "suspended", true, words)
	mood("breaks")
	try("sync")
	card("resume breaks", "suspended", false, "Use Check now")
	mood("works")
	try("sync")
	card("resume works", "active", false, "")
}

// The same event has many causes, and the person is only one of them.
func TestHistorySaysWhoCausedIt(t *testing.T) {
	f := newFixture(t)
	root, ada := f.browser(), f.browser()
	root.login(claimsOf("root-sub", "root", "admins"))
	latest := func(service string) string {
		t.Helper()
		e, _ := ada.want(ada.get("/api/v1/services/"+service+"/history?limit=1"), 200).get("entries", 0).(map[string]any)
		return fmt.Sprintf("%v/%v/%v", e["event"], e["outcome"], e["by"])
	}
	want := func(service, entry string) {
		t.Helper()
		if got := latest(service); got != entry {
			t.Errorf("%s: %s, want %s", service, got, entry)
		}
	}
	// groups changes what ada may use without anything noticing yet.
	groups := func(g ...string) {
		t.Helper()
		if _, _, err := f.srv.Store.MutateUser(t.Context(), "ada-sub", func(u *store.User, _ bool) error {
			u.ClaimGroups = append([]string{}, g...)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	ada.login(claimsOf("ada-sub", "ada", "users", "staff"))
	want("wiki", "register/ok/sign_in") // provision: auto
	ada.want(ada.post("/api/v1/services/demo/activate", nil), 200)
	want("demo", "register/ok/you")
	ada.want(ada.post("/api/v1/services/demo/actions/reset_password", map[string]any{"input": map[string]any{}}), 200)
	want("demo", "action:reset_password/ok/you")

	ada.login(claimsOf("ada-sub", "ada", []string{}...))
	want("demo", "suspend/ok/sign_in")
	ada.login(claimsOf("ada-sub", "ada", "users"))
	want("demo", "resume/ok/sign_in")

	// Whoever happens to press a button is not the reason.
	groups()
	ada.want(ada.post("/api/v1/services/demo/sync", nil), 200)
	want("demo", "suspend/ok/system")
	groups("users")
	ada.want(ada.post("/api/v1/services/demo/sync", nil), 200)
	groups()
	root.want(root.post("/api/v1/admin/links/ada-sub/demo/retry", nil), 200)
	want("demo", "suspend/ok/system")

	groups("users")
	f.srv.Engine.ReconcileUsers(t.Context(), engine.SCIM, []string{"ada-sub"}, engine.Mode{})
	want("demo", "resume/ok/identity")
	groups()
	f.srv.Engine.ReconcileUsers(t.Context(), engine.SCIM, []string{"ada-sub"}, engine.Mode{})
	want("demo", "suspend/ok/identity")
	groups("users")
	f.srv.Sweep(t.Context())
	want("demo", "resume/ok/system")

	root.want(root.post("/api/v1/admin/links/ada-sub/demo/suspend", nil), 200)
	want("demo", "suspend/ok/admin")

	// The admin log keeps naming who gave the occasion.
	entries := root.want(root.get("/api/v1/admin/audit?user=ada-sub&service=demo&event=suspend"), 200).list("entries")
	var actors []string
	for _, e := range entries {
		m := e.(map[string]any)
		actors = append(actors, fmt.Sprintf("%v:%v", m["actor_type"], m["actor"]))
	}
	if got := strings.Join(actors, " "); got != "admin:root scim:scim admin:root user:ada user:ada" {
		t.Errorf("audit log: %s", got)
	}
}
