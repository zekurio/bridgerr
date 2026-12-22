package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

const findHook = `
export function find(ctx) {
  if (ctx.user.username === "boom") throw new Error("SELECT failed on db.internal");
  if (ctx.user.username === "sloppy") return { info: { Username: "x" } };
  const row = ctx.conn.db.queryOne("SELECT name, email FROM accounts WHERE email = ?", [ctx.options.email]);
  if (!row) return null;
  return { externalId: row.name, state: { found: true }, info: { Username: row.name, Email: row.email } };
}
`

func TestCandidate(t *testing.T) {
	f := newFixture(t, nil, demoScript+findHook)
	if _, err := f.app.Exec(`INSERT INTO accounts (name, email, pw) VALUES ('old_ada', 'ada@example.com', 'x')`); err != nil {
		t.Fatal(err)
	}
	ada := f.user("u1", "ada", "ada@example.com", "users")
	twin := f.user("u2", "twin", "ada@example.com") // same address, no access
	f.user("u3", "nobody", "nobody@example.com", "users")
	f.user("u4", "boom", "boom@example.com", "users")
	f.user("u5", "sloppy", "sloppy@example.com", "users")

	c, err := f.e.Candidate(f.ctx, f.admin, ada.Sub, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Supported || c.Account == nil || c.Account.ExternalID != "old_ada" || c.Account.State["found"] != true ||
		len(c.Account.Info) != 2 || c.TakenBy != nil {
		t.Fatalf("candidate: %+v", c)
	}
	if e := f.audit()[0]; e.Event != "find" || e.Outcome != "ok" || e.ActorType != ActorAdmin || e.DurationMS == 0 ||
		!strings.Contains(e.Message, "old_ada") {
		t.Fatalf("audit of a match: %+v", e)
	}
	// Looking is not linking.
	if f.link(ada.Sub) != nil || f.account("old_ada").PW != "x" {
		t.Fatal("find left a trace")
	}

	c, err = f.e.Candidate(f.ctx, f.admin, "u3", "demo")
	if err != nil || !c.Supported || c.Account != nil || c.TakenBy != nil {
		t.Fatalf("no match: %+v %v", c, err)
	}

	// A throw and a malformed answer are reported, audited and leave no link.
	for _, sub := range []string{"u4", "u5"} {
		_, err := f.e.Candidate(f.ctx, f.admin, sub, "demo")
		if opCode(err) != CodeHookFailed {
			t.Fatalf("%s: %v", sub, err)
		}
		if e := f.audit()[0]; e.Event != "find" || e.Outcome != "error" || e.ID != err.(*OpError).AuditID {
			t.Fatalf("%s: audit %+v", sub, e)
		}
		if f.link(sub) != nil {
			t.Fatalf("%s: a failed find created a link", sub)
		}
	}

	// Once ada has the account, it is offered to nobody else.
	if _, err := f.e.Adopt(f.ctx, f.admin, ada.Sub, "demo", "old_ada", nil); err != nil {
		t.Fatal(err)
	}
	c, err = f.e.Candidate(f.ctx, f.admin, twin.Sub, "demo")
	if err != nil || c.TakenBy == nil || c.TakenBy.Sub != ada.Sub || c.Account == nil {
		t.Fatalf("taken account: %+v %v", c, err)
	}
	// ada has a link now, so there is nothing to look for.
	if _, err := f.e.Candidate(f.ctx, f.admin, ada.Sub, "demo"); opCode(err) != CodeConflict {
		t.Fatalf("candidate for a linked user: %v", err)
	}
	if _, err := f.e.Candidate(f.ctx, f.admin, "ghost", "demo"); opCode(err) != CodeNotFound {
		t.Fatalf("unknown user: %v", err)
	}
}

func TestCandidateWithoutFindHook(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	c, err := f.e.Candidate(f.ctx, f.admin, "u1", "demo")
	if err != nil || c.Supported || c.Account != nil {
		t.Fatalf("%+v %v", c, err)
	}
	if len(f.audit()) != 0 {
		t.Fatal("nothing ran, so nothing should be in the audit log")
	}
}

func TestCheckFindResult(t *testing.T) {
	if _, err := CheckResult(sandbox.HookFind, json.RawMessage(`null`)); err != nil {
		t.Fatalf("no match is a valid answer: %v", err)
	}
	if _, err := CheckResult(sandbox.HookFind, json.RawMessage(`{"info":{}}`)); err == nil {
		t.Fatal("a match without externalId was accepted")
	}
}

func TestSweepTimeIsRecorded(t *testing.T) {
	f := newFixture(t, nil, "")
	f.user("u1", "ada", "ada@example.com", "users")
	if at, err := f.e.LastSweep(f.ctx); err != nil || at != nil {
		t.Fatalf("before the first sweep: %v %v", at, err)
	}
	// A sweep that is cut short does not count.
	cut, cancel := context.WithCancel(f.ctx)
	cancel()
	f.e.ReconcileAll(cut, System)
	if at, _ := f.e.LastSweep(f.ctx); at != nil {
		t.Fatalf("an aborted sweep was recorded: %v", at)
	}
	f.e.ReconcileAll(f.ctx, System)
	at, err := f.e.LastSweep(f.ctx)
	if err != nil || at == nil || f.st.Now().Sub(*at).Abs().Seconds() > 5 {
		t.Fatalf("after a sweep: %v %v", at, err)
	}
}

// The portal shows the first info item as the account's name, so the order an
// adapter chose has to survive storage.
func TestInfoKeepsItsOrder(t *testing.T) {
	f := newFixture(t, nil, strings.Replace(demoScript,
		`info: { Username: ctx.options.username, Email: ctx.options.email },`,
		`info: { Zeta: "1", Username: "2", alpha: "3", Email: "4", Beta: "5" },`, 1))
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, i := range f.link("u1").Info {
		got = append(got, i.Label+i.Value)
	}
	if want := "Zeta1 Username2 alpha3 Email4 Beta5"; strings.Join(got, " ") != want {
		t.Fatalf("info order: %v, want %s", got, want)
	}
	info, err := parseInfo(json.RawMessage(`[{"label":"b","value":1},{"label":"a","value":true}]`))
	if err != nil || len(info) != 2 || info[0] != (store.InfoItem{Label: "b", Value: "1"}) || info[1].Label != "a" {
		t.Fatalf("array form: %v %v", info, err)
	}
}
