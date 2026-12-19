package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

const demoScript = `
export function options(u) { return { username: u.username, email: u.email }; }

export function register(ctx) {
  const db = ctx.conn.db;
  if (db.queryOne("SELECT 1 AS x FROM accounts WHERE name = ?", [ctx.options.username])) {
    throw new UserError("Username is already taken");
  }
  const pw = ctx.crypto.randomPassword();
  ctx.log.info("creating", ctx.options.username, "with password", pw);
  db.exec("INSERT INTO accounts (name, email, pw, disabled) VALUES (?, ?, ?, 0)",
    [ctx.options.username, ctx.options.email, ctx.crypto.sha256(pw)]);
  return {
    externalId: ctx.options.username,
    info: { Username: ctx.options.username, Email: ctx.options.email },
    state: { v: 1 },
    secrets: [{ label: "Password", value: pw }],
  };
}

export function update(ctx) {
  if (ctx.options.username !== ctx.prevOptions.username) throw new Error("renames are not supported");
  ctx.conn.db.exec("UPDATE accounts SET email = ? WHERE name = ?", [ctx.options.email, ctx.link.externalId]);
  return { info: { Username: ctx.link.externalId, Email: ctx.options.email }, state: { updated: true } };
}

export function suspend(ctx) {
  ctx.conn.db.exec("UPDATE accounts SET disabled = 1 WHERE name = ?", [ctx.link.externalId]);
}

export function resume(ctx) {
  ctx.conn.db.exec("UPDATE accounts SET disabled = 0 WHERE name = ?", [ctx.link.externalId]);
}

function remove(ctx) {
  ctx.conn.db.exec("DELETE FROM accounts WHERE name = ?", [ctx.link.externalId]);
}
export { remove as delete };

export function status(ctx) {
  const row = ctx.conn.db.queryOne("SELECT name, email FROM accounts WHERE name = ?", [ctx.link.externalId]);
  return row ? { exists: true, info: { Username: row.name, Email: row.email } } : { exists: false };
}

export const actions = {
  reset_password: {
    label: "Reset password",
    confirm: "Generate a new password?",
    inputs: [{ name: "length", label: "Length", type: "number", min: 8, max: 64, default: 16 }],
    run(ctx) {
      const pw = ctx.crypto.randomPassword({ length: ctx.input.length });
      ctx.conn.db.exec("UPDATE accounts SET pw = ? WHERE name = ?", [ctx.crypto.sha256(pw), ctx.link.externalId]);
      return { message: "Password reset", secrets: [{ label: "New password", value: pw }] };
    },
  },
};
`

type fixture struct {
	t     *testing.T
	e     *Engine
	st    *store.Store
	app   *sql.DB
	cfg   *config.Config
	ctx   context.Context
	admin Actor
}

func newFixture(t *testing.T, mutate func(*config.Service), script string) *fixture {
	t.Helper()
	dir := t.TempDir()
	appPath := filepath.Join(dir, "app.db")
	app, err := sql.Open("sqlite", "file:"+appPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	if _, err := app.Exec(`CREATE TABLE accounts (name TEXT PRIMARY KEY, email TEXT, pw TEXT, disabled INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if script == "" {
		script = demoScript
	}
	scriptPath := filepath.Join(dir, "demo.js")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := &config.Service{
		ID: "demo", Name: "Demo", Script: "demo.js", ScriptPath: scriptPath,
		Connections: config.Bindings{{Alias: "db", Connection: "appdb"}},
		Access:      config.Access{Groups: []string{"users"}},
		Provision:   config.ProvisionManual, OnRevoke: config.OnRevokeSuspend,
		Settings: map[string]any{},
	}
	if mutate != nil {
		mutate(svc)
	}
	cfg := &config.Config{
		AdminGroups: []string{"admins"},
		Runtime:     config.Runtime{Timeout: config.Duration(5 * time.Second), MemoryLimit: 32 << 20},
		Connections: map[string]*config.Connection{
			"appdb": {Name: "appdb", Type: config.ConnSQLite, Path: appPath, Timeout: config.Duration(5 * time.Second), BusyTimeout: config.Duration(2 * time.Second)},
		},
		Services: config.ServiceList{svc},
	}
	st, err := store.Open(filepath.Join(dir, "bridgerr.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	conns, err := connector.OpenAll(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conns.Close)
	rt := sandbox.New(int64(cfg.Runtime.MemoryLimit), cfg.Runtime.Timeout.Std())
	ctx := context.Background()
	e := New(ctx, cfg, st, rt, conns, nil)
	if s := e.Service("demo"); s.LoadErr != nil {
		t.Fatalf("script failed to load: %v", s.LoadErr)
	}
	return &fixture{t: t, e: e, st: st, app: app, cfg: cfg, ctx: ctx, admin: Actor{Type: ActorAdmin, ID: "root"}}
}

func (f *fixture) user(sub, username, email string, groups ...string) *store.User {
	f.t.Helper()
	u := &store.User{Sub: sub, Username: username, Email: email, Name: username, Groups: groups, Active: true}
	if err := f.st.PutUser(f.ctx, u); err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *fixture) setUser(sub string, fn func(*store.User)) {
	f.t.Helper()
	u, err := f.st.GetUser(f.ctx, sub)
	if err != nil {
		f.t.Fatal(err)
	}
	fn(u)
	if err := f.st.PutUser(f.ctx, u); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) link(sub string) *store.Link {
	f.t.Helper()
	l, err := f.e.Link(f.ctx, sub, "demo")
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

type account struct {
	Email    string
	Disabled bool
	PW       string
}

func (f *fixture) account(name string) *account {
	f.t.Helper()
	var a account
	var dis int
	err := f.app.QueryRow(`SELECT email, disabled, pw FROM accounts WHERE name = ?`, name).Scan(&a.Email, &dis, &a.PW)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		f.t.Fatal(err)
	}
	a.Disabled = dis != 0
	return &a
}

func (f *fixture) login(sub string) {
	f.t.Helper()
	if err := f.e.ReconcileUser(f.ctx, Actor{Type: ActorUser, ID: sub}, sub, Mode{Login: true}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) scim(sub string) {
	f.t.Helper()
	if err := f.e.ReconcileUser(f.ctx, SCIM, sub, Mode{}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) audit() []*store.AuditEntry {
	f.t.Helper()
	entries, err := f.st.ListAudit(f.ctx, store.AuditFilter{Limit: 500})
	if err != nil {
		f.t.Fatal(err)
	}
	return entries
}

func opCode(err error) string {
	var oe *OpError
	if errors.As(err, &oe) {
		return oe.Code
	}
	if err == nil {
		return ""
	}
	return "?" + err.Error()
}

func TestManualActivateUpdateAndRename(t *testing.T) {
	f := newFixture(t, nil, "")
	u := f.user("u1", "ada", "ada@example.com", "users")
	actor := Actor{Type: ActorUser, ID: "ada"}

	// Manual provisioning: logging in does not create anything.
	f.login(u.Sub)
	if f.link(u.Sub) != nil || f.account("ada") != nil {
		t.Fatal("manual service was provisioned on login")
	}

	res, err := f.e.Activate(f.ctx, actor, u.Sub, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if res.Link.Status != store.StatusActive || res.Link.ExternalID != "ada" || len(res.Secrets) != 1 || len(res.Secrets[0].Value) != 24 {
		t.Fatalf("activate result: %+v secrets=%d", res.Link, len(res.Secrets))
	}
	secret := res.Secrets[0].Value
	if a := f.account("ada"); a == nil || a.Email != "ada@example.com" {
		t.Fatalf("account not created: %+v", a)
	}
	if got := res.Link.Info; len(got) != 2 || got[0].Label != "Username" || got[1].Value != "ada@example.com" {
		t.Fatalf("info = %+v", got)
	}
	if _, err := f.e.Activate(f.ctx, actor, u.Sub, "demo"); opCode(err) != CodeConflict {
		t.Fatalf("second activate: %v", err)
	}

	// The secret must not be anywhere in bridgerr's database.
	for _, a := range f.audit() {
		blob, _ := json.Marshal(a)
		if strings.Contains(string(blob), secret) {
			t.Fatalf("secret leaked into audit entry %d: %s", a.ID, blob)
		}
	}
	if l := f.link(u.Sub); strings.Contains(string(mustJSON(l)), secret) {
		t.Fatal("secret stored on the link")
	}

	// Email change at the IdP → update() runs.
	f.setUser(u.Sub, func(u *store.User) { u.Email = "ada@new.example" })
	f.scim(u.Sub)
	l := f.link(u.Sub)
	if l.Status != store.StatusActive || f.account("ada").Email != "ada@new.example" {
		t.Fatalf("update not applied: status=%s account=%+v err=%s", l.Status, f.account("ada"), l.LastError)
	}
	if l.State["v"] != float64(1) || l.State["updated"] != true {
		t.Fatalf("state was not merged: %v", l.State)
	}

	// Rename → update() throws → error with the diff, no hammering.
	f.setUser(u.Sub, func(u *store.User) { u.Username = "ada2" })
	f.scim(u.Sub)
	l = f.link(u.Sub)
	if l.Status != store.StatusError || l.ErrorKind != ErrKindUpdate || !strings.Contains(l.LastError, "renames are not supported") {
		t.Fatalf("after failed rename: %+v", l)
	}
	diff := DiffOptions(l.LastOptions, l.DesiredOptions)
	if len(diff) != 1 || diff[0].Key != "username" || diff[0].Old != "ada" || diff[0].New != "ada2" {
		t.Fatalf("diff = %+v", diff)
	}
	before := len(f.audit())
	f.scim(u.Sub)
	f.login(u.Sub)
	if after := len(f.audit()); after != before {
		t.Fatalf("failed update was retried automatically within the backoff (%d → %d audit entries)", before, after)
	}
	// A forced retry runs it again and fails again.
	if _, err := f.e.Sync(f.ctx, f.admin, u.Sub, "demo", false); opCode(err) != CodeHookFailed {
		t.Fatalf("retry: %v", err)
	}
	// Admin fixes the app by hand and marks it resolved.
	if _, err := f.app.Exec(`UPDATE accounts SET name = 'ada2' WHERE name = 'ada'`); err != nil {
		t.Fatal(err)
	}
	res, err = f.e.Resolve(f.ctx, f.admin, u.Sub, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if res.Link.Status != store.StatusActive || res.Link.LastError != "" || res.Link.DesiredHash != "" {
		t.Fatalf("after resolve: %+v", res.Link)
	}
	before = len(f.audit())
	f.scim(u.Sub)
	if l = f.link(u.Sub); l.Status != store.StatusActive || len(f.audit()) != before {
		t.Fatalf("resolved link is not stable: %+v", l)
	}
	// Reverting at the IdP instead of resolving also clears an error.
	f.setUser(u.Sub, func(u *store.User) { u.Username = "ada3" })
	f.scim(u.Sub)
	if l = f.link(u.Sub); l.Status != store.StatusError {
		t.Fatalf("expected error, got %s", l.Status)
	}
	f.setUser(u.Sub, func(u *store.User) { u.Username = "ada2" })
	f.scim(u.Sub)
	if l = f.link(u.Sub); l.Status != store.StatusActive || l.LastError != "" {
		t.Fatalf("reverted change did not clear the error: %+v", l)
	}
}

func TestRevokeSuspendResumeAndHold(t *testing.T) {
	f := newFixture(t, nil, "")
	u := f.user("u1", "bob", "bob@example.com", "users")
	if _, err := f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: "bob"}, u.Sub, "demo"); err != nil {
		t.Fatal(err)
	}

	// Group removed → suspend.
	f.setUser(u.Sub, func(u *store.User) { u.Groups = []string{"other"} })
	f.scim(u.Sub)
	if l := f.link(u.Sub); l.Status != store.StatusSuspended || !f.account("bob").Disabled {
		t.Fatalf("not suspended: %+v", l)
	}
	if _, err := f.e.RunAction(f.ctx, Actor{Type: ActorUser, ID: "bob"}, u.Sub, "demo", "reset_password", nil); opCode(err) != CodeForbidden {
		t.Fatalf("action without access: %v", err)
	}
	// Group restored → resume.
	f.setUser(u.Sub, func(u *store.User) { u.Groups = []string{"users"} })
	f.scim(u.Sub)
	if l := f.link(u.Sub); l.Status != store.StatusActive || f.account("bob").Disabled {
		t.Fatalf("not resumed: %+v", l)
	}

	// Admin hold survives reconciliation.
	if _, err := f.e.Suspend(f.ctx, f.admin, u.Sub, "demo"); err != nil {
		t.Fatal(err)
	}
	f.scim(u.Sub)
	f.login(u.Sub)
	if l := f.link(u.Sub); l.Status != store.StatusSuspended || !l.Held || !f.account("bob").Disabled {
		t.Fatalf("hold was not kept: %+v", l)
	}
	if _, err := f.e.Resume(f.ctx, f.admin, u.Sub, "demo"); err != nil {
		t.Fatal(err)
	}
	if l := f.link(u.Sub); l.Status != store.StatusActive || l.Held || f.account("bob").Disabled {
		t.Fatalf("admin resume failed: %+v", l)
	}

	// Deactivation at the IdP suspends too; deletion keeps a tombstone
	// while the suspended account still exists.
	f.setUser(u.Sub, func(u *store.User) { u.Active = false })
	f.scim(u.Sub)
	if l := f.link(u.Sub); l.Status != store.StatusSuspended {
		t.Fatalf("deactivated user not suspended: %+v", l)
	}
	now := time.Now()
	f.setUser(u.Sub, func(u *store.User) { u.DeletedAt = &now })
	f.scim(u.Sub)
	if _, err := f.st.GetUser(f.ctx, u.Sub); err != nil {
		t.Fatalf("tombstone removed while a link remains: %v", err)
	}
	if _, err := f.e.Unlink(f.ctx, f.admin, u.Sub, "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.GetUser(f.ctx, u.Sub); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tombstone not collected after unlink: %v", err)
	}
	if f.account("bob") == nil {
		t.Fatal("unlink touched the app")
	}
}

func TestAutoProvisionSecretsAndDeleteOnRevoke(t *testing.T) {
	f := newFixture(t, func(s *config.Service) {
		s.Provision = config.ProvisionAuto
		s.OnRevoke = config.OnRevokeDelete
	}, "")

	// Provisioned by a SCIM push: nobody is there to receive the password.
	a := f.user("a", "alice", "alice@example.com", "users")
	f.scim(a.Sub)
	if l := f.link(a.Sub); l == nil || l.Status != store.StatusActive || f.account("alice") == nil {
		t.Fatalf("not auto-provisioned: %+v", l)
	}
	if items := f.e.TakePendingSecrets(a.Sub); len(items) != 0 {
		t.Fatalf("secrets queued for a SCIM push: %+v", items)
	}
	found := false
	for _, e := range f.audit() {
		if e.Event == "register" && strings.Contains(e.Message, "discarded") {
			found = true
		}
	}
	if !found {
		t.Fatal("audit log does not mention the discarded secret")
	}

	// Provisioned during login: queued in memory, delivered exactly once.
	b := f.user("b", "bella", "bella@example.com", "users")
	f.login(b.Sub)
	items := f.e.TakePendingSecrets(b.Sub)
	if len(items) != 1 || items[0].ServiceID != "demo" || len(items[0].Secrets) != 1 {
		t.Fatalf("pending secrets = %+v", items)
	}
	if again := f.e.TakePendingSecrets(b.Sub); len(again) != 0 {
		t.Fatal("pending secrets delivered twice")
	}

	// Users outside the access group get nothing.
	c := f.user("c", "carl", "carl@example.com", "guests")
	f.login(c.Sub)
	if f.link(c.Sub) != nil || f.account("carl") != nil {
		t.Fatal("provisioned without access")
	}

	// on_revoke: delete.
	f.setUser(a.Sub, func(u *store.User) { u.Active = false })
	f.scim(a.Sub)
	if f.link(a.Sub) != nil || f.account("alice") != nil {
		t.Fatal("account not deleted on revoke")
	}

	// A taken username is a UserError: shown verbatim, link in error state.
	if _, err := f.app.Exec(`INSERT INTO accounts (name, email) VALUES ('dora', 'x')`); err != nil {
		t.Fatal(err)
	}
	d := f.user("d", "dora", "dora@example.com", "users")
	res, err := f.e.Reconcile(f.ctx, Actor{Type: ActorUser, ID: "dora"}, d.Sub, "demo", Mode{Login: true})
	var oe *OpError
	if !errors.As(err, &oe) || oe.Code != CodeHookFailed || oe.Message != "Username is already taken" {
		t.Fatalf("expected user-facing error, got %v", err)
	}
	if res.Link.Status != store.StatusError || res.Link.ErrorKind != ErrKindRegister || res.Link.Linked() {
		t.Fatalf("failed registration link: %+v", res.Link)
	}
}

func TestAdoptActionsAndStatus(t *testing.T) {
	f := newFixture(t, nil, "")
	if _, err := f.app.Exec(`INSERT INTO accounts (name, email, pw) VALUES ('zekurio', 'old@example.com', 'x')`); err != nil {
		t.Fatal(err)
	}
	u := f.user("u1", "zek", "zek@example.com", "users")
	other := f.user("u2", "other", "other@example.com", "users")

	if _, err := f.e.Adopt(f.ctx, f.admin, u.Sub, "demo", "ghost", nil); opCode(err) != CodeHookFailed {
		t.Fatalf("adopting a missing account: %v", err)
	}
	if f.link(u.Sub) != nil {
		t.Fatal("failed adopt left a link")
	}
	res, err := f.e.Adopt(f.ctx, f.admin, u.Sub, "demo", "zekurio", map[string]any{"imported": true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Link.Status != store.StatusActive || res.Link.ExternalID != "zekurio" || res.Link.State["imported"] != true {
		t.Fatalf("adopted link: %+v", res.Link)
	}
	if a := f.account("zekurio"); a.Email != "old@example.com" || a.PW != "x" {
		t.Fatalf("adopt modified the app account: %+v", a)
	}
	if _, err := f.e.Adopt(f.ctx, f.admin, other.Sub, "demo", "zekurio", nil); opCode(err) != CodeConflict {
		t.Fatalf("adopting an account linked to someone else: %v", err)
	}
	if _, err := f.e.Adopt(f.ctx, f.admin, u.Sub, "demo", "zekurio", nil); opCode(err) != CodeConflict {
		t.Fatalf("adopting twice: %v", err)
	}
	// Adoption treats the current options as applied: no surprise update.
	before := len(f.audit())
	f.login(u.Sub)
	if len(f.audit()) != before || f.account("zekurio").Email != "old@example.com" {
		t.Fatal("adopted account was modified by the next reconciliation")
	}

	actor := Actor{Type: ActorUser, ID: "zek"}
	if _, err := f.e.RunAction(f.ctx, actor, u.Sub, "demo", "reset_password", map[string]any{"length": float64(4)}); opCode(err) != CodeInvalidInput {
		t.Fatalf("invalid input: %v", err)
	}
	if _, err := f.e.RunAction(f.ctx, actor, u.Sub, "demo", "nope", nil); opCode(err) != CodeNotFound {
		t.Fatalf("unknown action: %v", err)
	}
	res, err = f.e.RunAction(f.ctx, actor, u.Sub, "demo", "reset_password", map[string]any{"length": float64(32)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Message != "Password reset" || len(res.Secrets) != 1 || len(res.Secrets[0].Value) != 32 || f.account("zekurio").PW == "x" {
		t.Fatalf("action result: %+v", res)
	}

	// Sync refreshes info from the live status check…
	res, err = f.e.Sync(f.ctx, actor, u.Sub, "demo", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Link.Info) != 2 || res.Link.Info[1].Value != "old@example.com" {
		t.Fatalf("info after sync: %+v", res.Link.Info)
	}
	// …and notices when the account is gone.
	if _, err := f.app.Exec(`DELETE FROM accounts WHERE name = 'zekurio'`); err != nil {
		t.Fatal(err)
	}
	res, err = f.e.Sync(f.ctx, actor, u.Sub, "demo", true)
	if opCode(err) != CodeHookFailed || res.Link.Status != store.StatusError || res.Link.ErrorKind != ErrKindMissing {
		t.Fatalf("missing account: err=%v link=%+v", err, res.Link)
	}
	f.login(u.Sub) // must not silently flip back to active
	if l := f.link(u.Sub); l.Status != store.StatusError {
		t.Fatalf("missing account auto-cleared: %+v", l)
	}

	// Delete on a healthy link removes account and link.
	o := Actor{Type: ActorUser, ID: "other"}
	if _, err := f.e.Activate(f.ctx, o, other.Sub, "demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Delete(f.ctx, o, other.Sub, "demo"); err != nil {
		t.Fatal(err)
	}
	if f.link(other.Sub) != nil || f.account("other") != nil {
		t.Fatal("delete left something behind")
	}
}

func TestOutOfSyncWithoutUpdateHook(t *testing.T) {
	script := `
export function options(u) { return { username: u.username }; }
export function register(ctx) { return { externalId: ctx.options.username }; }
export function suspend() {}
export function resume() {}
`
	f := newFixture(t, nil, script)
	u := f.user("u1", "eve", "eve@example.com", "users")
	if _, err := f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: "eve"}, u.Sub, "demo"); err != nil {
		t.Fatal(err)
	}
	f.setUser(u.Sub, func(u *store.User) { u.Username = "eve2" })
	f.scim(u.Sub)
	l := f.link(u.Sub)
	if l.Status != store.StatusOutOfSync || len(DiffOptions(l.LastOptions, l.DesiredOptions)) != 1 {
		t.Fatalf("expected out_of_sync with a diff: %+v", l)
	}
	before := len(f.audit())
	f.scim(u.Sub)
	if len(f.audit()) != before {
		t.Fatal("out_of_sync link produced audit noise on an unchanged reconcile")
	}
	if _, err := f.e.Resolve(f.ctx, f.admin, u.Sub, "demo"); err != nil {
		t.Fatal(err)
	}
	if l = f.link(u.Sub); l.Status != store.StatusActive {
		t.Fatalf("resolve: %+v", l)
	}
	// A script that lacks hooks the policy needs is rejected at load.
	a, err := sandbox.New(32<<20, 5*time.Second).ParseAdapter(f.ctx, "x.js", `export function register() { return { externalId: "1" }; }`)
	if err != nil {
		t.Fatal(err)
	}
	if p := CheckPolicy(&config.Service{OnRevoke: config.OnRevokeSuspend}, a); len(p) != 2 {
		t.Fatalf("policy problems = %v", p)
	}
	if p := CheckPolicy(&config.Service{OnRevoke: config.OnRevokeIgnore}, a); len(p) != 0 {
		t.Fatalf("policy problems = %v", p)
	}
}

func TestSecretsNeverStoredInState(t *testing.T) {
	script := `
export function register(ctx) {
  const pw = ctx.crypto.randomPassword();
  return { externalId: "acct", state: { oops: pw }, info: { Password: pw }, secrets: [{ label: "Password", value: pw }] };
}
export function suspend() {}
export function resume() {}
`
	f := newFixture(t, nil, script)
	u := f.user("u1", "sam", "sam@example.com", "users")
	res, err := f.e.Activate(f.ctx, Actor{Type: ActorUser, ID: "sam"}, u.Sub, "demo")
	if err != nil {
		t.Fatal(err)
	}
	secret := res.Secrets[0].Value
	l := f.link(u.Sub)
	if strings.Contains(string(mustJSON(l)), secret) || len(l.State) != 0 || len(l.Info) != 0 {
		t.Fatalf("secret was persisted: %s", mustJSON(l))
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
