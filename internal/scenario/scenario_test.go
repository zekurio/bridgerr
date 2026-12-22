package scenario

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/config"
)

// notes is an adapter for an app with a users table, in SQL that SQLite and
// the mocks both take.
const notes = `
export default {
  options(user) { return { username: user.username, email: user.email }; },
  register(ctx) {
    const { db } = ctx.conn;
    const { username, email } = ctx.options;
    if (db.queryOne("SELECT id FROM users WHERE username = ?", [username])) {
      throw new UserError("That username is already taken.");
    }
    const password = ctx.crypto.randomPassword();
    const { lastInsertId } = db.exec("INSERT INTO users (username, email, password) VALUES (?, ?, ?)", [username, email, password]);
    return { externalId: lastInsertId, state: { v: 1 }, info: { Username: username, Email: email }, secrets: [{ label: "Password", value: password }] };
  },
  status(ctx) {
    const row = ctx.conn.db.queryOne("SELECT username, email FROM users WHERE id = ?", [ctx.link.externalId]);
    return row ? { exists: true, info: { Username: row.username, Email: row.email } } : { exists: false };
  },
  update(ctx) {
    ctx.conn.db.exec("UPDATE users SET username = ?, email = ? WHERE id = ?", [ctx.options.username, ctx.options.email, ctx.link.externalId]);
    return { state: { was: ctx.prevOptions.email }, info: { Username: ctx.options.username, Email: ctx.options.email } };
  },
  suspend(ctx) { ctx.conn.db.exec("UPDATE users SET disabled = 1 WHERE id = ?", [ctx.link.externalId]); },
  resume(ctx) {
    ctx.conn.db.exec("UPDATE users SET disabled = 0 WHERE id = ?", [ctx.link.externalId]);
    return { message: "Welcome back." };
  },
  delete(ctx) { ctx.conn.db.exec("DELETE FROM users WHERE id = ?", [ctx.link.externalId]); },
  actions: {
    rename: {
      label: "Rename",
      inputs: [{ name: "to", label: "New name", required: true, minLength: 3 }],
      run(ctx) {
        ctx.conn.db.exec("UPDATE users SET username = ? WHERE id = ?", [ctx.input.to, ctx.link.externalId]);
        return { message: "Renamed to " + ctx.input.to + ".", info: { Username: ctx.input.to } };
      },
    },
  },
};
`

const notesSchema = `
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  password TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0
);
`

// runScenario writes the files next to each other and runs scenario.yaml.
func runScenario(t *testing.T, scenario string, files map[string]string) *Report {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("notes.js", notes)
	write("notes.sql", notesSchema)
	write("scenario.yaml", scenario)
	for name, content := range files {
		write(name, content)
	}
	r := &Runner{Config: func() (*config.Config, error) { return config.Load(filepath.Join(dir, "config.yaml")) }}
	return r.Run(context.Background(), filepath.Join(dir, "scenario.yaml"))
}

func dump(rep *Report) string {
	b, _ := json.MarshalIndent(rep, "", "  ")
	return string(b)
}

func mustPass(t *testing.T, rep *Report) {
	t.Helper()
	if !rep.OK {
		t.Fatalf("the scenario failed: %s", dump(rep))
	}
}

const onSQLite = `
script: notes.js
user: { username: ada, email: ada@example.com }
connections:
  db: { schema: notes.sql }
`

func TestStepsCarryTheLink(t *testing.T) {
	rep := runScenario(t, onSQLite+`
steps:
  - run: options
    expect: { options: { username: ada } }
  - run: register
    before: INSERT INTO users (username, email, password) VALUES ('ada', 'other@example.com', 'x')
    expect: { userError: That username is already taken. }
  - run: register
    before: DELETE FROM users
    expect:
      externalId: 1
      info: { Username: ada, Email: ada@example.com, Phone: null }
      state: { v: 1 }
      secrets: 1
      sql:
        query: SELECT username, disabled, password FROM users
        rows: [{ username: ada, disabled: 0, password: "/^.{24}$/" }]
  - run: action:rename
    input: { to: grace }
    expect: { message: Renamed to grace., info: { Username: grace, Email: null } }
  - run: action:rename
    input: { to: x }
    expect: { userError: "/at least 3/" }
  - run: update
    user: { email: new@example.com }
    expect:
      state: { v: 1, was: ada@example.com }
      info: { Email: new@example.com }
  - suspend
  - run: status
    expect:
      exists: true
      sql: { query: SELECT disabled FROM users, rows: [{ disabled: 1 }] }
  - run: resume
    expect: { message: Welcome back. }
  - run: status
    before: DELETE FROM users
    expect: { exists: false }
  - delete
`, nil)
	mustPass(t, rep)
	want := []string{"", "", "active", "active", "active", "active", "suspended", "suspended", "active", "error", ""}
	for i, st := range rep.Steps {
		got := ""
		if st.Link != nil {
			got = st.Link.Status
		}
		if got != want[i] {
			t.Errorf("after step %d (%s) the link is %q, want %q", i+1, st.Run, got, want[i])
		}
	}
	reg := rep.Steps[2]
	if len(reg.Calls) != 2 || reg.Calls[1].Op != "exec" || *reg.Calls[1].RowsAffected != 1 {
		t.Errorf("recorded calls: %s", dump(rep))
	}
	if out := dump(rep); !strings.Contains(out, hidden) || !strings.Contains(out, "[redacted]") {
		t.Errorf("the one-time password is readable in the report: %s", out)
	}
}

// A password reads differently as part of the JSON a script sends or of a URL.
func TestCallsHideAPasswordInAnyForm(t *testing.T) {
	rep := runScenario(t, `
script: api.js
user: { username: ada, email: ada@example.com }
fixtures:
  api: { request: [{ status: 204 }] }
steps:
  - run: register
  - run: action:set
    input: { password: 'p&w "x"\1<' }
`, map[string]string{"api.js": `import { defineAdapter } from "bridgerr";
export default defineAdapter({
  requires: { connections: { api: "http" } },
  register: () => ({ externalId: "1" }),
  actions: {
    set: {
      label: "Set password",
      inputs: [{ name: "password", label: "Password", type: "password", required: true }],
      run(ctx) {
        const { password } = ctx.input;
        ctx.conn.api.post("/password", { json: { password }, query: { password }, headers: { "X-Password": password } });
      },
    },
  },
});`})
	mustPass(t, rep)
	out := dump(rep)
	if !strings.Contains(out, "[redacted]") {
		t.Errorf("no call in the report: %s", out)
	}
	for _, form := range []string{"p&w", `p\u0026w`, `p\\u0026w`, "p%26w"} {
		if strings.Contains(out, form) {
			t.Errorf("found %s in %s", form, out)
		}
	}
}

func TestLifecycle(t *testing.T) {
	rep := runScenario(t, onSQLite+"steps: [lifecycle]", nil)
	mustPass(t, rep)
	var ran []string
	for _, st := range rep.Steps {
		if st.Skipped != "" {
			t.Errorf("%s was skipped: %s", st.Run, st.Skipped)
		}
		ran = append(ran, st.Run)
	}
	if got := strings.Join(ran, " "); got != "register status update suspend resume delete" {
		t.Errorf("ran %s", got)
	}
	// The update got a change of its own, without a rename.
	up := rep.Steps[2]
	if string(up.Options) != `{"email":"changed.ada@example.com","username":"ada"}` {
		t.Errorf("update ran with %s", up.Options)
	}

	// Hooks the adapter lacks are skipped, hooks refined in the file apply.
	rep = runScenario(t, `
script: small.js
steps:
  - lifecycle:
      update: { user: { username: grace }, expect: { externalId: grace } }
`, map[string]string{"small.js": `
export function options(u) { return { username: u.username }; }
export function register(ctx) { return { externalId: ctx.options.username }; }
export function update(ctx) { return { externalId: ctx.options.username }; }
`})
	mustPass(t, rep)
	if rep.Steps[1].Skipped == "" || rep.Steps[2].Skipped != "" || rep.Steps[3].Skipped == "" {
		t.Errorf("skipped steps: %s", dump(rep))
	}

	// Without a user, an adapter that maps only the username gets a rename.
	rep = runScenario(t, "script: small.js\nsteps: [lifecycle]", map[string]string{"small.js": `
export function options(u) { return { username: u.username }; }
export function register(ctx) { return { externalId: ctx.options.username }; }
export function update(ctx) { return { externalId: ctx.options.username }; }
`})
	mustPass(t, rep)
	if got := rep.Steps[2].Link.ExternalID; got != "testuser2" {
		t.Errorf("the lifecycle renamed to %q", got)
	}
}

func TestMismatchesFailTheStep(t *testing.T) {
	rep := runScenario(t, onSQLite+`
steps:
  - run: register
    expect:
      externalId: 2
      secrets: 0
      info: { Username: grace }
      sql: { query: SELECT count(*) AS n FROM users, rows: [{ n: 2 }] }
  - status
`, nil)
	if rep.OK {
		t.Fatal("the scenario passed")
	}
	got := map[string]string{}
	for _, f := range rep.Steps[0].Failures {
		got[f.What] = f.Want + " " + f.Got
	}
	for what, want := range map[string]string{
		"externalId": `2 "1"`, "secrets": "0 1", "info.Username": `"grace" "ada"`, "sql.n": "2 1",
	} {
		if got[what] != want {
			t.Errorf("%s: %q, want %q", what, got[what], want)
		}
	}
	// The account exists all the same, so the next step still runs.
	if !rep.Steps[1].OK {
		t.Errorf("status after a wrong expectation: %s", dump(rep))
	}
}

func TestAnUnexpectedOutcomeStopsTheScenario(t *testing.T) {
	for name, step := range map[string]string{
		"a refusal nobody expected": `{ run: register, before: "INSERT INTO users (username, email, password) VALUES ('ada', '', '')" }`,
		"a refusal that is missing": `{ run: register, expect: { userError: taken } }`,
	} {
		rep := runScenario(t, onSQLite+"steps:\n  - "+step+"\n  - delete", nil)
		if rep.OK || rep.Steps[0].OK || rep.Steps[1].Skipped == "" {
			t.Errorf("%s: %s", name, dump(rep))
		}
	}
}

// A scenario must not prove things about runs that never happen in serve.
func TestStepsTheEngineWouldNotRun(t *testing.T) {
	for _, tc := range []struct{ steps, want string }{
		{"[status]", "there is no account yet"},
		{"[register, register]", "already has the account 1"},
		{"[register, update]", "what is already applied"},
		{"[register, resume]", "not suspended"},
		{"[register, suspend, suspend]", "already suspended"},
		{"[register, suspend, { run: update, user: { email: b@example.com } }]", "resumes it before it updates it"},
		{"[register, suspend, { run: 'action:rename', input: { to: grace } }]", "active account"},
		{"[register, { run: 'action:nope' }]", "it has rename"},
		{"[register, { run: 'action:rename' }]", "input: "},
	} {
		rep := runScenario(t, onSQLite+"steps: "+tc.steps, nil)
		if rep.OK || !strings.Contains(rep.Steps[len(rep.Steps)-1].Problem, tc.want) {
			t.Errorf("%s: want %q in %s", tc.steps, tc.want, dump(rep))
		}
	}
}

// The engine runs update again after a failure, also for a profile that is
// back to what it was: nobody knows how far the failed one came.
func TestAFailedUpdateIsStillDue(t *testing.T) {
	const failing = `
steps:
  - register
  - run: update
    before: INSERT INTO users (username, email, password) VALUES ('grace', '', '')
    user: { username: grace }
    expect: { error: /UNIQUE/ }
  - run: update
    user: { username: ada }
    expect: { info: { Username: ada } }
`
	mustPass(t, runScenario(t, onSQLite+failing, nil))
	// Once it worked, the same options are nothing new.
	rep := runScenario(t, onSQLite+failing+"  - update", nil)
	if rep.OK || !strings.Contains(rep.Steps[3].Problem, "already applied") {
		t.Errorf("update ran on options that were applied: %s", dump(rep))
	}
}

func TestAHookFindsTheAccountMissing(t *testing.T) {
	const script = `import { AccountMissingError } from "bridgerr";
const hit = (r) => { if (r.rowsAffected === 0) throw new AccountMissingError(); };
export function register(ctx) {
  ctx.conn.db.exec("INSERT INTO users (id, username, email, password) VALUES (1, ?, ?, '')", [ctx.options.username, ctx.options.email]);
  return { externalId: 1 };
}
export function status(ctx) { return { exists: !!ctx.conn.db.queryOne("SELECT 1 FROM users WHERE id = 1") }; }
export function suspend(ctx) { hit(ctx.conn.db.exec("UPDATE users SET disabled = 1 WHERE id = 1")); }
function remove(ctx) { hit(ctx.conn.db.exec("DELETE FROM users WHERE id = 1")); }
export { remove as delete };
export const actions = { touch: { label: "Touch", run() {} } };
`
	scenario := onSQLite + `
steps:
  - register
  - run: suspend
    before: DELETE FROM users
    expect: { error: /no longer/ }
`
	files := map[string]string{"notes.js": script}
	rep := runScenario(t, scenario+"  - delete", files)
	mustPass(t, rep)
	if l := rep.Steps[1].Link; l == nil || l.Status != "error" || rep.Steps[2].Link != nil {
		t.Errorf("the link did not follow: %s", dump(rep))
	}
	rep = runScenario(t, scenario+"  - action:touch", files)
	if rep.OK || !strings.Contains(rep.Steps[2].Problem, "found the account gone") {
		t.Errorf("an action ran on a missing account: %s", dump(rep))
	}
	mustPass(t, runScenario(t, scenario+`
  - run: status
    before: INSERT INTO users (id, username, email, password) VALUES (1, 'ada', '', '')
  - action:touch`, files))
}

func TestStartFromAnExistingAccount(t *testing.T) {
	rep := runScenario(t, onSQLite+`
link: { externalId: 7, state: { v: 1 } }
steps:
  - run: update
    before: INSERT INTO users (id, username, email, password) VALUES (7, 'ada', '', '')
    user: { username: grace }
    expect:
      externalId: 7
      state: { v: 1, was: ada@example.com }
      sql: { query: "SELECT username FROM users WHERE id = 7", rows: [{ username: grace }] }
`, nil)
	mustPass(t, rep)
}

const onMocks = `
script: notes.js
user: { username: ada }
connections: { db: { type: postgres } }
`

func TestMocksRefuseCallsWithoutAFixture(t *testing.T) {
	rep := runScenario(t, onMocks+`
fixtures:
  db:
    query: [{ match: FROM sessions }]
steps: [register, delete]
`, nil)
	st := rep.Steps[0]
	if rep.OK || !strings.Contains(st.Problem, "no fixture") || rep.Steps[1].Skipped == "" {
		t.Fatalf("report: %s", dump(rep))
	}
	c := st.Calls[0]
	if !c.Unmatched || c.SQL != "SELECT id FROM users WHERE username = ?" || strings.Join(c.Tried, "|") != "FROM sessions" {
		t.Errorf("the call does not say what was tried: %+v", c)
	}
}

// Swallowing the mock's error must not turn a missing fixture into a pass.
func TestACaughtMissingFixtureStillFails(t *testing.T) {
	rep := runScenario(t, onMocks+`
steps: [{ run: register, expect: { userError: Try again. } }]
`, map[string]string{"notes.js": `
export function register(ctx) {
  try { ctx.conn.db.queryOne("SELECT 1"); } catch (e) { throw new UserError("Try again."); }
}`})
	if rep.OK || !strings.Contains(rep.Steps[0].Problem, "no fixture") {
		t.Errorf("report: %s", dump(rep))
	}
}

func TestStepFixturesComeFirst(t *testing.T) {
	scenario := onMocks + `
fixtures:
  db:
    query:
      - { match: "SELECT id FROM users", rows: [] }
      - { match: "SELECT username, email", rows: [{ username: ada, email: 2026-01-02 }] }
    exec:
      - { match: ^INSERT, lastInsertId: 7 }
steps:
  - run: register
    fixtures: { db: { query: [{ match: SELECT id FROM users, rows: [{ id: 1 }] }] } }
    expect: { userError: "/taken/" }
  - run: register
    expect: { externalId: 7 }
  - run: status
    expect: { info: { Email: 2026-01-02 } }
`
	mustPass(t, runScenario(t, scenario, nil))

	// A fixture written for a step that never answered means the step did
	// something else than its author thinks.
	rep := runScenario(t, scenario+`    fixtures: { db: { exec: [{ match: ^UPDATE }] } }
`, nil)
	if fs := rep.Steps[2].Failures; rep.OK || len(fs) != 1 || fs[0].What != "fixtures.db" || !strings.Contains(fs[0].Want, "^UPDATE") {
		t.Errorf("an unused step fixture passed: %s", dump(rep))
	}

	rep = runScenario(t, strings.Replace(scenario, "    exec:\n", "    exec:\n      - { match: ^TRUNCATE }\n", 1), nil)
	mustPass(t, rep)
	if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "^TRUNCATE") {
		t.Errorf("warnings about unused fixtures: %q", rep.Warnings)
	}
}

func TestServiceFromTheConfig(t *testing.T) {
	files := map[string]string{
		"config.yaml": `
connections: { notes_db: { type: sqlite, path: /nowhere/notes.db } }
services:
  notes:
    connections: { db: notes_db }
    settings: { plan: free, seats: 3 }
    keys: { hmac: { file: /nowhere/key } }
`,
		"notes.js": `export function register(ctx) {
  const { plan, seats } = (ctx.settings || ctx.service.settings);
  ctx.crypto.hmacSha256(ctx.keys.hmac, "x");
  return { externalId: plan + seats + ctx.conn.db.query("SELECT * FROM users").length };
}`}
	rep := runScenario(t, `
service: notes
settings: { plan: pro }
connections: { db: { schema: notes.sql } }
steps: [{ run: register, expect: { externalId: pro30 } }]
`, files)
	if !rep.OK {
		t.Fatalf("report: %s", dump(rep))
	}
	rep = runScenario(t, "service: nope\nsteps: [register]", files)
	if rep.OK || len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0], `no "nope"`) {
		t.Errorf("problems: %q", rep.Problems)
	}
}

func TestFileProblems(t *testing.T) {
	for _, tc := range []struct{ yaml, want string }{
		{"", "empty"},
		{"steps: [lifecycle]", "script: my-app.js"},
		{"script: notes.js", "there are no steps"},
		{"script: notes.js\nsteps:\n  - regster", `line 3: unknown hook "regster"`},
		{"script: notes.js\nsteps:\n  - run: register\n    expect:\n      extrnalId: a", `line 5: unknown key "extrnalId"`},
		{"script: notes.js\nsteps:\n  - run: register\n    input: { a: 1 }", "line 3: input only applies to actions"},
		{"script: notes.js\nsteps:\n  - lifecycle: { options: {} }", `line 3: lifecycle has no hook "options"`},
		{"script: notes.js\nsteps: [{ run: register, expect: { sql: { query: SELECT 1 } } }]", "rows: [] for none"},
		{"script: notes.js\nfixtures: { db: { query: [{ mtach: x }] } }\nsteps: [register]", `unknown key "mtach"`},
		{"script: notes.js\nfixtures: { db: { query: [{ match: '(' }] } }\nsteps: [register]", "invalid match"},
		{"script: nope.js\nsteps: [register]", "nope.js"},
		{"script: notes.js\nfixtures: { bd: { query: [] } }\nsteps: [register]", `connection "bd"`},
		{onSQLite + "steps: [{ run: register, fixtures: { db: { query: [] } } }]", "in-memory database"},
		{"script: notes.js\nconnections: { db: { schema: nope.sql } }\nsteps: [register]", "nope.sql"},
		{"script: notes.js\nconnections: { db: { seed: SELEC } }\nsteps: [register]", "seed: "},
	} {
		rep := runScenario(t, tc.yaml, nil)
		if rep.OK || !strings.Contains(strings.Join(rep.Problems, "\n"), tc.want) {
			t.Errorf("%q: want %q in problems %q (steps %d)", tc.yaml, tc.want, rep.Problems, len(rep.Steps))
		}
	}
}

// The sample user's address is verified, like that of most people.
func TestVerifiedAddress(t *testing.T) {
	mustPass(t, runScenario(t, `
script: a.js
steps:
  - { run: register, expect: { info: { Verified: "true", Claim: "true" } } }
  - { run: status, user: { emailVerified: false }, expect: { info: { Verified: "false", Claim: "false" } } }
`, map[string]string{"a.js": `
const info = (ctx) => ({ Verified: String(ctx.user.emailVerified), Claim: String(ctx.user.claims.email_verified) });
export function register(ctx) { return { externalId: "1", info: info(ctx) }; }
export function status(ctx) { return { exists: true, info: info(ctx) }; }
`}))
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"b.test.yaml", "a.test.yml", "config.yaml", "sub/c.test.yaml", "node_modules/d.test.yaml"} {
		p := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Find([]string{filepath.Join(dir, "b.test.yaml"), dir})
	if err != nil {
		t.Fatal(err)
	}
	for i := range got {
		got[i], _ = filepath.Rel(dir, got[i])
	}
	if strings.Join(got, " ") != "b.test.yaml a.test.yml sub/c.test.yaml" {
		t.Errorf("found %q", got)
	}
	if _, err := Find([]string{filepath.Join(dir, "node_modules", "..", "sub"), t.TempDir()}); err == nil {
		t.Error("a directory without scenarios was accepted")
	}
}

const callsScript = `
export function register(ctx) {
  const { api, db } = ctx.conn;
  const password = ctx.crypto.randomPassword();
  api.post("/users?notify=no", { json: { name: "ada", profile: { email: "ada@example.com", level: 3 }, groups: ["a", "b"] }, expect: 200 });
  api.put("/users/7/password", { form: { password, again: password, days: 30 }, expect: 200 });
  db.exec("UPDATE users   SET disabled = ?, note = ? WHERE id = ?", [false, null, "7"]);
  api.delete("/sessions/7");
  return { externalId: 7 };
}
`

func TestCallsAreHeldToTheExpected(t *testing.T) {
	run := func(calls string) *Report {
		return runScenario(t, `
script: notes.js
connections: { db: { type: postgres }, api: { type: http } }
fixtures: { api: { request: [{}] }, db: { exec: [{}] } }
steps: [{ run: register, expect: { calls: `+calls+` } }]
`, map[string]string{"notes.js": callsScript})
	}
	for _, calls := range []string{
		// Only what is listed counts, at every depth.
		`[{ method: post, path: /users, json: { profile: { level: 3 }, groups: [a, b], admin: null } }]`,
		`[{ path: "/users/.*", form: { days: 30, password: "/^.{24}$/" } }]`,
		`[{ match: ^update users set disabled, params: [false, null, 7] }]`,
		`[{ conn: db, match: "" , params: [false, null, "7"] }]`,
		`[{ method: POST }, { match: SET disabled }, { method: DELETE, path: /sessions/7 }]`,
	} {
		if rep := run(calls); !rep.OK {
			t.Errorf("%s: %s", calls, dump(rep))
		}
	}
	for _, tc := range []struct{ calls, what, want, got string }{
		{`[{ method: POST, path: /users, json: { name: ada, profile: { level: 4 } } }]`, "POST /users?notify=no  json.profile.level", "4", "3"},
		{`[{ path: /users, json: [ada] }]`, "POST /users?notify=no  json", `["ada"]`, `{"groups"`},
		{`[{ method: DELETE, json: { all: true } }]`, "DELETE /sessions/7  json", `{"all":true}`, "no body"},
		{`[{ method: PUT, form: { days: 31 } }]`, "PUT /users/7/password  form.days", "31", `"30"`},
		{`[{ match: ^UPDATE, params: [true, null, 7] }]`, "UPDATE users SET disabled = ?, note = ? WHERE id = ?  parameter 1", "true", "false"},
		{`[{ match: ^UPDATE, params: [true] }]`, "UPDATE users SET disabled = ?, note = ? WHERE id = ?  params", "[true]", `[false,null,"7"]`},
		{`[{ method: PATCH, path: /users/7 }]`, "missing call", "PATCH /users/7", "POST /users?notify=no | PUT /users/7/password | UPDATE users"},
		{`[{ match: ^UPDATE }, { method: POST }]`, "missing call", "POST", "it came before the call listed above it"},
		{`[{ method: DELETE }, { method: DELETE }]`, "missing call", "DELETE", "it came before the call listed above it"},
	} {
		rep := run(tc.calls)
		if rep.OK || len(rep.Steps) != 1 || len(rep.Steps[0].Failures) != 1 {
			t.Errorf("%s: %s", tc.calls, dump(rep))
			continue
		}
		if f := rep.Steps[0].Failures[0]; f.What != tc.what || f.Want != tc.want || !strings.HasPrefix(f.Got, tc.got) {
			t.Errorf("%s: %+v", tc.calls, f)
		}
	}
	// The expectation sees the password, the report does not.
	rep := run(`[{ method: PUT, form: { password: wrong } }]`)
	if rep.OK || len(rep.Steps[0].Failures) != 1 || !strings.Contains(rep.Steps[0].Failures[0].Got, "redacted") {
		t.Errorf("a generated password in the report: %s", dump(rep))
	}
	for calls, want := range map[string]string{
		`[]`:                                   "expect.calls is empty",
		`[{}]`:                                 "say which call",
		`[{ match: x, path: /y }]`:             "say which call",
		`[{ match: "(" }]`:                     "invalid match",
		`[{ path: /y, body: z }]`:              `unknown key "body"`,
		`[{ conn: mail, match: x }]`:           `no connection "mail"`,
		`[{ json: { a: 1 }, form: { a: 1 } }]`: "json or form, not both",
	} {
		if rep := run(calls); rep.OK || !strings.Contains(strings.Join(rep.Problems, "\n"), want) {
			t.Errorf("%s: want %q in %q", calls, want, rep.Problems)
		}
	}
}

func TestSchemaErrorsNameTheirLine(t *testing.T) {
	rep := runScenario(t, onSQLite+"steps: [register]", map[string]string{"notes.sql": "CREATE TABLE sqlite_sequence(name,seq);\n" + notesSchema + "\nCREATE TABEL x (y);\n"})
	if rep.OK || len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0], "connections.db.schema: notes.sql line 11: ") {
		t.Errorf("problems: %q", rep.Problems)
	}
}
