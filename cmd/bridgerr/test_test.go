package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/scenario"
)

const accounts = `
export const requires = { connections: { db: "postgres" } };
export function options(user) { return { name: user.username }; }
export function register(ctx) {
  const { db } = ctx.conn;
  if (db.queryOne("SELECT name FROM users WHERE name = $1", [ctx.options.name])) {
    throw new UserError("That name is taken.");
  }
  db.exec("INSERT INTO users (name) VALUES ($1)", [ctx.options.name]);
  return { externalId: ctx.options.name, secrets: [{ label: "Password", value: "correct-horse" }] };
}
export function status(ctx) { return { exists: true }; }
export function update(ctx) {
  return { state: { from: ctx.prevOptions.name, to: ctx.options.name } };
}
`

const accountsPass = `script: accounts.js
fixtures:
  db:
    query: [{ match: ^SELECT name, rows: [] }]
    exec: [{ match: ^INSERT }]
steps: [register, status]
`

// inAccounts starts a test in a directory with the adapter and a config.
func inAccounts(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	writeFile(t, "accounts.js", accounts)
	writeFile(t, "config.yaml", baseConfig+`connections:
  main: { type: postgres, dsn: { value: "postgres:///nowhere" } }
services:
  accounts: { script: accounts.js, connections: { db: main }, on_revoke: ignore }
`)
}

func TestScenarioFilesAndDirectories(t *testing.T) {
	inAccounts(t)
	writeFile(t, "pass.test.yaml", accountsPass)
	writeFile(t, "more/other.test.yaml", strings.Replace(accountsPass, "accounts.js", "../accounts.js", 1))
	mustContain(t, mustRun(t, "test", "."), "pass.test.yaml", "more/other.test.yaml", "2 scenarios passed")

	// Every file runs, also after one that fails.
	writeFile(t, "a-fail.test.yaml", strings.Replace(accountsPass, "[register, status]", "[register, { run: status, expect: { exists: false } }]", 1))
	code, out, _ := cli("test", "a-fail.test.yaml", "pass.test.yaml", "--config", "unused.yaml")
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	mustContain(t, out, "exists", "want  false", "got   true", "1 scenario failed, 1 passed")

	code, out, _ = cli("test", "--json", "a-fail.test.yaml", "pass.test.yaml")
	var rep struct {
		OK        bool
		Scenarios []scenario.Report
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("--json: %v\n%s", err, out)
	}
	if code != 1 || rep.OK || len(rep.Scenarios) != 2 || rep.Scenarios[0].OK || !rep.Scenarios[1].OK {
		t.Errorf("exit %d, report %s", code, out)
	}
	if strings.Contains(out, "correct-horse") || strings.Contains(out, "\x1b") {
		t.Errorf("the report has a secret or colour in it:\n%s", out)
	}

	for want, args := range map[string][]string{
		"no such file":         {"test", "missing.test.yaml"},
		"name a scenario file": {"test"},
		"--mock only works":    {"test", "pass.test.yaml", "--mock"},
		"belong together":      {"test", "--event", "status"},
	} {
		code, _, errs := cli(args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
		mustContain(t, errs, want)
	}
}

func TestAMissingFixtureIsExplained(t *testing.T) {
	inAccounts(t)
	writeFile(t, "gap.test.yaml", `script: accounts.js
fixtures:
  db:
    query: [{ match: ^SELECT name, rows: [] }]
    exec: [{ match: ^UPDATE }, { match: "^DELETE" }]
steps: [register, status]
`)
	code, out, _ := cli("test", "gap.test.yaml")
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	mustContain(t, out,
		"FAIL  register", "a call on db has no fixture",
		"INSERT INTO users (name) VALUES ($1)", // which statement ran
		"^UPDATE\n", "^DELETE\n",               // which patterns were tried
		"match: ^INSERT INTO users", // what to add
		"accounts.js:9:", "→ no fixture", "skip  status")
}

func TestAnErrorShowsLineCallsAndAdvice(t *testing.T) {
	inAccounts(t)
	writeFile(t, "conflict.test.yaml", `script: accounts.js
fixtures:
  db:
    query: [{ match: ^SELECT name, rows: [] }]
    exec: [{ match: ^INSERT, error: duplicate key, code: "23505" }]
steps: [register]
`)
	_, out, _ := cli("test", "conflict.test.yaml")
	mustContain(t, out,
		"duplicate key", "[23505]", "accounts.js:9:", `db.exec("INSERT INTO users`, "That did not work. Try again",
		"throw a UserError", "SELECT name FROM users WHERE name = $1", "→ no rows")

	writeFile(t, "refused.test.yaml", strings.Replace(accountsPass, "rows: []", "rows: [{ name: ada }]", 1))
	_, out, _ = cli("test", "refused.test.yaml")
	mustContain(t, out, "UserError: That name is taken.", `expect: { userError: "That name is taken." }`)
}

func TestOneHook(t *testing.T) {
	inAccounts(t)
	hook := func(args ...string) []string {
		return append([]string{"test", "--config", "config.yaml", "--service", "accounts", "--event"}, args...)
	}
	// Without a fixtures file made-up answers are fine, but they say so.
	out := mustRun(t, hook("register", "--mock", "--user", `{"username":"grace"}`)...)
	mustContain(t, out, "grace", "no rows (default answer)", "1 row affected (default answer)", `"externalId": "grace"`, "[hidden: 13 characters")
	mustContain(t, mustRun(t, hook("register", "--mock", "--show-secrets")...), "correct-horse")

	// With one, a call it does not answer fails the run.
	writeFile(t, "fixtures.json", `{ "db": { "query": [ { "match": "FROM people" } ] } }`)
	code, out, _ := cli(hook("register", "--mock=fixtures.json")...)
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	mustContain(t, out, "a call on db has no fixture", "FROM people", `{"db":{"query":[{"match":"^SELECT name FROM users`)
	code, out, _ = cli(hook("register", "--mock=fixtures.json", "--json")...)
	var rep struct {
		OK    bool
		Calls []connector.MockCall
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != 1 || rep.OK || len(rep.Calls) != 1 || !rep.Calls[0].Unmatched {
		t.Errorf("--json: exit %d, %v\n%s", code, err, out)
	}
	writeFile(t, "fixtures.json", `{ "db": { "query": [ { "match": "FROM users", "rows": [ { "name": "ada" } ] } ] } }`)
	code, out, _ = cli(hook("register", "--mock", "fixtures.json")...)
	if code != 1 {
		t.Errorf("a UserError exits with %d, want 1", code)
	}
	mustContain(t, out, "UserError: That name is taken.")

	out = mustRun(t, hook("update", "--mock", "--prev-options", `{"name":"old"}`, "--options", `{"name":"new"}`)...)
	mustContain(t, out, `"from": "old"`, `"to": "new"`)

	for want, args := range map[string][]string{
		"does not export delete": hook("delete", "--mock"),
		"no service \"nope\"":    {"test", "--config", "config.yaml", "--service", "nope", "--event", "status"},
		"--event":                hook("explode"),
		"\"apii\"":               hook("status", "--mock=typo.json"),
	} {
		writeFile(t, "typo.json", `{ "apii": {} }`)
		code, _, errs := cli(args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
		mustContain(t, errs, want)
	}
}
