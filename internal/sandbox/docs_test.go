package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/connector"
)

// docSnippet returns the code block of docs/adapters.md that follows the
// comment <!-- test: name -->, so what the docs show is what is tested.
func docSnippet(t *testing.T, name string) string {
	t.Helper()
	return snippet(t, "docs/adapters.md", name)
}

func snippet(t *testing.T, file, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../" + file)
	if errors.Is(err, fs.ErrNotExist) {
		// The Nix package builds from cmd/ and internal/ only. The flake check
		// nix/tests/adapters.nix runs these tests with the docs in place.
		t.Skipf("%s is not part of this source tree", file)
	}
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(b), "<!-- test: "+name+" -->")
	if !ok {
		t.Fatalf("%s has no snippet %q", file, name)
	}
	_, after, _ = strings.Cut(after, "```js\n")
	code, _, ok := strings.Cut(after, "\n```")
	if !ok {
		t.Fatalf("the snippet %q is not closed", name)
	}
	return code + "\n"
}

// The adapter docs/adapters.md opens with is the one people copy first.
func TestDocumentedAdapter(t *testing.T) {
	src := docSnippet(t, "complete")
	a, err := newRT().ParseAdapter(context.Background(), "notes.js", src)
	if err != nil {
		t.Fatal(err)
	}
	for _, hook := range []string{HookOptions, HookFind, HookRegister, HookUpdate, HookSuspend, HookResume, HookDelete, HookStatus} {
		if !a.Has(hook) {
			t.Errorf("no %s", hook)
		}
	}
	row := map[string]any{"id": 7, "name": "ada", "email": "ada@example.com"}
	run := func(hook string, rows []map[string]any, settings map[string]any) (*Outcome, *fakeDB) {
		db := &fakeDB{name: "db", kind: "postgres", rows: rows}
		return exec(t, newRT(), hook, src, func(inv *Invocation) {
			withConns(db)(inv)
			inv.Action = "reset_password"
			inv.Service.Settings = settings
			inv.Options = json.RawMessage(`{"username":"ada","email":"ada@example.com"}`)
			inv.Link.ExternalID = "7"
		}), db
	}
	for hook, want := range map[string]string{
		HookFind:    `"externalId":7`,
		HookUpdate:  `"Username":"ada"`,
		HookSuspend: "null",
		HookResume:  "null",
		HookDelete:  "null",
		HookStatus:  `"exists":true`,
		HookAction:  `"message":"Your password was changed."`,
	} {
		out, db := run(hook, []map[string]any{row}, nil)
		if out.Err != nil {
			t.Errorf("%s: %s", hook, out.Err.Detail())
		} else if !strings.Contains(string(out.Result), want) || len(db.calls) != 1 {
			t.Errorf("%s: %s, calls %q", hook, out.Result, db.calls)
		}
	}
	for _, hook := range []string{HookUpdate, HookSuspend, HookResume, HookAction} {
		out := exec(t, newRT(), hook, src, func(inv *Invocation) {
			withConns(&fakeDB{name: "db", kind: "postgres", noRow: true})(inv)
			inv.Action = "reset_password"
			inv.Options = json.RawMessage(`{"username":"ada","email":"ada@example.com"}`)
			inv.Link.ExternalID = "7"
		})
		if out.Err == nil || out.Err.Kind != KindMissing {
			t.Errorf("%s of an account that is gone: %+v", hook, out.Err)
		}
	}
	if out, _ := run(HookRegister, []map[string]any{row}, nil); out.Err == nil || out.Err.Kind != KindUser {
		t.Errorf("took over an existing account: %v", out.Err)
	}
	if out, _ := run(HookRegister, nil, map[string]any{"email_domain": "example.org"}); out.Err == nil || out.Err.Message != "You need a verified address at example.org." {
		t.Errorf("the setting: %v", out.Err)
	}
	// Anybody can enter an address nobody has checked.
	for verified, want := range map[bool]string{false: "You need a verified address at example.com.", true: ""} {
		out := exec(t, newRT(), HookRegister, src, func(inv *Invocation) {
			withConns(&fakeDB{name: "db", kind: "postgres"})(inv)
			inv.User.EmailVerified = verified
			inv.Service.Settings = map[string]any{"email_domain": "example.com"}
			inv.Options = json.RawMessage(`{"username":"ada","email":"ada@example.com"}`)
		})
		if refused := out.Err != nil && out.Err.Kind == KindUser; refused != (want != "") || refused && out.Err.Message != want {
			t.Errorf("verified %v: %v", verified, out.Err)
		}
	}
	if out, _ := run(HookStatus, nil, nil); string(out.Result) != `{"exists":false}` {
		t.Errorf("status without a row: %s", out.Result)
	}
}

// The adapter in the README goes with "on_revoke: suspend" there.
func TestReadmeAdapter(t *testing.T) {
	src := snippet(t, "README.md", "readme")
	run := func(hook string, rows ...map[string]any) (*Outcome, *fakeDB) {
		db := &fakeDB{name: "db", kind: "postgres", rows: rows}
		return exec(t, newRT(), hook, src, func(inv *Invocation) {
			withConns(db)(inv)
			inv.Options = json.RawMessage(`{"username":"ada","email":"ada@example.com"}`)
			inv.Link.ExternalID = "7"
		}), db
	}
	if out, _ := run(HookRegister, map[string]any{"id": 7}); out.Err == nil || out.Err.Kind != KindUser {
		t.Errorf("took over an existing account: %v", out.Err)
	}
	for hook, want := range map[string]string{
		HookUpdate:  `name = $1, email = $2 WHERE id = $3 <- ["ada","ada@example.com","7"]`,
		HookSuspend: `disabled = true`,
		HookResume:  `disabled = false`,
	} {
		out, db := run(hook)
		if out.Err != nil {
			t.Errorf("%s: %s", hook, out.Err.Detail())
		} else if len(db.calls) != 1 || !strings.Contains(db.calls[0], want) {
			t.Errorf("%s: calls %q", hook, db.calls)
		}
	}
}

func TestDocumentedSQL(t *testing.T) {
	db := &fakeDB{name: "db", kind: "postgres"}
	register := func(body string, table string) *Outcome {
		return exec(t, newRT(), HookRegister, `import { SqlError, UserError } from "bridgerr"; export function register(ctx) {`+body+"\nreturn { externalId: 1 }; }", func(inv *Invocation) {
			withConns(db)(inv)
			inv.Service.Settings = map[string]any{"table": table}
			inv.Options = json.RawMessage(`{"username":"ada"}`)
		})
	}
	if out := register(docSnippet(t, "table"), "people"); out.Err != nil || strings.Join(db.calls, ";") != `SELECT id FROM people WHERE name = $1 <- ["ada"]` {
		t.Errorf("%v, calls %q", out.Err, db.calls)
	}
	if out := register(docSnippet(t, "table"), "people; DROP TABLE people"); out.Err == nil || len(db.calls) != 1 {
		t.Errorf("%v, calls %q", out.Err, db.calls)
	}
	db.err = &connector.SQLError{Message: "duplicate key", Code: "23505"}
	if out := register(docSnippet(t, "conflict"), ""); out.Err == nil || out.Err.Kind != KindUser || out.Err.Cause == nil || out.Err.Cause.Code != "23505" {
		t.Errorf("error = %+v", out.Err)
	}
	db.err = &connector.SQLError{Message: "disk full", Code: "53100"}
	if out := register(docSnippet(t, "conflict"), ""); out.Err == nil || out.Err.Kind != KindThrow {
		t.Errorf("error = %+v", out.Err)
	}
}

func TestDocumentedOptions(t *testing.T) {
	src := "export default {\n" + docSnippet(t, "options") + "register() {} };"
	out := exec(t, newRT(), HookOptions, src, func(inv *Invocation) {
		inv.User.Username, inv.User.Groups = "ada", []string{"ops"}
		inv.Service.Settings = map[string]any{"admin_group": "ops"}
	})
	if out.Err != nil || string(out.Result) != `{"username":"ada","admin":true}` {
		t.Errorf("result %s, error %v", out.Result, out.Err)
	}
}

func TestDocumentedSuspendWithoutASwitch(t *testing.T) {
	helper, _, _ := strings.Cut(docSnippet(t, "complete"), "export default")
	src := helper + "export default {\n" + docSnippet(t, "suspend") + "register() {} };"
	for hook, want := range map[string][]string{
		HookSuspend: {"UPDATE users SET password = $1", "DELETE FROM sessions"},
		HookResume:  {"UPDATE users SET password = $1"},
	} {
		db := &fakeDB{name: "db", kind: "postgres"}
		out := exec(t, newRT(), hook, src, func(inv *Invocation) {
			withConns(db)(inv)
			inv.Link.ExternalID = "7"
		})
		if out.Err != nil {
			t.Errorf("%s: %s", hook, out.Err.Detail())
			continue
		}
		calls := strings.Join(db.calls, "\n")
		for _, w := range want {
			if !strings.Contains(calls, w) {
				t.Errorf("%s: no %q in\n%s", hook, w, calls)
			}
		}
		if hasSecret := strings.Contains(string(out.Result), `"secrets"`); hasSecret != (hook == HookResume) {
			t.Errorf("%s returned %s", hook, out.Result)
		}
	}
}
