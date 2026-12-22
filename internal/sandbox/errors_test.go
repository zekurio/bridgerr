package sandbox

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/connector"
)

func TestErrorFrames(t *testing.T) {
	cases := []struct {
		name, src string
		loc       string
		caret     string // the text the caret points at
	}{
		{"throw", "export function register(ctx) {\n  const a = 1;\n  throw new Error('x');\n}", "test.js:3:", "new Error"},
		{"type error", "export function register(ctx) {\n\tconst b = ctx.settings.a.b;\n}", "test.js:2:", ".b;"},
		{"property read after a call", "export function register(ctx) {\n  ctx.log.info('x');\n  // .total comes later\n  const s = ctx.settings;\n  if (s.quota.total) return;\n}", "test.js:5:", "total"},
		{"unknown variable", "export function register(ctx) {\n  ctx.log.info('x');\n\n  return { a: 1, b: nope };\n}", "test.js:4:", "nope"},
		{"computed property", "export function register(ctx) {\n  ctx.log.info('x');\n\n  return ctx.nope['a b'];\n}", "test.js:4:", "'a b'"},
		{"destructuring nothing", "export function register(ctx) {\n  ctx.log.info('x');\n\n  const { a } = ctx.nope;\n}", "test.js:4:", "="},
		{"iterating nothing", "export function register(ctx) {\n  ctx.log.info('x');\n\n  for (const x of ctx.nope) {}\n}", "test.js:4:", "of"},
		{"helper", "function help() {\n  throw new Error('x');\n}\nexport function register() { help(); }", "test.js:2:", "new Error"},
		{"host call", "export function register(ctx) {\n  ctx.crypto.sha256(5);\n}", "test.js:2:", "sha256"},
		{"subclass", "class Taken extends UserError {}\nexport function register() {\n  throw new Taken('x');\n}", "test.js:3:", "new Taken"},
		{"after non-ASCII text", "export function register() {\n  const s = 'äöü€😀'; throw new Error(s);\n}", "test.js:2:", "new Error"},
		{"async", "export async function register() {\n  await null;\n  throw new Error('x');\n}", "test.js:3:", "new Error"},
		{"while loading", "const a = 1;\nnope();\nexport function register() {}", "test.js:2:", "nope"},
		{"unknown variable while loading", "const a = 1;\nconst b = a + nope;\nexport function register() {}", "test.js:2:", "nope"},
		{"first line", "export function register() { throw new Error('x'); }", "test.js:1:", "new Error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := exec(t, newRT(), HookRegister, tc.src, nil)
			if out.Err == nil || out.Err.Frame == nil {
				t.Fatalf("no frame: %+v", out.Err)
			}
			f := out.Err.Frame
			if !strings.HasPrefix(f.Location(), tc.loc) {
				t.Errorf("location = %s, want %s…\n%s", f.Location(), tc.loc, f)
			}
			// Engines disagree on where inside an expression a frame points;
			// it must be on or right next to the expression.
			at := strings.Index(f.Source, tc.caret)
			col := len(string([]rune(f.Source)[:f.Column-1]))
			if col < at-1 || col > at+len(tc.caret)+1 {
				t.Errorf("the caret is not at %q:\n%s", tc.caret, f.Excerpt())
			}
			if strings.Contains(out.Err.Stack, "bridgerr:") || strings.Contains(out.Err.Stack, "<input>") {
				t.Errorf("the stack shows bridgerr's own frames:\n%s", out.Err.Stack)
			}
		})
	}
}

// When the name in the message is nowhere below, only the engine's line is
// left, and no caret pretends to know more.
func TestVagueErrorWithoutAName(t *testing.T) {
	out := exec(t, newRT(), HookRegister, "export function register(ctx) {\n  const key = ['a', 'b'].join('');\n  return ctx.nope[key];\n}", nil)
	if out.Err == nil || out.Err.Frame == nil || out.Err.Frame.Column != 0 {
		t.Errorf("error = %+v, frame = %+v", out.Err, out.Err.Frame)
	}
	// The stack agrees with the frame.
	out = exec(t, newRT(), HookRegister, "function f(ctx) {\n  ctx.log.info('x');\n\n  return ctx.nope.x;\n}\nexport function register(ctx) {\n  f(ctx);\n}", nil)
	if out.Err == nil || !strings.HasPrefix(out.Err.Stack, "at f (test.js:4:19)\nat register (test.js:7:") {
		t.Errorf("stack = %q", out.Err.Stack)
	}
}

func TestSyntaxErrorsPointAtTheirLine(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"missing brace", "export function register(ctx) {\n  if (true {\n  }\n}", "test.js:2"},
		{"typo", "export function register(ctx) {\n  const x = 1;\n\n  cosnt y = 2;\n}", "test.js:4"},
		{"unclosed", "export function register(ctx) {\n  foo(;\n}", "test.js:2"},
		{"bad import", "// a\nimport x from './other.js';\nexport function register() {}", "test.js:2"},
		{"windows line ends", "export function register(ctx) {\r\n  const = 1;\r\n}", "test.js:2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newRT().ParseAdapter(context.Background(), "/etc/bridgerr/test.js", tc.src)
			le, _ := err.(*LoadError)
			if le == nil || le.Frame == nil {
				t.Fatalf("error = %v", err)
			}
			if !strings.HasPrefix(le.Frame.Location(), tc.want) {
				t.Errorf("location = %s, want %s\n%v", le.Frame.Location(), tc.want, err)
			}
			if !strings.Contains(err.Error(), "\n"+le.Frame.Excerpt()) || strings.Contains(le.Summary(), "\n") || !strings.Contains(le.Summary(), tc.want) {
				t.Errorf("error = %q, summary = %q", err.Error(), le.Summary())
			}
			if strings.ContainsRune(err.Error(), '\r') {
				t.Errorf("carriage return in %q", err.Error())
			}
		})
	}
}

func TestExcerpt(t *testing.T) {
	for _, tc := range []struct {
		f    Frame
		want string
	}{
		{Frame{Line: 7, Column: 5, Source: "    boom();"}, "7 |     boom();\n  |     ^"},
		{Frame{Line: 12, Column: 3, Source: "\t\tx()"}, "12 | \t\tx()\n   | \t\t^"},
		{Frame{Line: 3, Source: "  if (true {"}, "3 |   if (true {"},
	} {
		if got := tc.f.Excerpt(); got != tc.want {
			t.Errorf("got\n%s\nwant\n%s", got, tc.want)
		}
	}
	// A minified adapter is one line of any length.
	long := Frame{Line: 1, Column: 5001, Source: strings.Repeat("a", 5000) + "X" + strings.Repeat("b", 5000)}
	lines := strings.Split(long.Excerpt(), "\n")
	if len(lines) != 2 || len([]rune(lines[0])) > maxFrameWidth+10 {
		t.Fatalf("excerpt = %q", lines)
	}
	if at := len([]rune(lines[1])) - 1; []rune(lines[0])[at] != 'X' {
		t.Errorf("the caret points at %q", []rune(lines[0])[at])
	}
}

func TestErrorCauses(t *testing.T) {
	out := exec(t, newRT(), HookRegister, `class Wrapped extends Error { name = "Wrapped"; }
export function register(ctx) {
  try {
    ctx.nope.x;
  } catch (e) {
    throw new Wrapped("cannot read the account", { cause: e });
  }
}`, nil)
	e := out.Err
	if e == nil || e.Name != "Wrapped" || e.Frame == nil || e.Frame.Line != 6 {
		t.Fatalf("error = %+v", e)
	}
	if e.Cause == nil || e.Cause.Name != "TypeError" || e.Cause.Frame == nil || e.Cause.Frame.Line != 4 {
		t.Fatalf("cause = %+v", e.Cause)
	}
	d := e.Detail()
	for _, want := range []string{"Wrapped: cannot read the account\nat test.js:6:", "\n6 |     throw new Wrapped", "\ncaused by TypeError: ", "\nat test.js:4:", "\n4 |     ctx.nope.x;"} {
		if !strings.Contains(d, want) {
			t.Errorf("the detail lacks %q:\n%s", want, d)
		}
	}

	// A chain that never ends, and causes that are not errors.
	out = exec(t, newRT(), HookRegister, `export function register() { const e = new Error("loop"); e.cause = e; throw e; }`, nil)
	depth := 0
	for c := out.Err; c != nil; c = c.Cause {
		depth++
	}
	if depth < 2 || depth > maxCauseDepth+1 {
		t.Errorf("depth = %d", depth)
	}
	out = exec(t, newRT(), HookRegister, `export function register() { throw new UserError("Taken.", { cause: "row 5" }); }`, nil)
	if out.Err.Kind != KindUser || out.Err.UserMessage() != "Taken." || out.Err.Cause == nil || out.Err.Cause.Message != "row 5" {
		t.Errorf("error = %+v cause = %+v", out.Err, out.Err.Cause)
	}
}

type failingDB struct{ *fakeDB }

func (failingDB) Query(context.Context, string, []any) (*connector.Result, error) {
	return nil, &connector.SQLError{Code: "23505", Message: "duplicate key value", Constraint: "users_name_key"}
}

func TestSQLErrorsAreAClass(t *testing.T) {
	db := failingDB{&fakeDB{name: "db", kind: "postgres"}}
	runJS(t, "try { ctx.conn.db.query`SELECT 1`; } catch (e) {\n"+
		"eq([e instanceof SqlError, e instanceof Error, e.name, e.code, e.constraint, e.message], [true, true, 'SqlError', '23505', 'users_name_key', 'duplicate key value']);\n"+
		"return { externalId: 'x' }; }", withConns(db))
	out := exec(t, newRT(), HookRegister, "export function register(ctx) {\n  ctx.conn.db.query`SELECT 1`;\n}", withConns(db))
	if out.Err == nil || out.Err.Code != "23505" || out.Err.Frame == nil || out.Err.Frame.Line != 2 || !strings.Contains(out.Err.Detail(), "[23505]") {
		b, _ := json.Marshal(out.Err)
		t.Errorf("error = %s", b)
	}
}

// Hooks that work on an account can report that the app lost it. The others
// run before there is one, so there the class is an ordinary error.
func TestAccountMissingError(t *testing.T) {
	const src = `import { AccountMissingError, UserError } from "bridgerr";
const gone = () => { throw new AccountMissingError(undefined, { cause: new Error("no row") }); };
export const options = gone, find = gone, register = gone;
export const update = gone, suspend = gone, resume = gone, status = gone;
function del() {
  const e = new AccountMissingError();
  if (!(e instanceof Error) || e instanceof UserError || e.name !== "AccountMissingError") throw new Error("wrong class");
  throw e;
}
export { del as delete };
export const actions = { ping: { label: "Ping", run: gone } };`
	for hook, want := range map[string]string{
		HookOptions: KindThrow, HookFind: KindThrow, HookRegister: KindThrow,
		HookUpdate: KindMissing, HookSuspend: KindMissing, HookResume: KindMissing,
		HookStatus: KindMissing, HookDelete: KindMissing, HookAction: KindMissing,
	} {
		out := exec(t, newRT(), hook, src, func(inv *Invocation) { inv.Action = "ping" })
		if out.Err == nil || out.Err.Kind != want {
			t.Errorf("%s: error = %+v, want kind %s", hook, out.Err, want)
			continue
		}
		if out.Err.Message != "the app no longer has this account" {
			t.Errorf("%s: message = %q", hook, out.Err.Message)
		}
		if hook != HookDelete && (out.Err.Cause == nil || out.Err.Cause.Message != "no row") {
			t.Errorf("%s: cause = %+v", hook, out.Err.Cause)
		}
	}
}
