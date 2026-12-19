package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
)

const testUsage = `Run one adapter hook in the real QuickJS sandbox and print what it returned.

Usage:
  bridgerr test --config config.yaml --service ID --event EVENT [flags]

Events:
  options    the pure options(user) mapping
  register   update   suspend   resume   delete   status
  action:ID  a custom action, e.g. action:reset_password

Connections:
  By default the hook talks to the service's real connections from the
  config, so point it at a development instance. With --mock nothing leaves
  the process: queries return no rows, statements report one affected row,
  HTTP requests answer 200 {}. --mock=fixtures.json supplies canned answers:

    { "db": { "query": [ { "match": "FROM users", "rows": [ { "email": "a" } ] } ],
              "exec":  [ { "match": "^INSERT", "error": "duplicate key", "code": "23505" } ] },
      "api": { "request": [ { "method": "POST", "path": "/users", "status": 201, "json": { "id": 7 } } ] } }

  "match" and "path" are regular expressions; the first match wins. Add
  "times": 1 to a fixture to answer only the first matching call, then fall
  through to the next match (first SELECT finds nothing, second finds a row).

Keys:
  The service's keys: are read from their sources. With --mock, a key that
  cannot be read is replaced by a fixed stand-in and a warning is printed.

Inputs (each takes inline JSON or @file):
  --user         {"sub","username","email","name","groups","active","claims"}
  --link         {"externalId","state","status"}; --external-id / --state are shorthands
  --options      skip options(user) and use this object as ctx.options
  --prev-options ctx.prevOptions for update (default: same as ctx.options)
  --input        ctx.input for an action; validated against the action's inputs

Exit status: 0 the hook succeeded and returned a valid result, 1 it failed,
2 the command line or configuration was wrong.`

// mockFlag is --mock, --mock=true or --mock=fixtures.json.
type mockFlag struct {
	on   bool
	file string
}

func (m *mockFlag) String() string { return m.file }
func (m *mockFlag) Set(v string) error {
	switch v {
	case "true", "":
		m.on = true
	case "false":
		m.on, m.file = false, ""
	default:
		m.on, m.file = true, v
	}
	return nil
}
func (m *mockFlag) IsBoolFlag() bool { return true }

type testUser struct {
	Sub      string         `json:"sub"`
	Username string         `json:"username"`
	Email    string         `json:"email"`
	Name     string         `json:"name"`
	Groups   []string       `json:"groups"`
	Active   *bool          `json:"active"`
	Claims   map[string]any `json:"claims"`
}

type testLink struct {
	ExternalID string         `json:"externalId"`
	State      map[string]any `json:"state"`
	Status     string         `json:"status"`
}

type testError struct {
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Message string `json:"message"`
	Stack   string `json:"stack,omitempty"`
	Code    string `json:"code,omitempty"`
	// UserMessage is what the portal would show the end user.
	UserMessage string `json:"user_message,omitempty"`
}

type testReport struct {
	OK          bool                 `json:"ok"`
	Service     string               `json:"service"`
	Script      string               `json:"script"`
	Event       string               `json:"event"`
	Connections map[string]string    `json:"connections"`
	User        sandbox.UserData     `json:"user"`
	Link        *sandbox.LinkData    `json:"link,omitempty"`
	Options     json.RawMessage      `json:"options,omitempty"`
	PrevOptions json.RawMessage      `json:"prev_options,omitempty"`
	Input       map[string]any       `json:"input,omitempty"`
	Result      json.RawMessage      `json:"result"`
	Warnings    []string             `json:"warnings"`
	Logs        []sandbox.LogLine    `json:"logs"`
	Calls       []connector.MockCall `json:"calls,omitempty"`
	DurationMS  int64                `json:"duration_ms"`
	Error       *testError           `json:"error"`
}

// jsonArg reads inline JSON, @file or - (stdin).
func jsonArg(arg string, stdin io.Reader) ([]byte, error) {
	switch {
	case arg == "-":
		return io.ReadAll(stdin)
	case strings.HasPrefix(arg, "@"):
		return os.ReadFile(arg[1:])
	}
	if t := strings.TrimSpace(arg); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		return []byte(arg), nil
	}
	// A bare path, as in the documented `--user mock.json`.
	return os.ReadFile(arg)
}

func decodeArg(name, arg string, stdin io.Reader, v any) error {
	raw, err := jsonArg(arg, stdin)
	if err != nil {
		return fmt.Errorf("--%s: %w", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("--%s: %w", name, err)
	}
	return nil
}

func rawObjectArg(name, arg string, stdin io.Reader) (json.RawMessage, error) {
	raw, err := jsonArg(arg, stdin)
	if err != nil {
		return nil, fmt.Errorf("--%s: %w", name, err)
	}
	canon, err := engine.CanonicalOptions(raw)
	if err != nil {
		return nil, fmt.Errorf("--%s must be a JSON object", name)
	}
	return canon, nil
}

func sampleUser() testUser {
	return testUser{
		Sub: "00000000-0000-4000-8000-000000000001", Username: "testuser", Email: "testuser@example.com",
		Name: "Test User", Groups: []string{"users"},
		Claims: map[string]any{"preferred_username": "testuser", "email": "testuser@example.com", "name": "Test User"},
	}
}

func cmdTest(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("test", testUsage, stderr)
	cfgPath := fs.String("config", defaultConfig(), "path to config.yaml")
	serviceID := fs.String("service", "", "service id (required)")
	event := fs.String("event", "", "options, register, update, suspend, resume, delete, status or action:ID (required)")
	userArg := fs.String("user", "", "the user as JSON, @file or a file path (default: a built-in sample user)")
	var mock mockFlag
	fs.Var(&mock, "mock", "use mock connections; --mock=fixtures.json for canned answers")
	linkArg := fs.String("link", "", "ctx.link as JSON or @file")
	externalID := fs.String("external-id", "", "ctx.link.externalId (default: the user's username)")
	stateArg := fs.String("state", "", "ctx.link.state as JSON or @file")
	optionsArg := fs.String("options", "", "ctx.options as JSON or @file instead of running options(user)")
	prevArg := fs.String("prev-options", "", "ctx.prevOptions as JSON or @file")
	inputArg := fs.String("input", "", "ctx.input for an action as JSON or @file")
	timeout := fs.String("timeout", "", "override the hook timeout, e.g. 30s")
	showSecrets := fs.Bool("show-secrets", false, "print one-time secrets and generated credentials instead of masking them")
	asJSON := fs.Bool("json", false, "print a machine-readable report")
	if code := parse(fs, args); code >= 0 {
		return code
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "bridgerr test: "+format+"\n", a...)
		return 2
	}
	// `--mock fixtures.json` (with a space) leaves the file as an argument.
	if rest := fs.Args(); len(rest) == 1 && mock.on && mock.file == "" {
		mock.file = rest[0]
	} else if len(rest) > 0 {
		return fail("unexpected argument %q", rest[0])
	}
	if *serviceID == "" || *event == "" {
		return fail("--service and --event are required (see bridgerr test -h)")
	}

	// --- what to run -----------------------------------------------------------
	hook, action := *event, ""
	if id, ok := strings.CutPrefix(*event, "action:"); ok {
		hook, action = sandbox.HookAction, id
	}
	switch hook {
	case sandbox.HookOptions, sandbox.HookRegister, sandbox.HookUpdate, sandbox.HookSuspend,
		sandbox.HookResume, sandbox.HookDelete, sandbox.HookStatus:
	case sandbox.HookAction:
		if action == "" {
			return fail("--event action:ID needs an action id")
		}
	default:
		return fail("unknown event %q", *event)
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return fail("%v", err)
	}
	sc := cfg.Services.Get(*serviceID)
	if sc == nil {
		ids := make([]string, 0, len(cfg.Services))
		for _, s := range cfg.Services {
			ids = append(ids, s.ID)
		}
		return fail("no service %q in %s (services: %s)", *serviceID, *cfgPath, strings.Join(ids, ", "))
	}
	hookTimeout := cfg.HookTimeout(sc)
	if *timeout != "" {
		if hookTimeout, err = config.ParseDuration(*timeout); err != nil || hookTimeout <= 0 {
			return fail("--timeout: invalid duration %q", *timeout)
		}
	}

	// --- inputs ------------------------------------------------------------------
	tu := sampleUser()
	if *userArg != "" {
		tu = testUser{}
		if err := decodeArg("user", *userArg, stdin, &tu); err != nil {
			return fail("%v", err)
		}
		if tu.Sub == "" || tu.Username == "" {
			return fail("--user needs at least \"sub\" and \"username\"")
		}
	}
	user := sandbox.UserData{
		Sub: tu.Sub, Username: tu.Username, Email: tu.Email, Name: tu.Name,
		Groups: tu.Groups, Active: tu.Active == nil || *tu.Active, Claims: tu.Claims,
	}
	if user.Groups == nil {
		user.Groups = []string{}
	}
	sort.Strings(user.Groups)
	if user.Claims == nil {
		user.Claims = map[string]any{}
	}

	link := sandbox.LinkData{Status: "unlinked", State: map[string]any{}}
	if hook != sandbox.HookRegister && hook != sandbox.HookOptions {
		link.Status = "active"
		if hook == sandbox.HookResume {
			link.Status = "suspended"
		}
		link.ExternalID = user.Username
	}
	if *linkArg != "" {
		var tl testLink
		if err := decodeArg("link", *linkArg, stdin, &tl); err != nil {
			return fail("%v", err)
		}
		if tl.ExternalID != "" {
			link.ExternalID = tl.ExternalID
		}
		if tl.State != nil {
			link.State = tl.State
		}
		if tl.Status != "" {
			link.Status = tl.Status
		}
	}
	if *externalID != "" {
		link.ExternalID = *externalID
	}
	if *stateArg != "" {
		state := map[string]any{}
		if err := decodeArg("state", *stateArg, stdin, &state); err != nil {
			return fail("%v", err)
		}
		link.State = state
	}
	var input map[string]any
	if *inputArg != "" {
		if hook != sandbox.HookAction {
			return fail("--input only applies to action events")
		}
		if err := decodeArg("input", *inputArg, stdin, &input); err != nil {
			return fail("%v", err)
		}
	}

	// --- adapter -------------------------------------------------------------------
	ctx, cancel := context.WithTimeout(context.Background(), 3*hookTimeout+30*time.Second)
	defer cancel()
	rt := sandbox.New(int64(cfg.Runtime.MemoryLimit), cfg.Runtime.Timeout.Std())
	adapter, err := rt.LoadAdapter(ctx, sc.ScriptPath)
	if err != nil {
		fmt.Fprintf(stderr, "bridgerr test: %s does not load:\n", sc.ScriptPath)
		var le *sandbox.LoadError
		if errors.As(err, &le) {
			for _, p := range le.Problems {
				fmt.Fprintf(stderr, "  %s\n", strings.ReplaceAll(p, "\n", "\n  "))
			}
		} else {
			fmt.Fprintf(stderr, "  %v\n", err)
		}
		return 1
	}
	var def *sandbox.ActionDef
	switch hook {
	case sandbox.HookOptions:
	case sandbox.HookAction:
		if def = adapter.Action(action); def == nil {
			ids := make([]string, 0, len(adapter.Actions))
			for _, d := range adapter.Actions {
				ids = append(ids, d.ID)
			}
			return fail("the script has no action %q (actions: %s)", action, strings.Join(ids, ", "))
		}
		clean, err := def.ValidateInput(input)
		if err != nil {
			fmt.Fprintf(stderr, "bridgerr test: invalid --input: %v\n", err)
			return 1
		}
		input = clean
	default:
		if !adapter.Has(hook) {
			return fail("the script does not export %s (exports: %s)", hook, strings.Join(adapter.Hooks, ", "))
		}
	}

	// --- connections ----------------------------------------------------------------
	rep := testReport{
		Service: sc.ID, Script: sc.ScriptPath, Event: *event, User: user,
		Connections: map[string]string{}, Warnings: []string{}, Logs: []sandbox.LogLine{},
	}
	conns := map[string]connector.Connector{}
	rec := &connector.Recorder{}
	if hook != sandbox.HookOptions {
		var fixtures connector.Fixtures
		if mock.file != "" {
			if fixtures, err = connector.LoadFixtures(mock.file); err != nil {
				return fail("--mock: %v", err)
			}
			for name := range fixtures {
				known := false
				for _, b := range sc.Connections {
					known = known || b.Alias == name || b.Connection == name
				}
				if !known {
					return fail("--mock: %s has fixtures for %q, which is not a connection of service %s", mock.file, name, sc.ID)
				}
			}
		}
		for _, b := range sc.Connections {
			cc := cfg.Connections[b.Connection]
			if cc == nil {
				return fail("service %s uses connection %q, which is not defined", sc.ID, b.Connection)
			}
			if mock.on {
				fx := fixtures[b.Alias]
				if fx == nil {
					fx = fixtures[b.Connection]
				}
				if cc.Type == config.ConnHTTP {
					conns[b.Alias] = connector.NewMockHTTP(b.Alias, fx, rec)
				} else {
					conns[b.Alias] = connector.NewMockSQL(b.Alias, cc.Type, fx, rec)
				}
				rep.Connections[b.Alias] = "mock " + cc.Type
				continue
			}
			c, err := connector.Open(cc)
			if err != nil {
				return fail("connection %s: %v", b.Connection, err)
			}
			defer c.Close()
			conns[b.Alias] = c
			rep.Connections[b.Alias] = cc.Type + " " + c.Target()
		}
	}

	service := sandbox.ServiceData{ID: sc.ID, Name: sc.Name, URL: sc.URL, Settings: sc.Settings}

	// --- signing keys ----------------------------------------------------------------
	// With --mock a key that cannot be read (no credentials on a dev machine)
	// is replaced by a fixed stand-in, so the hook still runs offline.
	keys := map[string][]byte{}
	keyNames := make([]string, 0, len(sc.Keys))
	for name := range sc.Keys {
		keyNames = append(keyNames, name)
	}
	sort.Strings(keyNames)
	for _, name := range keyNames {
		v, err := sc.Keys[name].Resolve()
		switch {
		case err == nil && v != "":
			keys[name] = []byte(v)
		case mock.on:
			keys[name] = []byte("bridgerr-test-key:" + name)
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("key %q could not be read (%s); signing with a stand-in key", name, sc.Keys[name].Source()))
		case err != nil:
			return fail("key %s: %v (%s)", name, err, sc.Keys[name].Source())
		default:
			return fail("key %s is empty", name)
		}
	}
	outcome := &sandbox.Outcome{}
	redact := func(s string) string { return s }

	// --- options ---------------------------------------------------------------------
	var options json.RawMessage
	if *optionsArg != "" {
		if options, err = rawObjectArg("options", *optionsArg, stdin); err != nil {
			return fail("%v", err)
		}
	} else {
		out := rt.Run(ctx, &sandbox.Invocation{
			ScriptName: adapter.Name, Source: adapter.Source, Hook: sandbox.HookOptions,
			User: user, Timeout: hookTimeout,
		})
		if out.Err == nil {
			if options, err = engine.CanonicalOptions(out.Result); err != nil {
				out.Err = &sandbox.Error{Kind: sandbox.KindResult, Message: "options(user) " + err.Error()}
			}
		}
		if out.Err != nil || hook == sandbox.HookOptions {
			outcome = out
		}
		rep.Logs = append(rep.Logs, out.Logs...)
	}
	rep.Options = options

	// --- the hook ----------------------------------------------------------------------
	if hook != sandbox.HookOptions && outcome.Err == nil {
		inv := &sandbox.Invocation{
			ScriptName: adapter.Name, Source: adapter.Source, Hook: hook, Action: action, Event: *event,
			User: user, Options: options, Input: input, Link: link, Service: service,
			Conns: conns, Keys: keys, Timeout: hookTimeout,
		}
		if hook == sandbox.HookUpdate {
			inv.PrevOptions = options
			if *prevArg != "" {
				if inv.PrevOptions, err = rawObjectArg("prev-options", *prevArg, stdin); err != nil {
					return fail("%v", err)
				}
			}
			rep.PrevOptions = inv.PrevOptions
		}
		rep.Link, rep.Input = &link, input
		outcome = rt.Run(ctx, inv)
		rep.Logs = append(rep.Logs, outcome.Logs...)
		if outcome.Err == nil {
			sum, err := engine.CheckResult(hook, outcome.Result)
			if err != nil {
				name := hook
				if hook == sandbox.HookAction {
					name = "actions." + action + ".run"
				}
				outcome.Err = &sandbox.Error{Kind: sandbox.KindResult, Message: name + "() returned an invalid result: " + err.Error()}
			} else {
				rep.Warnings = append(rep.Warnings, sum.Warnings...)
			}
		}
	}
	if !*showSecrets {
		redact = outcome.Redact
	}

	rep.DurationMS = outcome.Duration.Milliseconds()
	rep.Result = maskResult(outcome.Result, *showSecrets)
	if hook == sandbox.HookOptions && outcome.Err == nil {
		rep.Result = options
	}
	if mock.on {
		rep.Calls = rec.Calls()
		for i := range rep.Calls {
			rep.Calls[i] = redactCall(rep.Calls[i], redact)
		}
	}
	if e := outcome.Err; e != nil {
		rep.Error = &testError{Kind: e.Kind, Name: e.Name, Message: e.Message, Stack: e.Stack, Code: e.Code, UserMessage: e.UserMessage()}
	}
	rep.OK = rep.Error == nil

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(rep)
	} else {
		printTestReport(stdout, &rep, mock.on, *showSecrets)
	}
	if !rep.OK {
		return 1
	}
	return 0
}

// maskResult hides secrets[].value unless show is set.
func maskResult(raw json.RawMessage, show bool) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage("null")
	}
	if show {
		return raw
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return raw
	}
	var secrets []map[string]any
	if s, ok := obj["secrets"]; !ok || json.Unmarshal(s, &secrets) != nil {
		return raw
	}
	for _, s := range secrets {
		if v, ok := s["value"].(string); ok {
			s["value"] = fmt.Sprintf("[hidden: %d characters, pass --show-secrets]", len([]rune(v)))
		}
	}
	masked, err := json.Marshal(secrets)
	if err != nil {
		return raw
	}
	obj["secrets"] = masked
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}

func redactCall(c connector.MockCall, redact func(string) string) connector.MockCall {
	raw, err := json.Marshal(c)
	if err != nil {
		return c
	}
	var out connector.MockCall
	if json.Unmarshal([]byte(redact(string(raw))), &out) != nil {
		return c
	}
	return out
}

func indentJSON(raw json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "  ", "  "); err != nil {
		return "  " + string(raw)
	}
	return "  " + buf.String()
}

func printTestReport(w io.Writer, rep *testReport, mocked, showSecrets bool) {
	fmt.Fprintf(w, "service  %s (%s)\n", rep.Service, rep.Script)
	fmt.Fprintf(w, "event    %s\n", rep.Event)
	fmt.Fprintf(w, "user     %s <%s> sub=%s groups=[%s]\n", rep.User.Username, rep.User.Email, rep.User.Sub, strings.Join(rep.User.Groups, ", "))
	if rep.Link != nil {
		state, _ := json.Marshal(rep.Link.State)
		fmt.Fprintf(w, "link     externalId=%q status=%s state=%s\n", rep.Link.ExternalID, rep.Link.Status, state)
	}
	names := make([]string, 0, len(rep.Connections))
	for name := range rep.Connections {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(w, "conn     %s → %s\n", name, rep.Connections[name])
	}
	if len(rep.Options) > 0 && rep.Event != sandbox.HookOptions {
		fmt.Fprintf(w, "\noptions\n%s\n", indentJSON(rep.Options))
	}
	if len(rep.PrevOptions) > 0 {
		fmt.Fprintf(w, "\nprevOptions\n%s\n", indentJSON(rep.PrevOptions))
	}
	if len(rep.Input) > 0 {
		in, _ := json.Marshal(rep.Input)
		fmt.Fprintf(w, "\ninput\n%s\n", indentJSON(in))
	}
	if len(rep.Calls) > 0 || mocked {
		fmt.Fprintln(w, "\ncalls")
		if len(rep.Calls) == 0 {
			fmt.Fprintln(w, "  (none)")
		}
		for _, c := range rep.Calls {
			line, _ := json.Marshal(c)
			var m map[string]any
			_ = json.Unmarshal(line, &m)
			conn, op := m["conn"], m["op"]
			delete(m, "conn")
			delete(m, "op")
			rest, _ := json.Marshal(m)
			fmt.Fprintf(w, "  %v %v %s\n", conn, op, rest)
		}
	}
	if len(rep.Logs) > 0 {
		fmt.Fprintln(w, "\nlogs")
		for _, l := range rep.Logs {
			fmt.Fprintf(w, "  %-5s %s\n", l.Level, strings.ReplaceAll(l.Msg, "\n", "\n        "))
		}
	}
	for _, warn := range rep.Warnings {
		fmt.Fprintf(w, "\nwarning  %s\n", warn)
	}
	if rep.Error != nil {
		e := rep.Error
		fmt.Fprintf(w, "\nFAILED (%s) after %dms\n", e.Kind, rep.DurationMS)
		msg := e.Message
		if e.Name != "" && e.Name != "Error" {
			msg = e.Name + ": " + msg
		}
		fmt.Fprintf(w, "  %s\n", strings.ReplaceAll(msg, "\n", "\n  "))
		if e.Code != "" {
			fmt.Fprintf(w, "  code: %s\n", e.Code)
		}
		if st := strings.TrimSpace(e.Stack); st != "" {
			fmt.Fprintf(w, "  %s\n", strings.ReplaceAll(st, "\n", "\n  "))
		}
		fmt.Fprintf(w, "  the user would see: %s\n", e.UserMessage)
		return
	}
	fmt.Fprintf(w, "\nresult\n%s\n", indentJSON(rep.Result))
	if !showSecrets && bytes.Contains(rep.Result, []byte("[hidden: ")) {
		fmt.Fprintln(w, "\n(one-time secrets are masked; pass --show-secrets to print them)")
	}
	fmt.Fprintf(w, "\nok in %dms\n", rep.DurationMS)
}
