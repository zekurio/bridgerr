package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/scenario"
	"github.com/zekurio/bridgerr/internal/store"
)

const testUsage = `Run adapter hooks in the real sandbox and check what they did.

Usage:
  bridgerr test FILE|DIR... [--verbose] [--json]
  bridgerr test --config config.yaml --service ID --event EVENT [flags]

Scenarios:
  A scenario is a YAML file that runs several hooks in order and says what must
  hold after each. A directory stands for every *.test.yaml below it. Nothing
  leaves the process: connections are fixtures or in-memory SQLite databases.
  "bridgerr new" writes one to start from, docs/testing.md has the format.

One hook:
  --event is options, find, register, status, update, suspend, resume, delete
  or action:ID. The hook talks to the service's real connections, so point the
  config at a development instance. With --mock nothing leaves the process:
  queries return no rows, statements report one affected row, HTTP requests
  answer 200 {}. With --mock=fixtures.json the file has to answer every call:

    { "db": { "query": [ { "match": "FROM users", "rows": [ { "email": "a" } ] } ],
              "exec":  [ { "match": "^INSERT", "error": "duplicate key", "code": "23505" } ] },
      "api": { "request": [ { "method": "POST", "path": "/users", "status": 201, "json": { "id": 7 } } ] } }

  The JSON flags take inline JSON, @file or a file path:
    --user         {"sub","username","email","name","groups","active","claims"}
    --link         {"externalId","state","status"}; --external-id / --state are shorthands
    --options      use this object as ctx.options instead of running options(user)
    --prev-options ctx.prevOptions for update (default: same as ctx.options)
    --input        ctx.input for an action, checked against the action's inputs

Exit status: 0 everything passed, 1 something failed, 2 the command line or the
configuration was wrong.`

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

// testFlags are the flags of `bridgerr test`.
type testFlags struct {
	config, service, event        string
	user, link, externalID, state string
	options, prevOptions, input   string
	timeout                       string
	mock                          mockFlag
	showSecrets, asJSON, verbose  bool
}

// scenarioFlags are the ones that mean something without --event.
var scenarioFlags = map[string]bool{"config": true, "json": true, "verbose": true, "show-secrets": true}

// parseMixed parses flags that stand before, between or after the arguments.
// It returns the arguments and the exit code to stop with, or -1.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, int) {
	var rest []string
	for {
		if code := parse(fs, args); code >= 0 {
			return nil, code
		}
		if fs.NArg() == 0 {
			return rest, -1
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func cmdTest(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var f testFlags
	fs := newFlags("test", testUsage, stderr)
	fs.StringVar(&f.config, "config", defaultConfig(), "path to config.yaml")
	fs.StringVar(&f.service, "service", "", "service id")
	fs.StringVar(&f.event, "event", "", "the hook to run, or action:ID")
	fs.StringVar(&f.user, "user", "", "the user (default: a built-in sample user)")
	fs.Var(&f.mock, "mock", "use mock connections; --mock=fixtures.json for canned answers")
	fs.StringVar(&f.link, "link", "", "ctx.link")
	fs.StringVar(&f.externalID, "external-id", "", "ctx.link.externalId (default: the user's username)")
	fs.StringVar(&f.state, "state", "", "ctx.link.state")
	fs.StringVar(&f.options, "options", "", "ctx.options instead of running options(user)")
	fs.StringVar(&f.prevOptions, "prev-options", "", "ctx.prevOptions")
	fs.StringVar(&f.input, "input", "", "ctx.input for an action")
	fs.StringVar(&f.timeout, "timeout", "", "override the hook timeout, e.g. 30s")
	fs.BoolVar(&f.showSecrets, "show-secrets", false, "print one-time secrets and generated credentials instead of masking them")
	fs.BoolVar(&f.verbose, "verbose", false, "show calls, logs and the link for steps that passed too")
	fs.BoolVar(&f.asJSON, "json", false, "print a machine-readable report")
	rest, code := parseMixed(fs, args)
	if code >= 0 {
		return code
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "bridgerr test: "+format+"\n", a...)
		return 2
	}
	if f.event == "" && f.service == "" {
		if len(rest) == 0 {
			return fail("name a scenario file or directory, or one hook with --service and --event (see bridgerr test -h)")
		}
		var stray []string
		fs.Visit(func(fl *flag.Flag) {
			if !scenarioFlags[fl.Name] {
				stray = append(stray, "--"+fl.Name)
			}
		})
		if len(stray) > 0 {
			return fail("%s only works with --service and --event; a scenario says it in its file", strings.Join(stray, ", "))
		}
		files, err := scenario.Find(rest)
		if err != nil {
			return fail("%v", err)
		}
		return runScenarios(files, &f, stdout)
	}
	if f.event == "" || f.service == "" {
		return fail("--service and --event belong together (see bridgerr test -h)")
	}
	// `--mock fixtures.json` (with a space) leaves the file as an argument.
	if len(rest) == 1 && f.mock.on && f.mock.file == "" {
		f.mock.file = rest[0]
	} else if len(rest) > 0 {
		return fail("unexpected argument %q: run scenario files without --service and --event", rest[0])
	}
	return runHook(&f, stdin, stdout, stderr)
}

// ---------------------------------------------------------------------------
// scenarios
// ---------------------------------------------------------------------------

func runScenarios(files []string, f *testFlags, stdout io.Writer) int {
	r := &scenario.Runner{
		ShowSecrets: f.showSecrets,
		Config:      sync.OnceValues(func() (*config.Config, error) { return config.Load(f.config) }),
	}
	p := newPrinter(stdout)
	all := struct {
		OK        bool               `json:"ok"`
		Scenarios []*scenario.Report `json:"scenarios"`
	}{OK: true}
	failed := 0
	for i, file := range files {
		rep := r.Run(context.Background(), file)
		all.Scenarios = append(all.Scenarios, rep)
		if !rep.OK {
			all.OK = false
			failed++
		}
		if !f.asJSON {
			if i > 0 {
				p.printf("\n")
			}
			p.scenario(rep, f.verbose)
		}
	}
	if f.asJSON {
		writeJSON(stdout, all)
	} else {
		p.printf("\n")
		switch passed := len(files) - failed; {
		case failed == 0:
			p.printf("%s\n", p.green(plural(passed, "scenario")+" passed"))
		case passed == 0:
			p.printf("%s\n", p.red(plural(failed, "scenario")+" failed"))
		default:
			p.printf("%s, %d passed\n", p.red(plural(failed, "scenario")+" failed"), passed)
		}
	}
	if !all.OK {
		return 1
	}
	return 0
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func (p *printer) scenario(rep *scenario.Report, verbose bool) {
	title := p.bold(rep.File)
	if rep.Name != "" {
		title += "  " + rep.Name
	}
	p.printf("%s\n", title)
	for _, problem := range rep.Problems {
		p.printf("  %s  %s\n", p.red("FAIL"), strings.ReplaceAll(problem, "\n", "\n        "))
	}
	width := 0
	for _, st := range rep.Steps {
		width = max(width, len(st.Run))
	}
	for _, st := range rep.Steps {
		p.step(st, width, verbose)
	}
	for _, w := range rep.Warnings {
		p.printf("  %s  %s\n", p.yellow("warn"), w)
	}
}

func (p *printer) step(st *scenario.StepReport, width int, verbose bool) {
	label := fmt.Sprintf("%-*s", width, st.Run)
	if st.Skipped != "" {
		p.printf("  %s  %s  %s\n", p.dim("skip"), p.dim(label), p.dim(st.Skipped))
		return
	}
	mark := p.green("ok  ")
	if !st.OK {
		mark = p.red("FAIL")
	}
	var notes []string
	if st.Name != "" {
		notes = append(notes, st.Name)
	}
	if st.Error != nil && st.Error.Expected && (st.Name == "" || verbose) {
		notes = append(notes, p.dim("refused: "+st.Error.Message))
	}
	notes = append(notes, p.dim(fmt.Sprintf("%d ms", st.DurationMS)))
	p.printf("  %s  %s  %s\n", mark, label, strings.Join(notes, "  "))
	if st.OK && !verbose {
		return
	}

	const in = "        "
	p.printf("\n")
	if st.Problem != "" {
		p.block(in, p.red(st.Problem))
		p.printf("\n")
	}
	var open *connector.MockCall
	for i := range st.Calls {
		if st.Calls[i].Unmatched {
			open = &st.Calls[i]
			break
		}
	}
	if open != nil {
		p.unmatched(in, *open, true)
		if st.Error != nil {
			p.frame(in, st.Error.Error)
		}
		p.printf("\n")
	} else if st.Error != nil && !st.Error.Expected {
		p.hookError(in, st.Error)
		if a := advice(st.Error.Error, true); a != "" {
			p.field(in, "next", a)
		}
		p.printf("\n")
	}
	for _, f := range st.Failures {
		p.printf("%s%s\n", in, p.bold(f.What))
		p.printf("%s  want  %s\n", in, p.green(f.Want))
		p.printf("%s  got   %s\n", in, p.red(f.Got))
	}
	if len(st.Failures) > 0 {
		p.printf("\n")
	}
	if verbose {
		p.link(in, st)
	}
	if len(st.Calls) > 0 {
		p.printf("%s%s\n", in, p.dim("calls"))
		p.calls(in+"  ", st.Calls)
		p.printf("\n")
	}
	p.logs(in, st.Logs, st.Warnings)
}

// link shows what the step left behind.
func (p *printer) link(in string, st *scenario.StepReport) {
	if len(st.Options) > 0 {
		p.field(in, "options", string(st.Options))
	}
	if l := st.Link; l != nil {
		p.field(in, "link", fmt.Sprintf("%s (%s)  state %s", l.ExternalID, l.Status, compact(l.State)))
		for _, it := range l.Info {
			p.field(in, "info", it.Label+": "+it.Value)
		}
	}
	for _, s := range st.Secrets {
		p.field(in, "secret", s.Label+": "+s.Value)
	}
	if st.Message != "" {
		p.field(in, "message", st.Message)
	}
	p.printf("\n")
}

func (p *printer) logs(in string, logs []sandbox.LogLine, warnings []string) {
	if len(logs) > 0 {
		p.printf("%s%s\n", in, p.dim("logs"))
		for _, l := range logs {
			p.printf("%s  %-4s %s\n", in, l.Level, strings.ReplaceAll(l.Msg, "\n", "\n"+in+"       "))
		}
		p.printf("\n")
	}
	for _, w := range warnings {
		p.printf("%s%s  %s\n\n", in, p.yellow("warning"), w)
	}
}

// ---------------------------------------------------------------------------
// one hook
// ---------------------------------------------------------------------------

type testLink struct {
	ExternalID string         `json:"externalId"`
	State      map[string]any `json:"state"`
	Status     string         `json:"status"`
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
	Error       *scenario.Error      `json:"error"`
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
	// A bare path, as in the documented `--user user.json`.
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
	if arg == "" {
		return nil, nil
	}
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

// hookLink builds ctx.link from the flags. Without any, a hook that needs an
// account gets one named after the user.
func hookLink(f *testFlags, hook string, user *store.User, stdin io.Reader) (*store.Link, error) {
	link := &store.Link{Status: store.StatusUnlinked, State: map[string]any{}}
	switch hook {
	case sandbox.HookOptions, sandbox.HookRegister, sandbox.HookFind:
	case sandbox.HookResume:
		link.Status, link.ExternalID = store.StatusSuspended, user.Username
	default:
		link.Status, link.ExternalID = store.StatusActive, user.Username
	}
	if f.link != "" {
		var tl testLink
		if err := decodeArg("link", f.link, stdin, &tl); err != nil {
			return nil, err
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
	if f.externalID != "" {
		link.ExternalID = f.externalID
	}
	if f.state != "" {
		link.State = map[string]any{}
		if err := decodeArg("state", f.state, stdin, &link.State); err != nil {
			return nil, err
		}
	}
	return link, nil
}

// hookConns opens the service's connections, or mocks for them.
func hookConns(f *testFlags, cfg *config.Config, sc *config.Service, rec *connector.Recorder, rep *testReport) (map[string]connector.Connector, func(), error) {
	conns := map[string]connector.Connector{}
	closeAll := func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	var fixtures connector.Fixtures
	if f.mock.file != "" {
		var err error
		if fixtures, err = connector.LoadFixtures(f.mock.file); err != nil {
			return nil, closeAll, fmt.Errorf("--mock: %w", err)
		}
		for name := range fixtures {
			known := false
			for _, b := range sc.Connections {
				known = known || b.Alias == name || b.Connection == name
			}
			if !known {
				return nil, closeAll, fmt.Errorf("--mock: %s has fixtures for %q, which is not a connection of service %s", f.mock.file, name, sc.ID)
			}
		}
	}
	for _, b := range sc.Connections {
		cc := cfg.Connections[b.Connection]
		if cc == nil {
			return nil, closeAll, fmt.Errorf("service %s uses connection %q, which is not defined", sc.ID, b.Connection)
		}
		if !f.mock.on {
			c, err := connector.Open(cc)
			if err != nil {
				return nil, closeAll, fmt.Errorf("connection %s: %w", b.Connection, err)
			}
			conns[b.Alias] = connector.Record(b.Alias, c, rec)
			rep.Connections[b.Alias] = cc.Type + " " + c.Target()
			continue
		}
		fx := fixtures[b.Alias]
		if fx == nil {
			fx = fixtures[b.Connection]
		}
		fx = fx.Join(nil)
		// A fixtures file is the whole truth about the app. Without one the
		// answers are made up anyway.
		fx.Strict = f.mock.file != ""
		if cc.Type == config.ConnHTTP {
			conns[b.Alias] = connector.NewMockHTTP(b.Alias, fx, rec)
		} else {
			conns[b.Alias] = connector.NewMockSQL(b.Alias, cc.Type, fx, rec)
		}
		rep.Connections[b.Alias] = "mock " + cc.Type
	}
	return conns, closeAll, nil
}

// hookKeys checks the signing keys. With mocks, a key that cannot be read (no
// credentials on a development machine) is replaced by a stand-in.
func hookKeys(sc *config.Service, mocked bool, rep *testReport) error {
	names := make([]string, 0, len(sc.Keys))
	for name := range sc.Keys {
		names = append(names, name)
	}
	sort.Strings(names)
	keys := map[string]*config.Secret{}
	for _, name := range names {
		k := sc.Keys[name]
		v, err := k.Resolve()
		if err == nil && v == "" {
			err = errors.New("is empty")
		}
		if err != nil {
			if !mocked {
				return fmt.Errorf("key %s: %w (%s)", name, err, k.Source())
			}
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("key %q could not be read (%s); signing with a stand-in key", name, k.Source()))
			l := config.NewLiteralSecret(scenario.StandInKey(name))
			k = &l
		}
		keys[name] = k
	}
	sc.Keys = keys
	return nil
}

func runHook(f *testFlags, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "bridgerr test: "+format+"\n", a...)
		return 2
	}
	if err := scenario.CheckEvent(f.event); err != nil {
		return fail("--event: %v", err)
	}
	hook, action := scenario.SplitEvent(f.event)
	if f.input != "" && hook != sandbox.HookAction {
		return fail("--input only applies to action events")
	}

	cfg, err := config.Load(f.config)
	if err != nil {
		return fail("%v", err)
	}
	found := cfg.Services.Get(f.service)
	if found == nil {
		ids := make([]string, 0, len(cfg.Services))
		for _, s := range cfg.Services {
			ids = append(ids, s.ID)
		}
		return fail("no service %q in %s (services: %s)", f.service, f.config, strings.Join(ids, ", "))
	}
	sc := *found
	if f.timeout != "" {
		d, err := config.ParseDuration(f.timeout)
		if err != nil || d <= 0 {
			return fail("--timeout: invalid duration %q", f.timeout)
		}
		sc.Timeout = config.Duration(d)
	}

	// --- inputs ----------------------------------------------------------------
	user := scenario.SampleUser()
	if f.user != "" {
		var given scenario.User
		if err := decodeArg("user", f.user, stdin, &given); err != nil {
			return fail("%v", err)
		}
		given.Apply(user)
	}
	user = scenario.WithClaims(user)
	link, err := hookLink(f, hook, user, stdin)
	if err != nil {
		return fail("%v", err)
	}
	var input map[string]any
	if f.input != "" {
		if err := decodeArg("input", f.input, stdin, &input); err != nil {
			return fail("%v", err)
		}
	}
	options, err := rawObjectArg("options", f.options, stdin)
	if err != nil {
		return fail("%v", err)
	}
	prev, err := rawObjectArg("prev-options", f.prevOptions, stdin)
	if err != nil {
		return fail("%v", err)
	}

	// --- the service -------------------------------------------------------------
	rep := &testReport{
		Service: sc.ID, Script: sc.ScriptPath, Event: f.event, Result: json.RawMessage("null"),
		User:        sandbox.UserData{Sub: user.Sub, Username: user.Username, Email: user.Email, EmailVerified: user.EmailVerified, Name: user.Name, Groups: user.Groups, Active: user.Active, Claims: user.Claims},
		Connections: map[string]string{}, Warnings: []string{}, Logs: []sandbox.LogLine{},
	}
	rec := &connector.Recorder{}
	conns, closeConns, err := hookConns(f, cfg, &sc, rec, rep)
	defer closeConns()
	if err != nil {
		return fail("%v", err)
	}
	if err := hookKeys(&sc, f.mock.on, rep); err != nil {
		return fail("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*cfg.HookTimeout(&sc)+30*time.Second)
	defer cancel()
	e, svc := scenario.OpenService(ctx, cfg, &sc, conns)
	if svc.LoadErr != nil {
		p := newPrinter(stderr)
		p.printf("bridgerr test: %s does not load\n", nearPath(sc.ScriptPath))
		var le *sandbox.LoadError
		if errors.As(svc.LoadErr, &le) {
			for _, problem := range le.Problems {
				p.block("  ", problem)
			}
		} else {
			p.block("  ", svc.LoadErr.Error())
		}
		return 1
	}

	// --- the hook ------------------------------------------------------------------
	run := engine.HookRun{Hook: hook, Action: action, User: user, Link: link, Options: options}
	switch hook {
	case sandbox.HookOptions:
	case sandbox.HookAction:
		def := svc.Adapter.Action(action)
		if def == nil {
			ids := make([]string, 0, len(svc.Adapter.Actions))
			for _, d := range svc.Adapter.Actions {
				ids = append(ids, d.ID)
			}
			return fail("the script has no action %q (actions: %s)", action, strings.Join(ids, ", "))
		}
		if run.Input, err = def.ValidateInput(input); err != nil {
			fmt.Fprintf(stderr, "bridgerr test: invalid --input: %v\n", err)
			return 1
		}
	default:
		if !svc.Adapter.Has(hook) {
			return fail("the script does not export %s (exports: %s)", hook, strings.Join(svc.Adapter.Hooks, ", "))
		}
	}
	if hook == sandbox.HookUpdate {
		if run.Options == nil {
			// Only to default prevOptions; a failure here repeats in the run.
			if opts, _, out := e.Options(ctx, svc, user); out.Err == nil {
				run.Options = opts
			}
		}
		if run.PrevOptions = prev; prev == nil {
			run.PrevOptions = run.Options
		}
	}
	out := e.RunHook(ctx, svc, run)

	// --- the report ------------------------------------------------------------------
	rep.Options, rep.PrevOptions, rep.Input = out.Options, run.PrevOptions, run.Input
	if hook != sandbox.HookOptions {
		rep.Link = &sandbox.LinkData{ExternalID: link.ExternalID, State: link.State, Status: link.Status}
	}
	rep.Logs = append(rep.Logs, out.Logs...)
	rep.DurationMS = out.Duration.Milliseconds()
	rep.Result = maskResult(out.Result, f.showSecrets)
	if out.Summary != nil {
		rep.Warnings = append(rep.Warnings, out.Summary.Warnings...)
	}
	rep.Calls = rec.Calls()
	if !f.showSecrets {
		for i := range rep.Calls {
			rep.Calls[i] = scenario.RedactCall(rep.Calls[i], out.Outcome)
		}
	}
	unmatched := false
	for _, c := range rep.Calls {
		unmatched = unmatched || c.Unmatched
	}
	rep.Error = scenario.NewError(out.Err)
	rep.OK = rep.Error == nil && !unmatched

	if f.asJSON {
		writeJSON(stdout, rep)
	} else {
		newPrinter(stdout).hook(rep, f)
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

func indentJSON(raw json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return string(raw)
	}
	return buf.String()
}

func (p *printer) hook(rep *testReport, f *testFlags) {
	p.printf("%s  %s\n\n", p.bold(rep.Event), p.dim(rep.Service+"  "+nearPath(rep.Script)))
	p.field("  ", "user", fmt.Sprintf("%s <%s>  groups %s", rep.User.Username, rep.User.Email, strings.Join(rep.User.Groups, ", ")))
	if l := rep.Link; l != nil {
		text := l.Status
		if l.ExternalID != "" {
			text = fmt.Sprintf("%s (%s)  state %s", l.ExternalID, l.Status, compact(l.State))
		}
		p.field("  ", "link", text)
	}
	names := make([]string, 0, len(rep.Connections))
	for name := range rep.Connections {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p.field("  ", "conn", name+"  "+rep.Connections[name])
	}
	if len(rep.Options) > 0 && rep.Event != sandbox.HookOptions {
		p.field("  ", "options", string(rep.Options))
	}
	if len(rep.PrevOptions) > 0 {
		p.field("  ", "before", string(rep.PrevOptions))
	}
	if len(rep.Input) > 0 {
		p.field("  ", "input", compact(rep.Input))
	}
	p.printf("\n")
	if len(rep.Calls) > 0 {
		p.printf("  %s\n", p.dim("calls"))
		p.calls("    ", rep.Calls)
		p.printf("\n")
	}
	p.logs("  ", rep.Logs, rep.Warnings)

	for _, c := range rep.Calls {
		if c.Unmatched {
			p.printf("%s in %d ms: a call on %s has no fixture\n\n", p.red("FAIL"), rep.DurationMS, c.Conn)
			p.unmatched("  ", c, !strings.HasSuffix(f.mock.file, ".json"))
			if rep.Error != nil {
				p.frame("  ", rep.Error.Error)
			}
			return
		}
	}
	if rep.Error != nil {
		p.printf("%s in %d ms\n\n", p.red("FAIL"), rep.DurationMS)
		p.hookError("  ", rep.Error)
		if a := advice(rep.Error.Error, false); a != "" {
			p.field("  ", "next", a)
		}
		return
	}
	p.printf("%s in %d ms\n\n", p.green("ok"), rep.DurationMS)
	p.block("  ", indentJSON(rep.Result))
	if bytes.Contains(rep.Result, []byte("[hidden: ")) {
		p.printf("\n  %s\n", p.dim("one-time secrets are masked; --show-secrets prints them"))
	}
}
