package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// Runner runs scenario files.
type Runner struct {
	// Config loads the bridgerr config for scenarios that name a service.
	Config func() (*config.Config, error)
	// ShowSecrets keeps one-time secrets and generated values readable.
	ShowSecrets bool
}

// OpenService loads one service of cfg into an engine without a store. conns
// maps the names the script sees to connectors. sc must be a copy the caller
// can spare.
func OpenService(ctx context.Context, cfg *config.Config, sc *config.Service, conns map[string]connector.Connector) (*engine.Engine, *engine.Service) {
	// An adapter is tested while it is being written. Whether it has the hooks
	// the on_revoke policy needs is for `bridgerr validate` to say.
	sc.OnRevoke = config.OnRevokeIgnore
	one := *cfg
	one.Services = config.ServiceList{sc}
	reg := connector.NewRegistry()
	for _, b := range sc.Connections {
		if c := conns[b.Alias]; c != nil {
			reg.Set(b.Connection, c)
		}
	}
	rt := sandbox.New(int64(cfg.Runtime.MemoryLimit), cfg.Runtime.Timeout.Std())
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := engine.New(ctx, &one, nil, rt, reg, quiet)
	svc := e.Service(sc.ID)
	for alias, c := range conns { // two aliases may share one connection
		svc.Conns[alias] = c
	}
	return e, svc
}

// StandInKey is the signing key used where the real one is not available.
func StandInKey(name string) string { return "bridgerr-test-key:" + name }

// run is the state carried through one scenario.
type run struct {
	*Runner
	file *File
	rep  *Report
	e    *engine.Engine
	svc  *engine.Service
	// types holds the type of every connection by alias, memory the real
	// databases among them.
	types  map[string]string
	memory map[string]*connector.MemorySQLite

	user *store.User
	link *store.Link
}

// Run executes a scenario file. It always returns a report.
func (r *Runner) Run(ctx context.Context, path string) *Report {
	start := time.Now()
	rep := &Report{File: path, Problems: []string{}, Warnings: []string{}, Connections: map[string]string{}, Steps: []*StepReport{}}
	defer func() { rep.DurationMS = time.Since(start).Milliseconds() }()
	f, err := Load(path)
	if err != nil {
		rep.Problems = append(rep.Problems, strings.Split(err.Error(), "\n")...)
		return rep
	}
	rep.Name = f.Name
	s := &run{Runner: r, file: f, rep: rep, types: map[string]string{}, memory: map[string]*connector.MemorySQLite{}}
	defer s.close()
	if err := s.open(ctx); err != nil {
		var le *sandbox.LoadError
		if errors.As(err, &le) {
			rep.Problems = append(rep.Problems, le.Problems...)
		} else {
			rep.Problems = append(rep.Problems, err.Error())
		}
		return rep
	}
	s.steps(ctx)
	return rep
}

func (s *run) close() {
	for _, m := range s.memory {
		_ = m.Close()
	}
}

// service returns the config the scenario runs with: the real one narrowed to
// a service, or one made up around the script.
func (s *run) service(ctx context.Context) (*config.Config, *config.Service, error) {
	f := s.file
	if f.Service != "" {
		cfg, err := s.Config()
		if err != nil {
			return nil, nil, fmt.Errorf("service: %w", err)
		}
		found := cfg.Services.Get(f.Service)
		if found == nil {
			return nil, nil, fmt.Errorf("service: there is no %q in %s", f.Service, cfg.Path)
		}
		sc := *found
		sc.Connections = append(config.Bindings(nil), found.Connections...)
		for _, b := range sc.Connections {
			if c := cfg.Connections[b.Connection]; c != nil {
				s.types[b.Alias] = c.Type
			}
		}
		return cfg, &sc, nil
	}

	path := f.resolve(f.Script)
	cfg := &config.Config{
		Path: f.Path, Dir: filepath.Dir(f.Path),
		Runtime:     config.Runtime{Timeout: config.Duration(10 * time.Second), MemoryLimit: 32 << 20},
		Connections: map[string]*config.Connection{},
	}
	id := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	sc := &config.Service{ID: id, Name: id, Script: path, ScriptPath: path}
	if _, err := os.Stat(path); err != nil {
		return nil, nil, fmt.Errorf("script: %w", err)
	}
	a, err := sandbox.New(int64(cfg.Runtime.MemoryLimit), cfg.Runtime.Timeout.Std()).LoadAdapter(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	for alias, typ := range requiredConnections(a) {
		s.types[alias] = typ
	}
	for alias, c := range f.Connections {
		switch {
		case c.Type != "":
			s.types[alias] = c.Type
		case c.inMemory():
			s.types[alias] = config.ConnSQLite
		}
	}
	for alias := range f.Fixtures.Fixtures {
		if s.types[alias] == "" {
			if fx := f.Fixtures.Fixtures[alias]; fx != nil && len(fx.Request) > 0 {
				s.types[alias] = config.ConnHTTP
			}
		}
	}
	for alias := range s.types {
		sc.Connections = append(sc.Connections, config.Binding{Alias: alias, Connection: alias})
	}
	sort.Slice(sc.Connections, func(i, j int) bool { return sc.Connections[i].Alias < sc.Connections[j].Alias })
	sc.Keys = map[string]*config.Secret{}
	for _, name := range requiredKeys(a) {
		k := config.NewLiteralSecret(StandInKey(name))
		sc.Keys[name] = &k
	}
	return cfg, sc, nil
}

func (s *run) open(ctx context.Context) error {
	f := s.file
	cfg, sc, err := s.service(ctx)
	if err != nil {
		return err
	}
	s.rep.Script = sc.ScriptPath

	settings := map[string]any{}
	for _, from := range []map[string]any{sc.Settings, f.Settings} {
		for k, v := range from {
			settings[k] = v
		}
	}
	sc.Settings = settings
	if f.URL != "" {
		sc.URL = f.URL
	}
	keys := map[string]*config.Secret{}
	for name, k := range sc.Keys {
		// Nothing leaves the process, so a key this machine does not hold is
		// not worth failing over.
		if _, err := k.Resolve(); err != nil || !k.IsSet() {
			l := config.NewLiteralSecret(StandInKey(name))
			k = &l
		}
		keys[name] = k
	}
	for name, v := range f.Keys {
		k := config.NewLiteralSecret(v)
		keys[name] = &k
	}
	sc.Keys = keys

	if err := s.checkConnNames(); err != nil {
		return err
	}
	conns := map[string]connector.Connector{}
	one := *cfg
	one.Connections = map[string]*config.Connection{}
	for i, b := range sc.Connections {
		typ := s.types[b.Alias]
		c := f.Connections[b.Alias]
		s.rep.Connections[b.Alias] = "mock " + typ
		if c.inMemory() {
			if typ != config.ConnSQLite {
				return fmt.Errorf("connections.%s: schema and seed create an SQLite database, but the adapter wants %s", b.Alias, typ)
			}
			db, err := f.OpenDatabase(ctx, b.Alias)
			if err != nil {
				return err
			}
			s.memory[b.Alias] = db
			s.rep.Connections[b.Alias] = "in-memory sqlite"
		}
		// Every alias gets a connection of its own here, so that a type
		// chosen in the scenario reaches the check of the adapter's requires.
		sc.Connections[i].Connection = b.Alias
		one.Connections[b.Alias] = &config.Connection{Name: b.Alias, Type: typ}
		conns[b.Alias] = connector.NewMockSQL(b.Alias, typ, nil, &connector.Recorder{})
	}
	s.e, s.svc = OpenService(ctx, &one, sc, conns)
	var le *sandbox.LoadError
	if errors.As(s.svc.LoadErr, &le) {
		for i, p := range le.Problems {
			le.Problems[i] = f.inScenario(sc.ID, p)
		}
	}
	if s.svc.LoadErr != nil {
		return s.svc.LoadErr
	}
	_, warnings := engine.CheckRequires(&one, sc, s.svc.Adapter)
	for _, w := range warnings {
		s.rep.Warnings = append(s.rep.Warnings, f.inScenario(sc.ID, w))
	}

	s.user = SampleUser()
	f.User.Apply(s.user)
	if f.Link != nil {
		return s.adopt(ctx)
	}
	return nil
}

// adopt starts the scenario from the account under link:.
func (s *run) adopt(ctx context.Context) error {
	l := s.file.Link
	s.link = &store.Link{ExternalID: l.ExternalID, State: l.State, Status: l.Status}
	if s.link.State == nil {
		s.link.State = map[string]any{}
	}
	if l.Options != nil {
		raw, err := json.Marshal(l.Options)
		if err != nil {
			return fmt.Errorf("link.options: %w", err)
		}
		opts, err := engine.CanonicalOptions(raw)
		s.applied(opts)
		return err
	}
	opts, _, out := s.e.Options(ctx, s.svc, WithClaims(s.user))
	if out.Err != nil {
		return fmt.Errorf("options(user) failed for the starting user: %w", out.Err)
	}
	s.applied(opts)
	return nil
}

// applied notes the options the app has now.
func (s *run) applied(opts json.RawMessage) {
	s.link.LastOptions, s.link.OptionsHash = opts, engine.HashOptions(opts)
}

// checkConnNames reports names in the file that no connection answers to. A
// typo there would otherwise pass as "no fixtures".
func (s *run) checkConnNames() error {
	aliases := make([]string, 0, len(s.types))
	for alias, typ := range s.types {
		if typ == "" {
			return fmt.Errorf("connections.%s: say what it is, e.g. connections: { %s: { type: postgres } }", alias, alias)
		}
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)
	known := func(where, name string) error {
		if _, ok := s.types[name]; ok {
			return nil
		}
		if len(aliases) == 0 {
			return fmt.Errorf("%s: the adapter does not say what connection %q is; add connections: { %s: { type: postgres } }", where, name, name)
		}
		return fmt.Errorf("%s: there is no connection %q (%s)", where, name, strings.Join(aliases, ", "))
	}
	for name := range s.file.Connections {
		if err := known("connections", name); err != nil {
			return err
		}
	}
	for name := range s.file.Fixtures.Fixtures {
		if err := known("fixtures", name); err != nil {
			return err
		}
	}
	for _, st := range s.file.expand() {
		where := fmt.Sprintf("line %d: ", st.line)
		for name := range st.Fixtures.Fixtures {
			if err := known(where+"fixtures", name); err != nil {
				return err
			}
			if s.file.Connections[name].inMemory() {
				return fmt.Errorf("%sfixtures: %s is an in-memory database and answers for itself; change it with before: SQL", where, name)
			}
		}
		if st.Expect == nil {
			continue
		}
		for _, c := range st.Expect.Calls {
			if c.Conn == "" {
				continue
			}
			if err := known(where+"expect.calls", c.Conn); err != nil {
				return err
			}
		}
	}
	return nil
}

// database returns the in-memory database SQL in the scenario refers to.
func (s *run) database(name string) (*connector.MemorySQLite, error) {
	if name != "" {
		if db := s.memory[name]; db != nil {
			return db, nil
		}
		return nil, fmt.Errorf("%s is not an in-memory database; give it a schema under connections", name)
	}
	switch len(s.memory) {
	case 0:
		return nil, errors.New("there is no in-memory database; give a sqlite connection a schema under connections")
	case 1:
		for _, db := range s.memory {
			return db, nil
		}
	}
	return nil, errors.New("there is more than one in-memory database; say which one")
}

func (s *run) steps(ctx context.Context) {
	stopped := ""
	for _, st := range s.file.expand() {
		sr := &StepReport{Run: st.Run, Name: st.Name}
		s.rep.Steps = append(s.rep.Steps, sr)
		if stopped != "" {
			sr.Skipped = "not run after " + stopped + " failed"
			sr.Link = reportLink(s.link)
			continue
		}
		goOn := s.step(ctx, st, sr)
		sr.Link = reportLink(s.link)
		sr.OK = sr.Problem == "" && len(sr.Failures) == 0 && (sr.Error == nil || sr.Error.Expected)
		if !goOn {
			stopped = st.Run
		}
	}
	s.rep.OK = true
	for _, sr := range s.rep.Steps {
		s.rep.OK = s.rep.OK && (sr.OK || sr.Skipped != "")
	}
	if !s.rep.OK {
		return
	}
	aliases := make([]string, 0, len(s.file.Fixtures.Fixtures))
	for alias := range s.file.Fixtures.Fixtures {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)
	for _, alias := range aliases {
		for _, u := range s.file.Fixtures.Fixtures[alias].Unused() {
			s.rep.Warnings = append(s.rep.Warnings, fmt.Sprintf("fixtures.%s: %s never answered a call", alias, u))
		}
	}
}

// step runs one step and reports whether the ones after it still make sense.
func (s *run) step(ctx context.Context, st *Step, sr *StepReport) bool {
	hook, action := st.hook()
	a := s.svc.Adapter
	var def *sandbox.ActionDef
	switch hook {
	case sandbox.HookOptions:
	case sandbox.HookAction:
		if def = a.Action(action); def == nil {
			sr.Problem = "the adapter has no action " + action + actionList(a)
			return false
		}
	default:
		if a.Has(hook) {
			break
		}
		if st.optional && hook != sandbox.HookRegister {
			sr.Skipped = "the adapter has no " + hook + " hook"
			return true
		}
		sr.Problem = fmt.Sprintf("the adapter has no %s hook (it has %s)", hook, strings.Join(a.Hooks, ", "))
		return false
	}

	st.User.Apply(s.user)
	if st.changeUser && s.link.Linked() {
		if !s.changeUser(ctx) {
			sr.Skipped = "options(user) stays the same when username, email and name change"
			return true
		}
	}
	for name, sql := range st.Before {
		db, err := s.database(name)
		if err == nil {
			err = db.Script(ctx, sql)
		}
		if err != nil {
			sr.Problem = "before: " + err.Error()
			return false
		}
	}

	hr := engine.HookRun{Hook: hook, Action: action, User: WithClaims(s.user), Link: s.link}
	if hook == sandbox.HookRegister || hook == sandbox.HookFind {
		hr.Link = nil
	}
	if why := s.blocked(hook); why != "" {
		sr.Problem = why
		return false
	}
	if hook == sandbox.HookUpdate {
		hr.PrevOptions = s.link.LastOptions
		sr.PrevOptions = hr.PrevOptions
		opts, hash, out := s.e.Options(ctx, s.svc, hr.User)
		if out.Err == nil && !engine.UpdateDue(s.link, hash) {
			sr.Problem = "options(user) returned what is already applied, so bridgerr would not run update. " +
				"Change the user in this step, e.g. user: { email: new@example.com }"
			return false
		}
		engine.StartUpdate(s.link, opts, hash)
	}
	if def != nil {
		clean, err := def.ValidateInput(st.Input)
		if err != nil {
			return s.inputRefused(st, sr, err)
		}
		hr.Input = clean
	}

	rec := &connector.Recorder{}
	s.connect(st, rec)
	out := s.e.RunHook(ctx, s.svc, hr)
	s.fill(sr, out, rec)
	return s.judge(ctx, st, sr, hook, out, rec.Calls())
}

// connect gives the hook its connections: recorded databases, and mocks with
// the step's fixtures in front of the file's.
func (s *run) connect(st *Step, rec *connector.Recorder) {
	for alias, typ := range s.types {
		if db := s.memory[alias]; db != nil {
			s.svc.Conns[alias] = connector.Record(alias, db, rec)
			continue
		}
		fx := st.Fixtures.Fixtures[alias].Join(s.file.Fixtures.Fixtures[alias])
		fx.Strict = true
		if typ == config.ConnHTTP {
			s.svc.Conns[alias] = connector.NewMockHTTP(alias, fx, rec)
		} else {
			s.svc.Conns[alias] = connector.NewMockSQL(alias, typ, fx, rec)
		}
	}
}

// blocked says why the engine would not run the hook on the link as it is.
func (s *run) blocked(hook string) string {
	l := s.link
	switch hook {
	case sandbox.HookOptions:
		return ""
	case sandbox.HookRegister, sandbox.HookFind:
		if l.Linked() {
			return fmt.Sprintf("the user already has the account %s, and bridgerr runs %s only for users without one", l.ExternalID, hook)
		}
		return ""
	}
	if !l.Linked() {
		return "there is no account yet. Put a register step first, or start from an existing account with link: { externalId: … }"
	}
	suspended := l.Status == store.StatusSuspended
	switch {
	case hook == sandbox.HookResume && !suspended:
		return "the account is not suspended, so there is nothing to resume"
	case hook == sandbox.HookSuspend && suspended:
		return "the account is already suspended"
	case hook == sandbox.HookUpdate && suspended:
		return "the account is suspended, and bridgerr resumes it before it updates it. Put a resume step first"
	case hook == sandbox.HookAction && !engine.ActionsAllowed(l):
		switch l.ErrorKind {
		case engine.ErrKindUpdate:
			return "bridgerr offers no actions after a failed update. Put an update step that succeeds first"
		case engine.ErrKindMissing:
			return "bridgerr offers no actions once a hook found the account gone. Put a status step that finds it first"
		}
		return "actions need an active account, but this one is " + l.Status
	}
	return ""
}

// changeUser picks the change a lifecycle's update step runs with: the email
// and name, and the username only when options(user) ignores both.
func (s *run) changeUser(ctx context.Context) bool {
	u := *s.user
	u.Name += " Changed"
	u.Email = "changed." + u.Email
	for {
		_, hash, out := s.e.Options(ctx, s.svc, WithClaims(&u))
		// A failing mapping is worth running into: the step reports it.
		if out.Err != nil || engine.UpdateDue(s.link, hash) {
			s.user = &u
			return true
		}
		if u.Username != s.user.Username {
			return false
		}
		u.Username += "2"
	}
}

func (s *run) fill(sr *StepReport, out *engine.HookOutcome, rec *connector.Recorder) {
	u := WithClaims(s.user)
	sr.User = &sandbox.UserData{Sub: u.Sub, Username: u.Username, Email: u.Email, EmailVerified: u.EmailVerified, Name: u.Name, Groups: u.Groups, Active: u.Active, Claims: u.Claims}
	sr.Options = out.Options
	sr.Logs = out.Logs
	sr.DurationMS = out.Duration.Milliseconds()
	sr.Error = NewError(out.Err)
	sr.Calls = rec.Calls()
	if !s.ShowSecrets {
		for i := range sr.Calls {
			sr.Calls[i] = RedactCall(sr.Calls[i], out.Outcome)
		}
	}
	if out.Summary != nil {
		sr.Message = out.Summary.Message
		sr.Secrets = maskSecrets(out.Summary.Secrets, s.ShowSecrets)
		sr.Warnings = out.Summary.Warnings
	}
}

// inputRefused handles input the host rejects before the action runs. The
// portal shows such a message next to the form, like a UserError.
func (s *run) inputRefused(st *Step, sr *StepReport, err error) bool {
	if e := st.Expect; e != nil && e.UserError != nil {
		if f := matchText("userError", *e.UserError, err.Error()); f != nil {
			sr.Failures = append(sr.Failures, *f)
		}
		return true
	}
	sr.Problem = "input: " + err.Error()
	return false
}

// judge moves the link on and holds the step to its expectations. calls are
// those of the report before their secrets were masked.
func (s *run) judge(ctx context.Context, st *Step, sr *StepReport, hook string, out *engine.HookOutcome, calls []connector.MockCall) bool {
	want := st.Expect
	if want == nil {
		want = &Expect{}
	}
	fail := func(f *Failure) {
		if f != nil {
			sr.Failures = append(sr.Failures, *f)
		}
	}
	for _, c := range sr.Calls {
		if c.Unmatched {
			// Whatever the hook made of the error, it did not run as written.
			sr.Problem = "a call on " + c.Conn + " has no fixture"
			return false
		}
	}

	refused := want.UserError != nil || want.Error != nil
	switch {
	case out.Err != nil:
		if s.link != nil {
			engine.HookFailed(s.link, hook, out.Err)
		}
		isUser := out.Err.Kind == sandbox.KindUser
		switch {
		case want.UserError != nil && isUser:
			fail(matchText("userError", *want.UserError, out.Err.Message))
		case want.Error != nil && !isUser:
			fail(matchText("error", *want.Error, out.Err.Message))
		default:
			return false
		}
		sr.Error.Expected = true
	case refused:
		s.apply(hook, out)
		text := want.UserError
		what := "userError"
		if text == nil {
			text, what = want.Error, "error"
		}
		fail(&Failure{What: what, Want: show(*text), Got: "the hook succeeded"})
		return false
	default:
		s.apply(hook, out)
	}

	goOn := true
	if out.Summary != nil {
		goOn = s.checkResult(want, sr, hook, out.Summary, fail)
	}
	if want.Options != nil {
		var got map[string]any
		_ = json.Unmarshal(out.Options, &got)
		sr.Failures = append(sr.Failures, matchMap("options", want.Options, got, matchValue)...)
	}
	for _, q := range want.SQL {
		sr.Failures = append(sr.Failures, s.checkSQL(ctx, q)...)
	}
	for _, f := range matchCalls(want.Calls, calls) {
		if !s.ShowSecrets {
			f.What, f.Got = out.Redact(f.What), out.Redact(f.Got)
		}
		fail(&f)
	}
	for alias, fx := range st.Fixtures.Fixtures {
		for _, u := range fx.Unused() {
			fail(&Failure{What: "fixtures." + alias, Want: u + " to answer a call", Got: "no call reached it"})
		}
	}
	return goOn
}

// checkResult compares what the hook returned, and the link it left behind.
func (s *run) checkResult(want *Expect, sr *StepReport, hook string, sum *engine.ResultSummary, fail func(*Failure)) bool {
	goOn := true
	l := s.link
	if hook == sandbox.HookFind {
		l = &store.Link{}
		sum.Apply(l)
	}
	if l == nil {
		l = &store.Link{}
	}

	if want.Exists != nil || hook == sandbox.HookStatus {
		wantExists := want.Exists == nil || *want.Exists
		exists := sum.Exists != nil && *sum.Exists
		if hook == sandbox.HookFind {
			exists = l.ExternalID != ""
		}
		if exists != wantExists {
			fail(&Failure{What: "exists", Want: show(wantExists), Got: show(exists)})
			goOn = false
		}
	}
	if want.ExternalID != nil {
		fail(matchText("externalId", want.ExternalID, l.ExternalID))
	}
	if want.Info != nil {
		got := map[string]any{}
		for _, it := range l.Info {
			got[it.Label] = it.Value
		}
		sr.Failures = append(sr.Failures, matchMap("info", want.Info, got, func(what string, w, g any) *Failure {
			return matchText(what, w, g.(string))
		})...)
	}
	sr.Failures = append(sr.Failures, matchMap("state", want.State, l.State, matchValue)...)
	if want.Secrets != nil && *want.Secrets != len(sum.Secrets) {
		fail(&Failure{What: "secrets", Want: show(*want.Secrets), Got: show(len(sum.Secrets))})
	}
	if want.Message != nil {
		fail(matchText("message", *want.Message, sum.Message))
	}
	return goOn
}

func (s *run) checkSQL(ctx context.Context, q *SQLExpect) []Failure {
	db, err := s.database(q.Conn)
	if err == nil {
		var res *connector.Result
		if res, err = db.Query(ctx, q.Query, nil); err == nil {
			return matchRows("sql", q.Rows, res.Rows)
		}
	}
	return []Failure{{What: "sql", Want: rowsText(q.Rows), Got: err.Error()}}
}

// apply is what the engine does to the link after a hook succeeded.
func (s *run) apply(hook string, out *engine.HookOutcome) {
	switch hook {
	case sandbox.HookOptions, sandbox.HookFind:
		return
	case sandbox.HookDelete:
		s.link = nil
		return
	case sandbox.HookRegister:
		s.link = &store.Link{State: map[string]any{}}
		s.applied(out.Options)
	case sandbox.HookUpdate:
		s.applied(out.Options)
	case sandbox.HookStatus:
		if !*out.Summary.Exists {
			s.link.Status, s.link.ErrorKind = store.StatusError, engine.ErrKindMissing
			return
		}
	}
	out.Summary.Apply(s.link)
	switch hook {
	case sandbox.HookSuspend:
		s.link.Status, s.link.ErrorKind = store.StatusSuspended, ""
	case sandbox.HookRegister, sandbox.HookUpdate, sandbox.HookResume:
		s.link.Status, s.link.ErrorKind = store.StatusActive, ""
	case sandbox.HookStatus:
		if s.link.ErrorKind == engine.ErrKindMissing {
			s.link.Status, s.link.ErrorKind = store.StatusActive, ""
		}
	}
}

func actionList(a *sandbox.Adapter) string {
	if len(a.Actions) == 0 {
		return " (it has no actions)"
	}
	ids := make([]string, len(a.Actions))
	for i, d := range a.Actions {
		ids[i] = d.ID
	}
	return " (it has " + strings.Join(ids, ", ") + ")"
}
