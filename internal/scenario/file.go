// Package scenario runs adapter hooks outside the server, the way the engine
// would: one hook for `bridgerr test --event`, or several in order from a
// YAML file, with the link carried from step to step.
package scenario

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// File is one scenario file.
type File struct {
	Name string `yaml:"name"`
	// Script is the adapter, relative to the scenario file. Service names a
	// service of the config instead. Exactly one of them is set.
	Script  string `yaml:"script"`
	Service string `yaml:"service"`
	// URL, Settings and Keys stand in for the service's YAML. Next to
	// Service they override what the config says.
	URL      string            `yaml:"url"`
	Settings map[string]any    `yaml:"settings"`
	Keys     map[string]string `yaml:"keys"`

	User        *User                  `yaml:"user"`
	Link        *Link                  `yaml:"link"`
	Connections map[string]*Connection `yaml:"connections"`
	Fixtures    Fixtures               `yaml:"fixtures"`
	Steps       []*Step                `yaml:"steps"`

	// Path is where the file was read from.
	Path string `yaml:"-"`
}

// Connection says what a connection of the adapter is during the scenario.
type Connection struct {
	// Type is only needed when the adapter's `requires` does not settle it.
	Type string `yaml:"type"`
	// Schema is a file of SQL statements that turns the connection into a
	// real in-memory SQLite database. Seed is SQL that runs after it.
	Schema string `yaml:"schema"`
	Seed   string `yaml:"seed"`
}

func (c *Connection) inMemory() bool { return c != nil && (c.Schema != "" || c.Seed != "") }

// Fixtures is written inline or as the name of a --mock file.
type Fixtures struct {
	connector.Fixtures
	File string
}

func (f *Fixtures) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&f.File)
	}
	if err := checkKeys(n, &f.Fixtures); err != nil {
		return err
	}
	if err := n.Decode(&f.Fixtures); err != nil {
		return err
	}
	if err := f.Compile(); err != nil {
		return fmt.Errorf("line %d: fixtures: %w", n.Line, err)
	}
	return nil
}

// User is a partial user: fields left out keep their value.
type User struct {
	Sub      *string        `json:"sub" yaml:"sub"`
	Username *string        `json:"username" yaml:"username"`
	Email    *string        `json:"email" yaml:"email"`
	Verified *bool          `json:"emailVerified" yaml:"emailVerified"`
	Name     *string        `json:"name" yaml:"name"`
	Groups   []string       `json:"groups" yaml:"groups"`
	Active   *bool          `json:"active" yaml:"active"`
	Claims   map[string]any `json:"claims" yaml:"claims"`
}

// Apply writes the fields that are set onto u.
func (p *User) Apply(u *store.User) {
	if p == nil {
		return
	}
	for _, f := range []struct {
		to   *string
		from *string
	}{{&u.Sub, p.Sub}, {&u.Username, p.Username}, {&u.Email, p.Email}, {&u.Name, p.Name}} {
		if f.from != nil {
			*f.to = *f.from
		}
	}
	if p.Groups != nil {
		u.Groups = append([]string{}, p.Groups...)
		sort.Strings(u.Groups)
	}
	if p.Active != nil {
		u.Active = *p.Active
	}
	if p.Verified != nil {
		u.EmailVerified = *p.Verified
	}
	if p.Claims != nil {
		u.Claims = p.Claims
	}
}

// SampleUser is who a hook runs for unless told otherwise.
func SampleUser() *store.User {
	return &store.User{
		Sub: "00000000-0000-4000-8000-000000000001", Username: "testuser", Email: "testuser@example.com",
		EmailVerified: true, Name: "Test User", Groups: []string{"users"}, Active: true,
	}
}

// WithClaims returns u with the claims an identity provider would send for
// it, unless it has claims of its own.
func WithClaims(u *store.User) *store.User {
	if u.Claims != nil {
		return u
	}
	c := *u
	c.Claims = map[string]any{"sub": u.Sub, "preferred_username": u.Username, "email": u.Email, "email_verified": u.EmailVerified, "name": u.Name, "groups": u.Groups}
	return &c
}

// Link is an account that exists before the first step.
type Link struct {
	ExternalID string         `yaml:"externalId"`
	State      map[string]any `yaml:"state"`
	Status     string         `yaml:"status"`
	// Options are the options applied last, i.e. ctx.prevOptions of the next
	// update. Left out, they are options(user) of the starting user.
	Options map[string]any `yaml:"options"`
}

// Step runs one hook, or with Lifecycle a fixed series of them.
type Step struct {
	Name string `yaml:"name"`
	// Run is a hook name or action:ID.
	Run string `yaml:"run"`
	// Lifecycle runs the hooks of LifecycleHooks the adapter has. The map
	// refines single hooks and may be empty.
	Lifecycle map[string]*Step `yaml:"lifecycle"`

	// User changes the user from this step on.
	User *User `yaml:"user"`
	// Input is the submitted form of an action.
	Input map[string]any `yaml:"input"`
	// Before is SQL that changes the in-memory database first.
	Before SQLByConn `yaml:"before"`
	// Fixtures are tried before those of the file, for this step only.
	Fixtures Fixtures `yaml:"fixtures"`
	Expect   *Expect  `yaml:"expect"`

	line        int
	isLifecycle bool
	// optional skips the step when the adapter lacks the hook; changeUser
	// lets an update pick its own change when no user is given.
	optional, changeUser bool
}

// Expect lists what must hold after a step. Only what is written is checked.
type Expect struct {
	ExternalID any            `yaml:"externalId"`
	Info       map[string]any `yaml:"info"`
	State      map[string]any `yaml:"state"`
	Options    map[string]any `yaml:"options"`
	// Secrets is how many one-time secrets the hook returned.
	Secrets *int    `yaml:"secrets"`
	Message *string `yaml:"message"`
	Exists  *bool   `yaml:"exists"`
	// UserError and Error make the step expect a failure: a UserError with
	// this text, or any other error.
	UserError *string    `yaml:"userError"`
	Error     *string    `yaml:"error"`
	SQL       SQLExpects `yaml:"sql"`
	// Calls are calls the hook has to make, in this order.
	Calls []*CallExpect `yaml:"calls"`
}

// SQLExpect checks the in-memory database after a step.
type SQLExpect struct {
	// Conn is only needed with more than one in-memory database.
	Conn  string           `yaml:"conn"`
	Query string           `yaml:"query"`
	Rows  []map[string]any `yaml:"rows"`
}

// SQLExpects is written as one check or a list of them.
type SQLExpects []*SQLExpect

func (s *SQLExpects) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.MappingNode {
		n = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Line: n.Line, Content: []*yaml.Node{n}}
	}
	var list []*SQLExpect
	if err := checkKeys(n, &list); err != nil {
		return err
	}
	if err := n.Decode(&list); err != nil {
		return err
	}
	*s = list
	return nil
}

// SQLByConn is written as SQL, or as a mapping of connection to SQL when the
// adapter has more than one database.
type SQLByConn map[string]string

func (s *SQLByConn) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*s = SQLByConn{"": n.Value}
		return nil
	}
	var m map[string]string
	if err := n.Decode(&m); err != nil {
		return err
	}
	*s = m
	return nil
}

const lifecycle = "lifecycle"

// LifecycleHooks are the steps of the lifecycle shorthand, in order.
var LifecycleHooks = []string{
	sandbox.HookRegister, sandbox.HookStatus, sandbox.HookUpdate,
	sandbox.HookSuspend, sandbox.HookResume, sandbox.HookDelete,
}

func (s *Step) UnmarshalYAML(n *yaml.Node) error {
	s.line = n.Line
	if n.Kind == yaml.ScalarNode {
		if n.Value == lifecycle {
			s.isLifecycle = true
			return nil
		}
		s.Run = n.Value
		return nil
	}
	type plain Step
	if err := checkKeys(n, (*plain)(s)); err != nil {
		return err
	}
	if err := n.Decode((*plain)(s)); err != nil {
		return err
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		s.isLifecycle = s.isLifecycle || n.Content[i].Value == lifecycle
	}
	return nil
}

// hook splits Run into the hook and the action id.
func (s *Step) hook() (hook, action string) { return SplitEvent(s.Run) }

// SplitEvent splits "action:ID" into the action hook and its id. Other
// events are hook names.
func SplitEvent(event string) (hook, action string) {
	if id, ok := strings.CutPrefix(event, "action:"); ok {
		return sandbox.HookAction, id
	}
	return event, ""
}

// runnable are the hooks a step or --event may name.
var runnable = []string{
	sandbox.HookOptions, sandbox.HookFind, sandbox.HookRegister, sandbox.HookStatus, sandbox.HookUpdate,
	sandbox.HookSuspend, sandbox.HookResume, sandbox.HookDelete,
}

// CheckEvent reports whether event names something that can run.
func CheckEvent(event string) error {
	hook, action := SplitEvent(event)
	if hook == sandbox.HookAction {
		if action == "" {
			return errors.New("action: needs an action id, e.g. action:reset_password")
		}
		return nil
	}
	for _, h := range runnable {
		if h == hook {
			return nil
		}
	}
	return fmt.Errorf("unknown hook %q (%s, action:ID)", event, strings.Join(runnable, ", "))
}

// Load reads and checks a scenario file.
func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := &File{Path: path}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("the file is empty")
	}
	plainScalars(&doc)
	if err := checkKeys(doc.Content[0], f); err != nil {
		return nil, err
	}
	if err := doc.Decode(f); err != nil {
		return nil, err
	}
	if err := f.loadFixtureFiles(); err != nil {
		return nil, err
	}
	return f, f.check()
}

// resolve makes a path in the file relative to the file.
func (f *File) resolve(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(filepath.Dir(f.Path), p)
}

func (f *File) loadFixtureFiles() error {
	load := func(fx *Fixtures) (err error) {
		if fx.File != "" {
			fx.Fixtures, err = connector.LoadFixtures(f.resolve(fx.File))
		}
		return err
	}
	if err := load(&f.Fixtures); err != nil {
		return err
	}
	for _, s := range f.Steps {
		if s == nil {
			continue
		}
		if err := load(&s.Fixtures); err != nil {
			return err
		}
		for _, sub := range s.Lifecycle {
			if sub == nil {
				continue
			}
			if err := load(&sub.Fixtures); err != nil {
				return err
			}
		}
	}
	return nil
}

func (f *File) check() error {
	var errs []error
	problem := func(line int, format string, a ...any) {
		msg := fmt.Sprintf(format, a...)
		if line > 0 {
			msg = fmt.Sprintf("line %d: %s", line, msg)
		}
		errs = append(errs, errors.New(msg))
	}
	switch {
	case f.Script == "" && f.Service == "":
		problem(0, "say what to test: script: my-app.js, or service: ID for a service of the config")
	case f.Script != "" && f.Service != "":
		problem(0, "set script or service, not both")
	}
	if len(f.Steps) == 0 {
		problem(0, "there are no steps; start with\n  steps:\n    - lifecycle")
	}
	for name, c := range f.Connections {
		if c == nil {
			f.Connections[name] = &Connection{}
			continue
		}
		switch c.Type {
		case "", config.ConnPostgres, config.ConnSQLite, config.ConnHTTP:
		default:
			problem(0, "connections.%s.type must be postgres, sqlite or http", name)
		}
		if c.inMemory() && c.Type != "" && c.Type != config.ConnSQLite {
			problem(0, "connections.%s: schema and seed create an SQLite database, but the type is %s", name, c.Type)
		}
		if c.inMemory() && f.Fixtures.Fixtures[name] != nil {
			problem(0, "connections.%s has a schema, so it is a real database and its fixtures would never answer", name)
		}
	}
	if f.Link != nil {
		if f.Link.ExternalID == "" {
			problem(0, "link.externalId is required: a link always names an account")
		}
		switch f.Link.Status {
		case "":
			f.Link.Status = store.StatusActive
		case store.StatusActive, store.StatusSuspended, store.StatusOutOfSync, store.StatusError:
		default:
			problem(0, "link.status must be active, suspended, out_of_sync or error")
		}
	}
	for i, s := range f.Steps {
		if s == nil {
			problem(0, "step %d is empty", i+1)
			continue
		}
		if s.isLifecycle {
			if s.Run != "" || s.User != nil || s.Input != nil || s.Before != nil || s.Expect != nil || s.Fixtures.Fixtures != nil {
				problem(s.line, "lifecycle stands alone in its step; put user, fixtures and expect under one of its hooks, e.g. lifecycle: { update: { … } }")
			}
			for hook, sub := range s.Lifecycle {
				if !contains(LifecycleHooks, hook) {
					problem(s.line, "lifecycle has no hook %q (%s)", hook, strings.Join(LifecycleHooks, ", "))
				}
				if sub != nil && (sub.Run != "" || sub.isLifecycle) {
					problem(sub.line, "lifecycle.%s already names the hook; drop run", hook)
				}
			}
			continue
		}
		if s.Run == "" {
			problem(s.line, "the step needs run: with a hook name or action:ID")
			continue
		}
		if err := CheckEvent(s.Run); err != nil {
			problem(s.line, "%v", err)
			continue
		}
		if hook, _ := s.hook(); s.Input != nil && hook != sandbox.HookAction {
			problem(s.line, "input only applies to actions")
		}
	}
	for _, s := range f.expand() {
		if s == nil || s.Expect == nil {
			continue
		}
		if s.Expect.UserError != nil && s.Expect.Error != nil {
			problem(s.line, "expect userError or error, not both")
		}
		for _, q := range s.Expect.SQL {
			if q == nil || q.Query == "" || q.Rows == nil {
				problem(s.line, "expect.sql needs query: and rows: (rows: [] for none)")
			}
		}
		if s.Expect.Calls != nil && len(s.Expect.Calls) == 0 {
			problem(s.line, "expect.calls is empty; list the calls the hook has to make")
		}
		for _, c := range s.Expect.Calls {
			if c == nil {
				c = &CallExpect{}
			}
			if err := c.compile(); err != nil {
				problem(s.line, "expect.calls: %v", err)
			}
		}
	}
	return errors.Join(errs...)
}

// expand replaces lifecycle steps by the hooks they stand for.
func (f *File) expand() []*Step {
	var out []*Step
	for _, s := range f.Steps {
		if s == nil {
			continue
		}
		if !s.isLifecycle {
			out = append(out, s)
			continue
		}
		for _, hook := range LifecycleHooks {
			sub := &Step{line: s.line}
			if given := s.Lifecycle[hook]; given != nil {
				*sub = *given
			}
			sub.Run, sub.optional = hook, true
			sub.changeUser = hook == sandbox.HookUpdate && sub.User == nil
			out = append(out, sub)
		}
	}
	return out
}

// OpenDatabase creates the in-memory database a connection with schema: or
// seed: stands for. It returns nil for every other connection.
func (f *File) OpenDatabase(ctx context.Context, alias string) (*connector.MemorySQLite, error) {
	c := f.Connections[alias]
	if !c.inMemory() {
		return nil, nil
	}
	where := "connections." + alias
	schema := ""
	if c.Schema != "" {
		raw, err := os.ReadFile(f.resolve(c.Schema))
		if err != nil {
			return nil, fmt.Errorf("%s.schema: %w", where, err)
		}
		schema = string(raw)
	}
	db, err := connector.NewMemorySQLite(alias)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	if err := db.Script(ctx, schema); err != nil {
		_ = db.Close()
		var se *connector.ScriptError
		if errors.As(err, &se) {
			return nil, fmt.Errorf("%s.schema: %s line %d: %w", where, c.Schema, se.Line, err)
		}
		return nil, fmt.Errorf("%s.schema: %s: %w", where, c.Schema, err)
	}
	if err := db.Script(ctx, c.Seed); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s.seed: %w", where, err)
	}
	return db, nil
}

// suffixes are what Find recognises scenario files by.
var suffixes = []string{".test.yaml", ".test.yml"}

// Beside returns the scenario next to a script, notes.test.yaml for notes.js,
// or "" when there is none.
func Beside(script string) string {
	for _, suffix := range suffixes {
		path := strings.TrimSuffix(script, filepath.Ext(script)) + suffix
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

// Find expands arguments of `bridgerr test`: a file stands for itself, a
// directory for every *.test.yaml below it.
func Find(args []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p = filepath.Clean(p); !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, arg := range args {
		st, err := os.Stat(arg)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			add(arg)
			continue
		}
		before := len(out)
		err = filepath.WalkDir(arg, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && p != arg && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			for _, suffix := range suffixes {
				if !d.IsDir() && strings.HasSuffix(d.Name(), suffix) {
					add(p)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(out) == before {
			return nil, fmt.Errorf("no *.test.yaml below %s", arg)
		}
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
