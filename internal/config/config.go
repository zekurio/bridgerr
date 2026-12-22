// Package config loads and validates bridgerr's declarative YAML
// configuration: deployment policy and secret *references* live here, app
// specific behaviour lives in the adapter scripts.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Group sources (Config.GroupsSource).
const (
	GroupsAuto = "auto"
	GroupsOIDC = "oidc"
	GroupsSCIM = "scim"
)

const (
	ProvisionManual = "manual"
	ProvisionAuto   = "auto"

	OnRevokeSuspend = "suspend"
	OnRevokeDelete  = "delete"
	OnRevokeIgnore  = "ignore"

	ConnPostgres = "postgres"
	ConnSQLite   = "sqlite"
	ConnHTTP     = "http"
)

// Config is the root of config.yaml.
type Config struct {
	Server      Server   `yaml:"server"`
	Database    Database `yaml:"database"`
	OIDC        OIDC     `yaml:"oidc"`
	SCIM        SCIM     `yaml:"scim"`
	AdminGroups []string `yaml:"admin_groups"`
	// GroupsSource selects where group memberships come from: "auto"
	// (SCIM once the IdP has pushed a group, the OIDC claim until then),
	// "oidc" or "scim".
	GroupsSource string                 `yaml:"groups_source"`
	ScriptsDir   string                 `yaml:"scripts_dir"`
	ServicesDir  string                 `yaml:"services_dir"`
	Runtime      Runtime                `yaml:"runtime"`
	Connections  map[string]*Connection `yaml:"connections"`
	Services     ServiceList            `yaml:"services"`

	// Path is the file the config was loaded from; Dir its directory.
	Path string `yaml:"-"`
	Dir  string `yaml:"-"`
}

type Server struct {
	// Listen is the address to bind, e.g. "127.0.0.1:8080" or "[::]:8080".
	Listen string `yaml:"listen"`
	// BaseURL is the externally visible origin, e.g. https://accounts.example.com.
	BaseURL    string   `yaml:"base_url"`
	SessionTTL Duration `yaml:"session_ttl"`
}

type Database struct {
	// Path of bridgerr's own SQLite database.
	Path string `yaml:"path"`
	// AuditRetention is how long audit log entries are kept (default 180d).
	AuditRetention Duration `yaml:"audit_retention"`
}

type OIDC struct {
	Issuer       string   `yaml:"issuer"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret Secret   `yaml:"client_secret"`
	Scopes       []string `yaml:"scopes"`
	// GroupsClaim is the claim holding the user's group names.
	GroupsClaim string `yaml:"groups_claim"`
	// UsernameClaim is the claim used as username.
	UsernameClaim string `yaml:"username_claim"`
	// Name is how the identity provider is called in the UI.
	Name string `yaml:"name"`
}

type SCIM struct {
	Enabled bool   `yaml:"enabled"`
	Token   Secret `yaml:"token"`
}

// Runtime bounds every adapter hook invocation.
type Runtime struct {
	Timeout     Duration `yaml:"timeout"`
	MemoryLimit ByteSize `yaml:"memory_limit"`
}

type BasicAuth struct {
	Username string `yaml:"username"`
	Password Secret `yaml:"password"`
}

// Connection is a named, host-owned handle to an app's database or API.
// Scripts get to use it; they never see what is in here.
type Connection struct {
	Name string `yaml:"-"`
	Type string `yaml:"type"`

	// postgres
	DSN      Secret `yaml:"dsn"`
	MaxConns int    `yaml:"max_conns"`

	// sqlite
	Path        string   `yaml:"path"`
	ReadOnly    bool     `yaml:"read_only"`
	BusyTimeout Duration `yaml:"busy_timeout"`

	// http
	BaseURL         string             `yaml:"base_url"`
	Headers         map[string]*Secret `yaml:"headers"`
	BearerToken     Secret             `yaml:"bearer_token"`
	BasicAuth       *BasicAuth         `yaml:"basic_auth"`
	Login           *Login             `yaml:"login"`
	TLSSkipVerify   bool               `yaml:"tls_skip_verify"`
	MaxResponseSize ByteSize           `yaml:"max_response_size"`
	// CheckPath is what a connection check asks for. It should need the
	// credentials.
	CheckPath string `yaml:"check"`

	// Timeout bounds a single statement / request. Applies to all types.
	Timeout Duration `yaml:"timeout"`
}

type Access struct {
	// Groups that may use the service. Empty means every active user.
	Groups []string `yaml:"groups"`
}

// Service wires an adapter script to connections and access policy.
type Service struct {
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Icon        string   `yaml:"icon"`
	URL         string   `yaml:"url"`
	Script      string   `yaml:"script"`
	Connections Bindings `yaml:"connections"`
	Access      Access   `yaml:"access"`
	Provision   string   `yaml:"provision"`
	OnRevoke    string   `yaml:"on_revoke"`
	// DeleteAfter is how long on_revoke: delete keeps an account suspended
	// before it deletes it, see DeleteDelay.
	DeleteAfter *Duration      `yaml:"delete_after"`
	Timeout     Duration       `yaml:"timeout"`
	Settings    map[string]any `yaml:"settings"`
	// Keys are named secrets the script may sign with but can never read:
	// `ctx.keys.<name>` is an opaque handle that ctx.crypto.hmac accepts
	// as the key.
	Keys map[string]*Secret `yaml:"keys"`

	// ScriptPath is Script resolved to an absolute path.
	ScriptPath string `yaml:"-"`
	// Source is the file that declared the service.
	Source string `yaml:"-"`
}

// defaultDeleteAfter leaves time to notice that somebody renamed a group.
const defaultDeleteAfter = Duration(7 * 24 * time.Hour)

// DeleteDelay is how long an account stays suspended after its owner lost
// access, before it is deleted. It is zero when that happens at once, and when
// on_revoke does not delete at all.
func (s *Service) DeleteDelay() time.Duration {
	if s.OnRevoke != OnRevokeDelete || s.DeleteAfter == nil {
		return 0
	}
	return s.DeleteAfter.Std()
}

// ServiceList keeps services in declaration order.
type ServiceList []*Service

func (l *ServiceList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: services must be a mapping of id to service", n.Line)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if seen[k.Value] {
			return fmt.Errorf("line %d: duplicate service %q", k.Line, k.Value)
		}
		seen[k.Value] = true
		svc := &Service{}
		if err := decodeStrict(v, svc); err != nil {
			return fmt.Errorf("service %q: %w", k.Value, err)
		}
		if svc.ID != "" && svc.ID != k.Value {
			return fmt.Errorf("line %d: service %q declares a different id %q", k.Line, k.Value, svc.ID)
		}
		svc.ID = k.Value
		*l = append(*l, svc)
	}
	return nil
}

// Get returns the service with the given id.
func (l ServiceList) Get(id string) *Service {
	for _, s := range l {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// decodeStrict decodes a node rejecting unknown keys.
func decodeStrict(n *yaml.Node, out any) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(n); err != nil {
		return err
	}
	_ = enc.Close()
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// Load reads config.yaml and any services.d drop-ins, applies defaults and
// resolves script paths. It does not validate; call Validate for that.
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg := &Config{Path: abs, Dir: filepath.Dir(abs)}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", abs, err)
	}
	for _, s := range cfg.Services {
		s.Source = abs
	}
	if err := cfg.loadDropIns(); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	return cfg, nil
}

func (c *Config) loadDropIns() error {
	dir := c.ServicesDir
	explicit := dir != ""
	if dir == "" {
		dir = "services.d"
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(c.Dir, dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			return nil
		}
		return fmt.Errorf("read services dir: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if ext := filepath.Ext(e.Name()); ext == ".yaml" || ext == ".yml" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		file := filepath.Join(dir, name)
		raw, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read %s: %w", file, err)
		}
		svc := &Service{}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(svc); err != nil {
			if errors.Is(err, io.EOF) {
				continue // empty file
			}
			return fmt.Errorf("%s: %w", file, err)
		}
		if svc.ID == "" {
			svc.ID = strings.TrimSuffix(name, filepath.Ext(name))
		}
		if c.Services.Get(svc.ID) != nil {
			return fmt.Errorf("%s: service %q is already defined in %s", file, svc.ID, c.Services.Get(svc.ID).Source)
		}
		svc.Source = file
		c.Services = append(c.Services, svc)
	}
	return nil
}

func (c *Config) applyDefaults() {
	if c.Server.Listen == "" {
		c.Server.Listen = "127.0.0.1:8080"
	}
	c.Server.BaseURL = strings.TrimRight(c.Server.BaseURL, "/")
	if c.Server.SessionTTL == 0 {
		c.Server.SessionTTL = Duration(12 * time.Hour)
	}
	if c.Database.Path == "" {
		c.Database.Path = "bridgerr.db"
	}
	// Relative paths are relative to the config file, not to wherever the
	// process happens to be started.
	if c.Database.Path != ":memory:" && !filepath.IsAbs(c.Database.Path) {
		c.Database.Path = filepath.Join(c.Dir, c.Database.Path)
	}
	c.OIDC.ClientSecret.rebase(c.Dir)
	c.SCIM.Token.rebase(c.Dir)
	if c.Database.AuditRetention == 0 {
		c.Database.AuditRetention = Duration(180 * 24 * time.Hour)
	}
	if len(c.OIDC.Scopes) == 0 {
		c.OIDC.Scopes = []string{"openid", "profile", "email", "groups"}
	}
	if c.OIDC.GroupsClaim == "" {
		c.OIDC.GroupsClaim = "groups"
	}
	if c.GroupsSource == "" {
		c.GroupsSource = GroupsAuto
	}
	if c.OIDC.UsernameClaim == "" {
		c.OIDC.UsernameClaim = "preferred_username"
	}
	if c.OIDC.Name == "" {
		c.OIDC.Name = "Single sign-on"
	}
	if c.Runtime.Timeout == 0 {
		c.Runtime.Timeout = Duration(10 * time.Second)
	}
	if c.Runtime.MemoryLimit == 0 {
		c.Runtime.MemoryLimit = 32 << 20
	}
	if c.ScriptsDir == "" {
		c.ScriptsDir = "scripts"
	}
	if !filepath.IsAbs(c.ScriptsDir) {
		c.ScriptsDir = filepath.Join(c.Dir, c.ScriptsDir)
	}
	for name, conn := range c.Connections {
		if conn == nil {
			conn = &Connection{}
			c.Connections[name] = conn
		}
		conn.Name = name
		if conn.Timeout == 0 {
			conn.Timeout = Duration(10 * time.Second)
		}
		conn.DSN.rebase(c.Dir)
		conn.BearerToken.rebase(c.Dir)
		for _, h := range conn.Headers {
			h.rebase(c.Dir)
		}
		if conn.BasicAuth != nil {
			conn.BasicAuth.Password.rebase(c.Dir)
		}
		if conn.Login != nil {
			for _, b := range []*Body{conn.Login.JSON, conn.Login.Form} {
				b.each(func(_, _ string, v any) {
					if s, ok := v.(*Secret); ok {
						s.rebase(c.Dir)
					}
				})
			}
		}
		switch conn.Type {
		case ConnPostgres:
			if conn.MaxConns == 0 {
				conn.MaxConns = 4
			}
		case ConnSQLite:
			if conn.BusyTimeout == 0 {
				conn.BusyTimeout = Duration(5 * time.Second)
			}
			if conn.Path != "" && !filepath.IsAbs(conn.Path) {
				conn.Path = filepath.Join(c.Dir, conn.Path)
			}
		case ConnHTTP:
			if conn.MaxResponseSize == 0 {
				conn.MaxResponseSize = 4 << 20
			}
		}
	}
	for _, s := range c.Services {
		if s.Name == "" {
			s.Name = s.ID
		}
		if s.Provision == "" {
			s.Provision = ProvisionManual
		}
		if s.OnRevoke == "" {
			s.OnRevoke = OnRevokeSuspend
		}
		if s.OnRevoke == OnRevokeDelete && s.DeleteAfter == nil {
			after := defaultDeleteAfter
			s.DeleteAfter = &after
		}
		if s.Script == "" {
			s.Script = s.ID + ".js"
		}
		s.ScriptPath = c.resolveScript(s.Script)
		if s.Settings == nil {
			s.Settings = map[string]any{}
		}
		for _, k := range s.Keys {
			k.rebase(c.Dir)
		}
	}
}

// KeyMaterial returns the service's resolved signing keys by name. A key
// that could not be resolved is an error: a hook must never run with a key
// silently missing.
func (s *Service) KeyMaterial() (map[string][]byte, error) {
	out := make(map[string][]byte, len(s.Keys))
	for name, k := range s.Keys {
		if !k.IsSet() {
			return nil, fmt.Errorf("key %q is empty", name)
		}
		v, err := k.Resolve()
		if err != nil {
			return nil, fmt.Errorf("key %q: %v (%s)", name, err, k.Source())
		}
		out[name] = []byte(v)
	}
	return out, nil
}

// resolveScript turns a script reference into an absolute path. Absolute
// paths (e.g. into the Nix store) are used as is; relative ones are looked up
// in scripts_dir first, then next to the config file.
func (c *Config) resolveScript(ref string) string {
	if filepath.IsAbs(ref) {
		return filepath.Clean(ref)
	}
	p := filepath.Join(c.ScriptsDir, ref)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	alt := filepath.Join(c.Dir, ref)
	if _, err := os.Stat(alt); err == nil {
		return alt
	}
	return p
}

// HookTimeout returns the effective timeout for a service's hooks.
func (c *Config) HookTimeout(s *Service) time.Duration {
	if s != nil && s.Timeout > 0 {
		return s.Timeout.Std()
	}
	return c.Runtime.Timeout.Std()
}

// IsAdmin reports whether any of the groups is an admin group.
func (c *Config) IsAdmin(groups []string) bool {
	for _, g := range groups {
		for _, a := range c.AdminGroups {
			if g == a {
				return true
			}
		}
	}
	return false
}

// HasAccess reports whether a user in the given groups may use the service.
// It does not consider whether the user is active.
func (s *Service) HasAccess(groups []string) bool {
	if len(s.Access.Groups) == 0 {
		return true
	}
	for _, g := range groups {
		for _, a := range s.Access.Groups {
			if g == a {
				return true
			}
		}
	}
	return false
}

// ServicesUsing lists the ids of services bound to a connection.
func (c *Config) ServicesUsing(conn string) []string {
	var out []string
	for _, s := range c.Services {
		for _, b := range s.Connections {
			if b.Connection == conn {
				out = append(out, s.ID)
				break
			}
		}
	}
	return out
}

// Problem is a validation finding.
type Problem struct {
	// Level is "error" or "warning".
	Level   string `json:"level"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (p Problem) String() string {
	return fmt.Sprintf("%s: %s: %s", p.Level, p.Path, p.Message)
}

// Problems is a list of findings.
type Problems []Problem

// HasErrors reports whether any finding is an error.
func (ps Problems) HasErrors() bool {
	for _, p := range ps {
		if p.Level == "error" {
			return true
		}
	}
	return false
}

// Err folds the errors into a single error, or nil.
func (ps Problems) Err() error {
	var msgs []string
	for _, p := range ps {
		if p.Level == "error" {
			msgs = append(msgs, p.Path+": "+p.Message)
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return errors.New("invalid configuration:\n  - " + strings.Join(msgs, "\n  - "))
}

var (
	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	aliasRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)
	// secretLikeRe matches setting names that look like they hold a secret.
	secretLikeRe = regexp.MustCompile(`(?i)(secret|password|passwd|private[_-]?key|hmac|api[_-]?key|(^|[_-])key$)`)
	// credentialRe matches names of headers and login fields that carry
	// credentials. Others, such as a username, are fine to read in the YAML.
	credentialRe = regexp.MustCompile(`(?i)authorization|cookie|key|token|secret|pass`)
)

// CarriesCredential reports whether a header or a login field of that name
// holds a secret.
func CarriesCredential(name string) bool { return credentialRe.MatchString(name) }

const inlineSecret = "secret is written inline; prefer { file: … }, { env: … } or { credential: … }"

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ValidServiceID reports whether id can name a service.
func ValidServiceID(id string) bool { return idRe.MatchString(id) }

// ValidateOptions tunes Validate.
type ValidateOptions struct {
	// SkipSecrets checks that secrets are declared where they are required
	// but does not read them. For build-time checks (CI, a Nix build) that
	// run where the secret files do not exist.
	SkipSecrets bool
}

// Validate checks the static configuration and resolves every secret. It
// does not open connections or load scripts.
func (c *Config) Validate() Problems { return c.ValidateWith(ValidateOptions{}) }

// ValidateWith is Validate with options.
func (c *Config) ValidateWith(o ValidateOptions) Problems {
	var ps Problems
	errf := func(path, format string, a ...any) {
		ps = append(ps, Problem{"error", path, fmt.Sprintf(format, a...)})
	}
	warnf := func(path, format string, a ...any) {
		ps = append(ps, Problem{"warning", path, fmt.Sprintf(format, a...)})
	}
	secret := func(path string, s *Secret, required bool) {
		if !s.IsSet() {
			if required {
				errf(path, "is required")
			}
			return
		}
		if o.SkipSecrets && (s.File != "" || s.Env != "" || s.Credential != "") {
			return
		}
		if _, err := s.Resolve(); err != nil {
			errf(path, "%v (%s)", err, s.Source())
			return
		}
		if s.File == "" && s.Env == "" && s.Credential == "" {
			warnf(path, inlineSecret)
		}
	}

	// server
	if _, _, err := net.SplitHostPort(c.Server.Listen); err != nil {
		errf("server.listen", "must be host:port (%v)", err)
	}
	if c.Server.BaseURL == "" {
		errf("server.base_url", "is required (the external URL, e.g. https://accounts.example.com)")
	} else if u, err := url.Parse(c.Server.BaseURL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		errf("server.base_url", "must be an absolute http(s) URL")
	} else {
		if u.Path != "" && u.Path != "/" {
			errf("server.base_url", "must not contain a path: bridgerr needs its own (sub)domain")
		}
		if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
			warnf("server.base_url", "is plain http: session cookies will not be marked Secure")
		}
	}
	if c.Server.SessionTTL.Std() < time.Minute {
		errf("server.session_ttl", "must be at least 1m")
	}

	// oidc
	if c.OIDC.Issuer == "" {
		errf("oidc.issuer", "is required")
	} else if u, err := url.Parse(c.OIDC.Issuer); err != nil || u.Host == "" {
		errf("oidc.issuer", "must be an absolute URL")
	}
	if c.OIDC.ClientID == "" {
		errf("oidc.client_id", "is required")
	}
	secret("oidc.client_secret", &c.OIDC.ClientSecret, false)
	hasOpenID := false
	for _, s := range c.OIDC.Scopes {
		if s == "openid" {
			hasOpenID = true
		}
	}
	if !hasOpenID {
		errf("oidc.scopes", "must include \"openid\"")
	}

	// scim
	if c.SCIM.Enabled {
		secret("scim.token", &c.SCIM.Token, true)
		if v := c.SCIM.Token.MustValue(); v != "" && len(v) < 24 {
			warnf("scim.token", "is short (%d characters); use at least 32 random characters", len(v))
		}
	} else if c.SCIM.Token.IsSet() {
		warnf("scim.token", "is set but scim.enabled is false")
	}

	if c.Database.AuditRetention.Std() < 24*time.Hour {
		errf("database.audit_retention", "must be at least 1d")
	}
	if len(c.AdminGroups) == 0 {
		warnf("admin_groups", "is empty: nobody can open the admin panel")
	}
	switch c.GroupsSource {
	case GroupsAuto, GroupsOIDC:
	case GroupsSCIM:
		if !c.SCIM.Enabled {
			errf("groups_source", "is \"scim\" but scim.enabled is false: nobody would be in any group")
		}
	default:
		errf("groups_source", "must be auto, oidc or scim")
	}

	// runtime
	if t := c.Runtime.Timeout.Std(); t < 100*time.Millisecond || t > 10*time.Minute {
		errf("runtime.timeout", "must be between 100ms and 10m")
	}
	if m := int64(c.Runtime.MemoryLimit); m < 4<<20 || m > 1<<30 {
		errf("runtime.memory_limit", "must be between 4MiB and 1GiB")
	}

	// connections
	connNames := make([]string, 0, len(c.Connections))
	for name := range c.Connections {
		connNames = append(connNames, name)
	}
	sort.Strings(connNames)
	for _, name := range connNames {
		conn := c.Connections[name]
		p := "connections." + name
		if !aliasRe.MatchString(name) {
			errf(p, "name must be a valid identifier ([A-Za-z_][A-Za-z0-9_]*) so scripts can write ctx.conn.%s", name)
		}
		switch conn.Type {
		case ConnPostgres:
			secret(p+".dsn", &conn.DSN, true)
			if conn.MaxConns < 1 || conn.MaxConns > 64 {
				errf(p+".max_conns", "must be between 1 and 64")
			}
			if conn.Path != "" || conn.BaseURL != "" {
				errf(p, "postgres connections take only dsn, max_conns and timeout")
			}
		case ConnSQLite:
			if conn.Path == "" {
				errf(p+".path", "is required")
			} else if _, err := os.Stat(conn.Path); err != nil {
				warnf(p+".path", "%v", err)
			}
			if conn.DSN.IsSet() || conn.BaseURL != "" {
				errf(p, "sqlite connections take only path, read_only, busy_timeout and timeout")
			}
		case ConnHTTP:
			if conn.BaseURL == "" {
				errf(p+".base_url", "is required")
			} else if u, err := url.Parse(conn.BaseURL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				errf(p+".base_url", "must be an absolute http(s) URL")
			} else if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
				errf(p+".base_url", "must not contain a query, fragment or credentials")
			}
			hdrs := make([]string, 0, len(conn.Headers))
			for h := range conn.Headers {
				hdrs = append(hdrs, h)
			}
			sort.Strings(hdrs)
			for _, h := range hdrs {
				if conn.Headers[h] == nil {
					errf(p+".headers."+h, "is empty")
					continue
				}
				if conn.Headers[h].Literal != "" && !CarriesCredential(h) {
					continue
				}
				secret(p+".headers."+h, conn.Headers[h], true)
			}
			secret(p+".bearer_token", &conn.BearerToken, false)
			if conn.BasicAuth != nil {
				if conn.BasicAuth.Username == "" {
					errf(p+".basic_auth.username", "is required")
				}
				secret(p+".basic_auth.password", &conn.BasicAuth.Password, true)
			}
			if conn.Login != nil {
				conn.Login.validate(p+".login", conn.Headers, errf, warnf, secret)
			}
			if n := btoi(conn.BearerToken.IsSet()) + btoi(conn.BasicAuth != nil) + btoi(conn.Login != nil); n > 1 {
				errf(p, "set only one of bearer_token, basic_auth and login")
			}
			if conn.CheckPath != "" {
				if err := checkPath(conn.CheckPath); err != nil {
					errf(p+".check", "%v", err)
				}
			}
			if conn.TLSSkipVerify {
				warnf(p+".tls_skip_verify", "TLS certificate verification is disabled")
			}
			if conn.DSN.IsSet() || conn.Path != "" {
				errf(p, "http connections take base_url, headers, bearer_token, basic_auth, login, check, timeout, tls_skip_verify and max_response_size")
			}
		case "":
			errf(p+".type", "is required (postgres, sqlite or http)")
		default:
			errf(p+".type", "unknown type %q (postgres, sqlite or http)", conn.Type)
		}
		if t := conn.Timeout.Std(); t < 100*time.Millisecond || t > 10*time.Minute {
			errf(p+".timeout", "must be between 100ms and 10m")
		}
		if len(c.ServicesUsing(name)) == 0 {
			warnf(p, "is not used by any service")
		}
	}

	// services
	if len(c.Services) == 0 {
		warnf("services", "no services configured")
	}
	for _, s := range c.Services {
		p := "services." + s.ID
		if !idRe.MatchString(s.ID) {
			errf(p, "id must match [a-z0-9][a-z0-9_-]*")
		}
		if s.URL != "" {
			if u, err := url.Parse(s.URL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				errf(p+".url", "must be an absolute http(s) URL")
			}
		}
		switch s.Provision {
		case ProvisionManual, ProvisionAuto:
		default:
			errf(p+".provision", "must be \"manual\" or \"auto\"")
		}
		switch s.OnRevoke {
		case OnRevokeSuspend, OnRevokeDelete, OnRevokeIgnore:
		default:
			errf(p+".on_revoke", "must be \"suspend\", \"delete\" or \"ignore\"")
		}
		if s.DeleteAfter != nil {
			if s.OnRevoke != OnRevokeDelete {
				// No error: on_revoke: suspend is how people stop a deletion in a hurry.
				warnf(p+".delete_after", "has no effect without on_revoke: delete")
			}
			if s.DeleteAfter.Std() < 0 {
				errf(p+".delete_after", "must not be negative")
			}
		}
		if st, err := os.Stat(s.ScriptPath); err != nil {
			errf(p+".script", "%v", err)
		} else if st.IsDir() {
			errf(p+".script", "%s is a directory", s.ScriptPath)
		}
		seen := map[string]bool{}
		for _, b := range s.Connections {
			if !aliasRe.MatchString(b.Alias) {
				errf(p+".connections", "alias %q must be a valid identifier", b.Alias)
			}
			if seen[b.Alias] {
				errf(p+".connections", "alias %q is bound twice", b.Alias)
			}
			seen[b.Alias] = true
			if _, ok := c.Connections[b.Connection]; !ok {
				errf(p+".connections", "unknown connection %q", b.Connection)
			}
		}
		if s.Timeout != 0 {
			if t := s.Timeout.Std(); t < 100*time.Millisecond || t > 10*time.Minute {
				errf(p+".timeout", "must be between 100ms and 10m")
			}
		}
		for _, g := range s.Access.Groups {
			if strings.TrimSpace(g) == "" {
				errf(p+".access.groups", "contains an empty group name")
			}
		}
		keyNames := make([]string, 0, len(s.Keys))
		for name := range s.Keys {
			keyNames = append(keyNames, name)
		}
		sort.Strings(keyNames)
		for _, name := range keyNames {
			kp := p + ".keys." + name
			if !aliasRe.MatchString(name) {
				errf(kp, "name must be a valid identifier so scripts can write ctx.keys.%s", name)
			}
			if s.Keys[name] == nil {
				errf(kp, "is empty")
				continue
			}
			secret(kp, s.Keys[name], true)
		}
		for name := range s.Settings {
			if secretLikeRe.MatchString(name) {
				warnf(p+".settings."+name, "the script reads settings in clear, and `bridgerr test` prints them. A password or token for the app belongs in the connection (login, basic_auth, bearer_token or headers), a key to sign with under keys:")
			}
		}
	}
	return ps
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Secure reports whether cookies should carry the Secure attribute.
func (c *Config) Secure() bool {
	return strings.HasPrefix(c.Server.BaseURL, "https://")
}
