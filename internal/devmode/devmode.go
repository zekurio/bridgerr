// Package devmode is `bridgerr dev`: the real server with a sign-in page
// that asks for no password. It is a playground for adapter authors and for
// work on the web UI.
//
// Because anybody who reaches it is an administrator, it only ever listens
// on loopback, only answers requests addressed to a loopback name, and is
// never imported by the packages behind `bridgerr serve`.
package devmode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/server"
	"github.com/zekurio/bridgerr/internal/store"
)

// DefaultListen is where `bridgerr dev` listens without --listen.
const DefaultListen = "127.0.0.1:8787"

// Options select what `bridgerr dev` runs.
type Options struct {
	// Config is the user's config.yaml; empty runs the demo.
	Config string
	// Mock replaces the connections of Config with mocks. They answer from
	// the Fixtures file when one is given, and otherwise as the scenario
	// beside each script says.
	Mock     bool
	Fixtures string
	// Listen is a loopback host:port.
	Listen string
	// BaseURL is the origin the browser uses when it is not Listen, e.g. a
	// Vite dev server that proxies here.
	BaseURL string
	// Database keeps bridgerr's own state in this file. Empty uses a
	// temporary one that is gone afterwards. A file that somebody else than
	// `bridgerr dev` made is refused.
	Database string

	Version string
	Log     *slog.Logger
	// Out receives the instructions printed once the server is up.
	Out io.Writer
}

func isLoopback(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// listen opens the listener and refuses every address another machine
// could reach.
func listen(addr string) (net.Listener, string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", fmt.Errorf("--listen %s: %w", addr, err)
	}
	refuse := fmt.Errorf("--listen %s: `bridgerr dev` signs anybody in without a password, so it only listens on loopback (127.0.0.1, ::1 or localhost)", addr)
	if !isLoopback(host) {
		return nil, "", refuse
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	// "localhost" is whatever the resolver says it is.
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		ln.Close()
		return nil, "", refuse
	}
	return ln, "http://" + net.JoinHostPort(host, fmt.Sprint(tcp.Port)), nil
}

func checkBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return "", fmt.Errorf("--base-url %s: must be an origin such as http://localhost:5173", raw)
	}
	if !isLoopback(u.Hostname()) {
		return "", fmt.Errorf("--base-url %s: must be a loopback address, `bridgerr dev` is not meant to be reached from other machines", raw)
	}
	return u.String(), nil
}

// onlyLoopbackHost rejects requests for any other name. Without it a web
// page could point its own domain at 127.0.0.1 and use the browser of the
// developer to reach the playground, and through it their connections.
func onlyLoopbackHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if !isLoopback(host) {
			http.Error(w, "bridgerr dev only answers on loopback names", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Run serves the playground until ctx is cancelled.
func Run(ctx context.Context, o Options) error {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.Listen == "" {
		o.Listen = DefaultListen
	}
	demo := o.Config == ""
	switch {
	case demo && o.Mock:
		return errors.New("--mock needs --config: the demo brings its own apps")
	case demo && o.Database != "":
		return errors.New("--database needs --config: the demo always starts from scratch")
	}

	ln, origin, err := listen(o.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	base := origin
	if o.BaseURL != "" {
		if base, err = checkBaseURL(o.BaseURL); err != nil {
			return err
		}
	}
	dir, err := os.MkdirTemp("", "bridgerr-dev-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	if o.Database != "" {
		switch err := store.PreparePlayground(ctx, o.Database); {
		case errors.Is(err, store.ErrNotPlayground):
			return fmt.Errorf("--database %s: `bridgerr serve` has used this file, or something else than `bridgerr dev` made it. "+
				"The made-up groups of a playground would suspend or delete the accounts of the people in it. Name a file that does not exist yet", o.Database)
		case err != nil:
			return fmt.Errorf("--database %s: %w", o.Database, err)
		}
	}

	p := &playground{Options: o, origin: origin, base: base, dir: dir}
	if err := p.start(ctx); err != nil {
		return err
	}
	defer p.stop()
	// Serve may also return because the listener failed, so the watcher needs
	// its own end.
	wctx, stopWatching := context.WithCancel(ctx)
	watched := p.watch(wctx)
	p.welcome()
	err = p.srv.Serve(ctx, ln, p.handler())
	stopWatching()
	<-watched
	return err
}

// playground is one running `bridgerr dev`.
type playground struct {
	Options
	origin string // where this process answers
	base   string // where the browser finds bridgerr
	dir    string // temporary, removed at the end

	srv      *server.Server
	idp      *idp
	mocks    []mock
	noSCIM   bool // the configuration has scim: on, which dev ignores
	apps     *apps
	appsHTTP *http.Server
}

func (p *playground) start(ctx context.Context) error {
	path, personas := p.Config, demoPersonas()
	if path == "" {
		var err error
		if path, err = p.startApps(); err != nil {
			return err
		}
	}
	cfg, err := config.Load(path)
	if err != nil {
		p.stop()
		return err
	}
	groups := knownGroups(cfg)
	if p.Config != "" {
		if len(cfg.AdminGroups) == 0 {
			cfg.AdminGroups = []string{"dev-admins"}
		}
		personas = configPersonas(cfg)
	}
	if p.idp, err = newIDP(p.origin, p.base, personas, groups); err != nil {
		p.stop()
		return err
	}
	p.override(cfg)
	conns, err := p.connections(ctx, cfg)
	if err != nil {
		p.stop()
		return err
	}
	log := &gate{Handler: p.Log.Handler(), quiet: &atomic.Bool{}}
	if p.srv, err = server.New(cfg, server.Options{Version: p.Version, Log: slog.New(log), Conns: conns}); err != nil {
		p.stop()
		return err
	}
	if p.Config == "" {
		// The past belongs in the audit log, not in the terminal.
		log.quiet.Store(true)
		err := seedDemo(ctx, p.srv, p.apps, p.dir)
		log.quiet.Store(false)
		if err != nil {
			p.srv.Close()
			p.stop()
			return fmt.Errorf("the demo could not be set up: %w", err)
		}
	}
	return nil
}

// gate is a log handler that can be told to keep quiet.
type gate struct {
	slog.Handler
	quiet *atomic.Bool
}

func (g *gate) Enabled(ctx context.Context, l slog.Level) bool {
	return !g.quiet.Load() && g.Handler.Enabled(ctx, l)
}

func (g *gate) WithAttrs(a []slog.Attr) slog.Handler { return &gate{g.Handler.WithAttrs(a), g.quiet} }
func (g *gate) WithGroup(n string) slog.Handler      { return &gate{g.Handler.WithGroup(n), g.quiet} }

// startApps unpacks the demo and serves the apps it reaches over HTTP.
func (p *playground) startApps() (configPath string, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	p.apps = newApps(randomString())
	p.appsHTTP = &http.Server{Handler: p.apps.handler()}
	go func() { _ = p.appsHTTP.Serve(ln) }()
	return writeDemo(p.dir, p.origin, "http://"+ln.Addr().String(), p.apps.token)
}

func (p *playground) stop() {
	if p.appsHTTP != nil {
		_ = p.appsHTTP.Close()
	}
}

// override points the configuration at the playground. The identity provider,
// the address and the database of a real deployment are never used. Its
// connections are, without --mock.
func (p *playground) override(cfg *config.Config) {
	cfg.Server.Listen, cfg.Server.BaseURL = p.Listen, p.base
	cfg.Database.Path = filepath.Join(p.dir, "bridgerr.db")
	if p.Database != "" {
		cfg.Database.Path = p.Database
	}
	name := cfg.OIDC.Name
	cfg.OIDC = config.OIDC{
		Issuer: p.idp.issuer, ClientID: p.idp.clientID, ClientSecret: config.NewLiteralSecret(p.idp.clientSecret),
		Scopes: []string{"openid", "profile", "email", "groups"}, GroupsClaim: "groups", UsernameClaim: "preferred_username",
		Name: name,
	}
	if p.Config != "" {
		// Nothing pushes to a playground: the persona's groups decide.
		if p.noSCIM = cfg.SCIM.Enabled; p.noSCIM {
			p.Log.Warn("scim: " + ignoresSCIM)
		}
		cfg.SCIM = config.SCIM{}
		cfg.GroupsSource = config.GroupsOIDC
	}
}

// ignoresSCIM explains a playground that does not do what the configuration says.
const ignoresSCIM = "bridgerr dev ignores scim: in the configuration. Groups come from whoever you sign in as."

// connections validates the configuration and opens what the services use.
func (p *playground) connections(ctx context.Context, cfg *config.Config) (*connector.Registry, error) {
	// Mocks need no credentials, and an author may not have any.
	problems := cfg.ValidateWith(config.ValidateOptions{SkipSecrets: p.Mock})
	if p.Config != "" {
		for _, x := range problems {
			level := slog.LevelWarn
			if x.Level == "error" {
				level = slog.LevelError
			}
			// A stand-in does not mind that the app's file is not there.
			unused := strings.HasPrefix(x.Path, "oidc.") || p.Mock && level == slog.LevelWarn && strings.HasPrefix(x.Path, "connections.")
			if !unused {
				p.Log.Log(context.Background(), level, "configuration", "at", x.Path, "problem", x.Message)
			}
		}
	}
	if err := problems.Err(); err != nil {
		return nil, err
	}
	if !p.Mock {
		return connector.OpenAll(cfg)
	}
	return p.openMocks(ctx, cfg)
}

// knownGroups lists every group the configuration mentions.
func knownGroups(cfg *config.Config) []string {
	seen := map[string]bool{}
	for _, g := range cfg.AdminGroups {
		seen[g] = true
	}
	for _, s := range cfg.Services {
		for _, g := range s.Access.Groups {
			seen[g] = true
		}
	}
	out := make([]string, 0, len(seen))
	for g := range seen {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

// configPersonas are people who can try out an unknown set of services.
func configPersonas(cfg *config.Config) []Persona {
	admin := map[string]bool{}
	for _, g := range cfg.AdminGroups {
		admin[g] = true
	}
	var access []string
	for _, g := range knownGroups(cfg) {
		if !admin[g] {
			access = append(access, g)
		}
	}
	mk := func(username, name, note string, groups []string) Persona {
		given, family, _ := strings.Cut(name, " ")
		return Persona{
			Sub: "dev-" + username, Username: username, Email: username + "@bridgerr.example",
			Name: name, GivenName: given, FamilyName: family, Groups: groups, Note: note,
		}
	}
	return []Persona{
		mk("ada", "Ada Admin", "Administrator with access to every service.", append(append([]string{}, cfg.AdminGroups...), access...)),
		mk("uma", "Uma User", "Has access to every service, but not to the admin panel.", access),
		mk("nils", "Nils Nobody", "In no group. Sees only services that are open to everybody.", nil),
	}
}

func (p *playground) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/dev/", p.idp.handler())
	if p.Config == "" {
		mux.Handle("/dev/icons/", http.StripPrefix("/dev/icons/", demoIcons()))
	}
	if p.noSCIM {
		mux.HandleFunc("/scim/", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/scim+json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"}, "status": "404", "detail": ignoresSCIM,
			})
		})
	}
	mux.Handle("/", p.srv.Handler())
	return onlyLoopbackHost(mux)
}

func (p *playground) welcome() {
	fmt.Fprintf(p.Out, "\nbridgerr dev is running at %s\n\n", p.base)
	fmt.Fprintln(p.Out, "Sign in as")
	for _, x := range p.idp.personas {
		fmt.Fprintf(p.Out, "  %-6s %s\n         %s%s%s\n", x.Username, x.Note, p.origin, loginPath, x.Username)
	}
	if len(p.mocks) > 0 {
		fmt.Fprintln(p.Out, "\nThe connections are stand-ins")
		width := 0
		for _, m := range p.mocks {
			width = max(width, len(m.conn))
		}
		for _, m := range p.mocks {
			fmt.Fprintf(p.Out, "  %-*s  %s\n", width, m.conn, m.what)
		}
	}
	where, real := "the scripts of "+p.Config, p.Config != "" && !p.Mock
	if p.Config == "" {
		where = filepath.Join(p.dir, "scripts")
	}
	if names := p.srv.Conns.Names(); real && len(names) > 0 {
		fmt.Fprintln(p.Out, "\nThe connections are REAL. bridgerr creates, changes and deletes accounts in")
		width := 0
		for _, name := range names {
			width = max(width, len(name))
		}
		for _, name := range names {
			c, _ := p.srv.Conns.Get(name)
			fmt.Fprintf(p.Out, "  %-*s  %s\n", width, name, c.Target())
		}
		fmt.Fprintln(p.Out, "Use --mock to leave them alone.")
	}
	after := "Everything is gone when you stop with Ctrl+C."
	switch {
	case p.Database != "" && real:
		after = "What you did in the apps stays when you stop with Ctrl+C, and so does " + p.Database + "."
	case p.Database != "":
		after = "Only " + p.Database + " stays when you stop with Ctrl+C."
	case real:
		after = "When you stop with Ctrl+C, bridgerr forgets everything, but what you did in the apps stays."
	}
	fmt.Fprintf(p.Out, "\nEdit %s and the service reloads. %s\n\n", where, after)
}
