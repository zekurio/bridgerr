// Package server wires bridgerr together and serves HTTP.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/zekurio/bridgerr/internal/api"
	"github.com/zekurio/bridgerr/internal/auth"
	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/directory"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/scim"
	"github.com/zekurio/bridgerr/internal/store"
	"github.com/zekurio/bridgerr/internal/webui"
)

const (
	// scimQuiet / scimMax debounce reconciliation after SCIM pushes, see
	// directory.Queue.
	scimQuiet = 3 * time.Second
	scimMax   = 20 * time.Second
	// sweepInterval is how often every user is reconciled regardless of
	// triggers. It retries failed steps and applies YAML policy changes.
	sweepInterval = time.Hour
	batchTimeout  = 15 * time.Minute
)

// Options tune a Server; the zero value is what `bridgerr serve` uses.
type Options struct {
	Version string
	Log     *slog.Logger
	// Conns replaces the connections from the configuration (tests).
	Conns *connector.Registry
	// SCIMQuiet overrides the debounce window (tests).
	SCIMQuiet time.Duration
}

// Server is a running bridgerr instance.
type Server struct {
	Config *config.Config
	Store  *store.Store
	Engine *engine.Engine
	Auth   *auth.Auth
	Conns  *connector.Registry
	// Queue holds users waiting for reconciliation after SCIM pushes.
	Queue *directory.Queue

	log     *slog.Logger
	version string
	handler http.Handler

	bg     sync.WaitGroup
	cancel context.CancelFunc
	ctx    context.Context
}

// New opens storage and connections, loads every adapter and builds the
// HTTP handler. It does not listen yet.
func New(cfg *config.Config, opts Options) (*Server, error) {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	version := opts.Version
	if version == "" {
		version = "dev"
	}

	st, err := store.Open(cfg.Database.Path)
	if err != nil {
		return nil, err
	}
	st.SetGroupsSource(cfg.GroupsSource)

	conns := opts.Conns
	if conns == nil {
		if conns, err = connector.OpenAll(cfg); err != nil {
			st.Close()
			return nil, err
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	rt := sandbox.New(int64(cfg.Runtime.MemoryLimit), cfg.Runtime.Timeout.Std())
	eng := engine.New(ctx, cfg, st, rt, conns, log)

	s := &Server{
		Config: cfg, Store: st, Engine: eng, Conns: conns,
		log: log, version: version, ctx: ctx, cancel: cancel,
	}
	s.Auth = auth.New(cfg, st, eng, log)

	quiet := opts.SCIMQuiet
	if quiet <= 0 {
		quiet = scimQuiet
	}
	s.Queue = directory.NewQueue(quiet, max(scimMax, quiet), func(subs []string) {
		bctx, done := context.WithTimeout(context.Background(), batchTimeout)
		defer done()
		log.Info("reconciling after SCIM push", "users", len(subs))
		eng.ReconcileUsers(bctx, engine.SCIM, subs, engine.Mode{})
	})

	// The configured group source may have changed since the last run.
	if changed, err := st.RecomputeAllGroups(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("recompute groups: %w", err)
	} else if len(changed) > 0 {
		log.Info("group source applied", "source", cfg.GroupsSource, "users_changed", len(changed))
	}

	h, err := s.routes()
	if err != nil {
		s.Close()
		return nil, err
	}
	s.handler = h
	return s, nil
}

// Handler returns the HTTP handler (for tests and embedding).
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) routes() (http.Handler, error) {
	r := chi.NewRouter()
	r.Use(s.recoverer, s.accessLog)

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err := s.Store.Ping(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})

	r.Get("/auth/login", s.Auth.Login)
	r.Get("/auth/callback", s.Auth.Callback)
	r.Post("/auth/logout", s.Auth.Logout)

	a := &api.API{
		Config: s.Config, Store: s.Store, Engine: s.Engine, Conns: s.Conns,
		Auth: s.Auth, Version: s.version, Log: s.log,
	}
	r.Mount("/api/v1", a.Handler())
	jsonNotFound := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"No such API route."}}` + "\n"))
	}
	r.HandleFunc("/api", jsonNotFound)
	r.HandleFunc("/api/*", jsonNotFound)

	if s.Config.SCIM.Enabled {
		token, err := s.Config.SCIM.Token.Resolve()
		if err != nil {
			return nil, fmt.Errorf("scim.token: %w", err)
		}
		backend := directory.New(s.Store, s.Engine, s.Queue, s.log)
		h, err := scim.NewHandler(backend, scim.Options{
			Token:   token,
			BaseURL: s.Config.Server.BaseURL + "/scim/v2",
			Logger:  s.log,
		})
		if err != nil {
			return nil, err
		}
		r.Mount("/scim/v2", http.StripPrefix("/scim/v2", h))
	} else {
		disabled := func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/scim+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"404","detail":"SCIM is disabled (scim.enabled: false)"}` + "\n"))
		}
		r.HandleFunc("/scim", disabled)
		r.HandleFunc("/scim/*", disabled)
	}

	ui := webui.Handler()
	r.NotFound(ui.ServeHTTP)
	r.MethodNotAllowed(ui.ServeHTTP)
	return r, nil
}

// statusWriter remembers the response status for the access log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog logs requests at debug level. Only the path is logged: query
// strings carry authorization codes.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/assets/") {
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		start := time.Now()
		next.ServeHTTP(sw, r)
		level := slog.LevelDebug
		if sw.status >= 500 {
			level = slog.LevelWarn
		}
		s.log.Log(r.Context(), level, "http", "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// Sweep reconciles every user once and prunes expired data.
func (s *Server) Sweep(ctx context.Context) {
	start := time.Now()
	s.Engine.ReconcileAll(ctx, engine.System)
	if err := s.Store.PruneSessions(ctx); err != nil {
		s.log.Warn("cannot prune sessions", "error", err)
	}
	if n, err := s.Store.PruneAudit(ctx, time.Now().Add(-s.Config.Database.AuditRetention.Std())); err != nil {
		s.log.Warn("cannot prune audit log", "error", err)
	} else if n > 0 {
		s.log.Info("audit log pruned", "entries", n)
	}
	s.log.Debug("sweep finished", "ms", time.Since(start).Milliseconds())
}

func (s *Server) background() {
	defer s.bg.Done()
	// Shortly after start, so that a restart applies YAML changes without
	// delaying the listener.
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
			ctx, cancel := context.WithTimeout(s.ctx, batchTimeout)
			s.Sweep(ctx)
			cancel()
			timer.Reset(sweepInterval)
		}
	}
}

// Run listens and serves until ctx is cancelled, then shuts down cleanly.
func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.Config.Server.Listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.Config.Server.Listen, err)
	}
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Operations wait for adapter hooks, which have their own limits.
		WriteTimeout: 5 * time.Minute,
		IdleTimeout:  2 * time.Minute,
		ErrorLog:     slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	s.bg.Add(1)
	go s.background()

	ui := "embedded"
	if !webui.Built() {
		ui = "missing (binary built without web UI)"
	}
	s.log.Info("bridgerr is listening", "version", s.version, "listen", ln.Addr().String(),
		"base_url", s.Config.Server.BaseURL, "services", len(s.Engine.Services()),
		"scim", s.Config.SCIM.Enabled, "ui", ui)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		s.Close()
		return err
	case <-ctx.Done():
	}
	s.log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = srv.Shutdown(sctx)
	s.Close()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// Close stops background work and releases storage and connections.
func (s *Server) Close() {
	if s.Queue != nil {
		// Changes the IdP already pushed must not be lost with the process.
		s.Queue.Stop()
	}
	s.cancel()
	s.bg.Wait()
	if s.Conns != nil {
		s.Conns.Close()
	}
	if s.Store != nil {
		_ = s.Store.Close()
	}
}
