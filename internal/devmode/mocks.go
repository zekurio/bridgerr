package devmode

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/scenario"
)

// mock says what stands in for a connection.
type mock struct{ conn, what string }

// openMocks replaces every connection. An author describes the app once, in
// the scenario beside the script: its schema becomes a database, its fixtures
// become answers. As in a scenario, fixtures then have to answer every call.
// Without a description the answers are made up.
func (p *playground) openMocks(ctx context.Context, cfg *config.Config) (*connector.Registry, error) {
	for _, s := range cfg.Services {
		for name, k := range s.Keys {
			if _, err := k.Resolve(); err != nil {
				p.Log.Warn("signing with a stand-in key", "service", s.ID, "key", name, "reason", err)
				*k = config.NewLiteralSecret("bridgerr-dev-key:" + name)
			}
		}
	}
	var given connector.Fixtures
	if p.Fixtures != "" {
		var err error
		if given, err = connector.LoadFixtures(p.Fixtures); err != nil {
			return nil, fmt.Errorf("--mock: %w", err)
		}
	}

	reg := connector.NewRegistry()
	answers := map[string]*connector.ConnFixtures{}
	// Services may share a connection. Then their answers add up, and the
	// first database serves them all.
	sources := map[string][]string{}
	for _, s := range cfg.Services {
		app, path := &scenario.File{}, p.Fixtures
		app.Fixtures.Fixtures = given
		if path == "" {
			if path = scenario.Beside(s.ScriptPath); path == "" {
				continue
			}
			var err error
			if app, err = scenario.Load(path); err != nil {
				reg.Close()
				return nil, fmt.Errorf("--mock: %s: %w", path, err)
			}
		}
		for _, b := range s.Connections {
			name, conn := b.Connection, cfg.Connections[b.Connection]
			if _, open := reg.Get(name); open {
				continue
			}
			if conn.Type == config.ConnSQLite {
				db, err := app.OpenDatabase(ctx, b.Alias)
				if err != nil {
					reg.Close()
					return nil, fmt.Errorf("--mock: %s: %w", path, err)
				}
				if db != nil {
					reg.Set(name, db)
					sources[name] = []string{p.near(path)}
					continue
				}
			}
			fx := app.Fixtures.Fixtures[b.Alias]
			if fx == nil {
				fx = app.Fixtures.Fixtures[name]
			}
			if fx == nil {
				continue
			}
			answers[name] = answers[name].Join(fx)
			if file := p.near(path); !slices.Contains(sources[name], file) {
				sources[name] = append(sources[name], file)
			}
		}
	}

	names := make([]string, 0, len(cfg.Connections))
	for name := range cfg.Connections {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		from := strings.Join(sources[name], " and ")
		if _, open := reg.Get(name); open {
			p.mocks = append(p.mocks, mock{name, "a database in memory, from " + from})
			continue
		}
		// No recorder: nobody reads the calls, and a session has no end.
		fx := answers[name].Join(nil)
		fx.Strict = from != "" || p.Fixtures != ""
		what := "made-up answers: no scenario beside the script describes it"
		switch {
		case from != "":
			what = "the answers in " + from + ", the same for everybody, so one account at a time"
		case fx.Strict:
			what = "nothing: " + p.near(p.Fixtures) + " has no answers for it"
		}
		p.mocks = append(p.mocks, mock{name, what})
		if typ := cfg.Connections[name].Type; typ == config.ConnHTTP {
			reg.Set(name, connector.NewMockHTTP(name, fx, nil))
		} else {
			reg.Set(name, connector.NewMockSQL(name, typ, fx, nil))
		}
	}
	return reg, nil
}

// near shortens a path below the directory of the configuration.
func (p *playground) near(path string) string {
	dir, err := filepath.Abs(filepath.Dir(p.Config))
	if err != nil {
		return path
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	if rel, err := filepath.Rel(dir, abs); err == nil && filepath.IsLocal(rel) {
		return rel
	}
	return path
}
