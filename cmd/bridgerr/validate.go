package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
)

type serviceReport struct {
	ID       string   `json:"id"`
	Script   string   `json:"script"`
	Hooks    []string `json:"hooks"`
	Actions  []string `json:"actions"`
	Problems []string `json:"problems"`
}

type connectionReport struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Target    string `json:"target"`
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

type validateReport struct {
	OK          bool               `json:"ok"`
	Config      string             `json:"config"`
	Problems    []config.Problem   `json:"problems"`
	Services    []serviceReport    `json:"services"`
	Connections []connectionReport `json:"connections,omitempty"`
}

func cmdValidate(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("validate", `Check a configuration without starting anything.

Checks: YAML structure and unknown keys, required settings, every secret
source (files, environment, systemd credentials), connection references and
aliases, that each script parses in the sandbox, exports register(), declares
valid actions and has the hooks its on_revoke policy needs.

With --skip-secrets nothing is read from secret files, environment variables
or systemd credentials; use it for build-time checks (CI, a Nix build) on a
machine that does not hold the secrets.

Usage: bridgerr validate --config config.yaml [--connections] [--skip-secrets] [--json]`, stderr)
	cfgPath := fs.String("config", defaultConfig(), "path to config.yaml")
	checkConns := fs.Bool("connections", false, "also connect to every database / HTTP API")
	asJSON := fs.Bool("json", false, "print a machine-readable report")
	skipSecrets := fs.Bool("skip-secrets", false, "do not read secrets from files, environment or credentials")
	if code := parse(fs, args); code >= 0 {
		return code
	}
	if *skipSecrets && *checkConns {
		fmt.Fprintln(stderr, "bridgerr validate: --connections needs the secrets; drop --skip-secrets")
		return 2
	}

	rep := validateReport{Config: *cfgPath, Problems: []config.Problem{}, Services: []serviceReport{}}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		rep.Problems = append(rep.Problems, config.Problem{Level: "error", Path: *cfgPath, Message: err.Error()})
		return finishValidate(rep, *asJSON, stdout)
	}
	rep.Problems = append(rep.Problems, cfg.ValidateWith(config.ValidateOptions{SkipSecrets: *skipSecrets})...)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rt := sandbox.New(int64(cfg.Runtime.MemoryLimit), cfg.Runtime.Timeout.Std())
	for _, sc := range cfg.Services {
		sr := serviceReport{ID: sc.ID, Script: sc.ScriptPath, Hooks: []string{}, Actions: []string{}, Problems: []string{}}
		a, err := rt.LoadAdapter(ctx, sc.ScriptPath)
		if err != nil {
			var le *sandbox.LoadError
			if errors.As(err, &le) {
				sr.Problems = append(sr.Problems, le.Problems...)
			} else {
				sr.Problems = append(sr.Problems, err.Error())
			}
		} else {
			sr.Hooks = append(sr.Hooks, a.Hooks...)
			for _, d := range a.Actions {
				sr.Actions = append(sr.Actions, d.ID)
			}
			sr.Problems = append(sr.Problems, engine.CheckPolicy(sc, a)...)
		}
		rep.Services = append(rep.Services, sr)
	}

	if *checkConns {
		names := make([]string, 0, len(cfg.Connections))
		for name := range cfg.Connections {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			cr := connectionReport{Name: name, Type: cfg.Connections[name].Type}
			c, err := connector.Open(cfg.Connections[name])
			if err != nil {
				cr.Error = err.Error()
			} else {
				cr.Target = c.Target()
				cctx, done := context.WithTimeout(ctx, 10*time.Second)
				start := time.Now()
				err = c.Check(cctx)
				cr.LatencyMS = time.Since(start).Milliseconds()
				done()
				_ = c.Close()
				if err != nil {
					cr.Error = err.Error()
				} else {
					cr.OK = true
				}
			}
			rep.Connections = append(rep.Connections, cr)
		}
	}
	return finishValidate(rep, *asJSON, stdout)
}

func finishValidate(rep validateReport, asJSON bool, w io.Writer) int {
	errs, warns := 0, 0
	for _, p := range rep.Problems {
		if p.Level == "error" {
			errs++
		} else {
			warns++
		}
	}
	for _, s := range rep.Services {
		errs += len(s.Problems)
	}
	for _, c := range rep.Connections {
		if !c.OK {
			errs++
		}
	}
	rep.OK = errs == 0

	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(rep)
	} else {
		fmt.Fprintf(w, "config %s\n", rep.Config)
		for _, p := range rep.Problems {
			mark := "error  "
			if p.Level != "error" {
				mark = "warning"
			}
			fmt.Fprintf(w, "  %s  %s: %s\n", mark, p.Path, p.Message)
		}
		if len(rep.Problems) == 0 {
			fmt.Fprintln(w, "  ok")
		}
		for _, s := range rep.Services {
			fmt.Fprintf(w, "\nservice %s (%s)\n", s.ID, s.Script)
			if len(s.Hooks) > 0 {
				fmt.Fprintf(w, "  hooks    %s\n", strings.Join(s.Hooks, ", "))
			}
			if len(s.Actions) > 0 {
				fmt.Fprintf(w, "  actions  %s\n", strings.Join(s.Actions, ", "))
			}
			for _, p := range s.Problems {
				fmt.Fprintf(w, "  error    %s\n", strings.ReplaceAll(p, "\n", "\n           "))
			}
			if len(s.Problems) == 0 {
				fmt.Fprintln(w, "  ok")
			}
		}
		if len(rep.Connections) > 0 {
			fmt.Fprintln(w, "\nconnections")
			for _, c := range rep.Connections {
				if c.OK {
					fmt.Fprintf(w, "  ok       %s (%s, %s) in %dms\n", c.Name, c.Type, c.Target, c.LatencyMS)
				} else {
					fmt.Fprintf(w, "  error    %s (%s): %s\n", c.Name, c.Type, c.Error)
				}
			}
		}
		fmt.Fprintln(w)
		switch {
		case errs == 0 && warns == 0:
			fmt.Fprintln(w, "valid")
		case errs == 0:
			fmt.Fprintf(w, "valid, with %s\n", plural(warns, "warning"))
		default:
			fmt.Fprintf(w, "invalid: %s, %s\n", plural(errs, "error"), plural(warns, "warning"))
		}
	}
	if errs > 0 {
		return 1
	}
	return 0
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
