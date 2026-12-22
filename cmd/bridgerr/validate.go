package main

import (
	"context"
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
	Warnings []string `json:"warnings"`
	// Add is the YAML that would satisfy the adapter's requires, and Source
	// the file it belongs in.
	Add    string `json:"add,omitempty"`
	Source string `json:"source"`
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
valid actions, has the hooks its on_revoke policy needs and gets the
connections, settings and keys it requires.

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
		sr := serviceReport{ID: sc.ID, Script: sc.ScriptPath, Hooks: []string{}, Actions: []string{}, Problems: []string{}, Warnings: []string{}, Source: sc.Source}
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
			problems, warnings := engine.CheckRequires(cfg, sc, a)
			sr.Problems = append(sr.Problems, problems...)
			sr.Warnings = append(sr.Warnings, warnings...)
			sr.Add = missingYAML(cfg, sc, a)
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
				cr.OK = err == nil || connector.CheckWarning(err)
				if err != nil {
					cr.Error = err.Error()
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
		warns += len(s.Warnings)
	}
	for _, c := range rep.Connections {
		if !c.OK {
			errs++
		} else if c.Error != "" {
			warns++
		}
	}
	rep.OK = errs == 0

	if asJSON {
		writeJSON(w, rep)
	} else {
		newPrinter(w).validation(rep, errs, warns)
	}
	if errs > 0 {
		return 1
	}
	return 0
}

func (p *printer) validation(rep validateReport, errs, warns int) {
	p.printf("%s\n", p.bold(rep.Config))
	width := 0
	for _, pr := range rep.Problems {
		width = max(width, len(pr.Path))
	}
	for _, pr := range rep.Problems {
		mark := p.red("error  ")
		if pr.Level != "error" {
			mark = p.yellow("warning")
		}
		p.printf("  %s  %-*s  %s\n", mark, width, pr.Path, pr.Message)
	}
	if len(rep.Problems) == 0 {
		p.printf("  %s\n", p.green("ok"))
	}
	for _, s := range rep.Services {
		p.printf("\n%s  %s\n", p.bold("service "+s.ID), p.dim(nearPath(s.Script)))
		if len(s.Hooks) > 0 {
			p.field("  ", "hooks", strings.Join(s.Hooks, ", "))
		}
		if len(s.Actions) > 0 {
			p.field("  ", "actions", strings.Join(s.Actions, ", "))
		}
		for _, problem := range s.Problems {
			p.printf("  %s  %s\n", p.red("error  "), strings.ReplaceAll(problem, "\n", "\n           "))
		}
		for _, w := range s.Warnings {
			p.printf("  %s  %s\n", p.yellow("warning"), strings.ReplaceAll(w, "\n", "\n           "))
		}
		if s.Add != "" {
			p.printf("\n  %s\n", p.dim("add to "+nearPath(s.Source)))
			p.block("    ", p.cyan(s.Add))
		}
		if len(s.Problems) == 0 && len(s.Warnings) == 0 {
			p.printf("  %s\n", p.green("ok"))
		}
	}
	if len(rep.Connections) > 0 {
		p.printf("\n%s\n", p.bold("connections"))
		for _, c := range rep.Connections {
			switch {
			case c.Error == "":
				p.printf("  %s       %s (%s, %s) in %d ms\n", p.green("ok"), c.Name, c.Type, c.Target, c.LatencyMS)
			case c.OK:
				p.printf("  %s  %s (%s): %s\n", p.yellow("warning"), c.Name, c.Type, c.Error)
			default:
				p.printf("  %s  %s (%s): %s\n", p.red("error  "), c.Name, c.Type, c.Error)
			}
		}
	}
	p.printf("\n")
	switch {
	case errs == 0 && warns == 0:
		p.printf("%s\n", p.green("valid"))
	case errs == 0:
		p.printf("%s, with %s\n", p.green("valid"), plural(warns, "warning"))
	default:
		p.printf("%s: %s, %s\n", p.red("invalid"), plural(errs, "error"), plural(warns, "warning"))
	}
}
