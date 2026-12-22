// Command bridgerr is an OIDC account portal and SCIM provisioning bridge
// for apps that support neither.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/sdk"
	"github.com/zekurio/bridgerr/internal/server"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

const usageText = `bridgerr gives people one place for their accounts in apps without OIDC or SCIM

Usage:
  bridgerr serve    --config config.yaml
  bridgerr dev      [--config config.yaml [--mock]]
  bridgerr new      ID --connection postgres|sqlite|http
  bridgerr test     FILE|DIR...
  bridgerr test     --config config.yaml --service ID --event EVENT [--user user.json] [--mock]
  bridgerr validate --config config.yaml
  bridgerr sdk      > bridgerr.d.ts
  bridgerr version

Commands:
  serve      Run the portal, the SCIM receiver and the reconciliation engine.
  dev        Try the portal on this machine: a demo homelab or your own
             services, without an identity provider.
  new        Write a working adapter with its scenario to start from.
  validate   Check the configuration, secret files, connection references,
             script syntax and adapter exports. Exits non-zero on errors.
  test       Run adapter hooks in the real sandbox: the scenarios of a file or
             directory, or one hook against mock or live connections.
  sdk        Print the TypeScript definitions (bridgerr.d.ts) for this version.
  version    Print the version.

Run "bridgerr <command> -h" for the flags of a command.
The config path defaults to $BRIDGERR_CONFIG, then /etc/bridgerr/config.yaml.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func defaultConfig() string {
	if p := os.Getenv("BRIDGERR_CONFIG"); p != "" {
		return p
	}
	return "/etc/bridgerr/config.yaml"
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "serve":
		return cmdServe(args[1:], stderr)
	case "dev":
		return cmdDev(args[1:], stderr)
	case "new":
		return cmdNew(args[1:], stdout, stderr)
	case "validate":
		return cmdValidate(args[1:], stdout, stderr)
	case "test":
		return cmdTest(args[1:], stdin, stdout, stderr)
	case "sdk":
		fmt.Fprint(stdout, sdk.AdapterDTS)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "bridgerr", version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usageText)
		return 0
	}
	fmt.Fprintf(stderr, "bridgerr: unknown command %q\n\n%s", args[0], usageText)
	return 2
}

// newFlags creates a flag set that prints its own usage on -h.
func newFlags(name, summary string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("bridgerr "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "%s\n\nFlags:\n", summary)
		fs.PrintDefaults()
	}
	return fs
}

// parse returns the exit code to stop with, or -1 to continue.
func parse(fs *flag.FlagSet, args []string) int {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	return -1
}

func newLogger(w io.Writer, level, format string) (*slog.Logger, error) {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "info", "":
		lv = slog.LevelInfo
	case "warn", "warning":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		return nil, fmt.Errorf("unknown log level %q (debug, info, warn, error)", level)
	}
	opts := &slog.HandlerOptions{Level: lv}
	switch strings.ToLower(format) {
	case "text", "":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	}
	return nil, fmt.Errorf("unknown log format %q (text, json)", format)
}

func cmdServe(args []string, stderr io.Writer) int {
	fs := newFlags("serve", "Run bridgerr.\n\nUsage: bridgerr serve --config config.yaml", stderr)
	cfgPath := fs.String("config", defaultConfig(), "path to config.yaml")
	logLevel := fs.String("log-level", "info", "debug, info, warn or error")
	logFormat := fs.String("log-format", "text", "text or json")
	if code := parse(fs, args); code >= 0 {
		return code
	}
	log, err := newLogger(stderr, *logLevel, *logFormat)
	if err != nil {
		fmt.Fprintln(stderr, "bridgerr:", err)
		return 2
	}
	slog.SetDefault(log)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "bridgerr:", err)
		return 1
	}
	problems := cfg.Validate()
	for _, p := range problems {
		if p.Level == "error" {
			log.Error("configuration", "at", p.Path, "problem", p.Message)
		} else {
			log.Warn("configuration", "at", p.Path, "problem", p.Message)
		}
	}
	if problems.HasErrors() {
		fmt.Fprintf(stderr, "bridgerr: the configuration has errors; run `bridgerr validate --config %s` for the full report\n", *cfgPath)
		return 1
	}

	srv, err := server.New(cfg, server.Options{Version: version, Log: log})
	if err != nil {
		fmt.Fprintln(stderr, "bridgerr:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintln(stderr, "bridgerr:", err)
		return 1
	}
	return 0
}
