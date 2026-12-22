package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/zekurio/bridgerr/internal/devmode"
)

func cmdDev(args []string, stderr io.Writer) int {
	fs := newFlags("dev", `Run bridgerr on this machine without an identity provider.

The sign-in page offers personas instead of asking for a password. Without
--config it shows a made-up homelab with every kind of account state. With
--config it runs your own services. Scripts are reloaded when they change.

Without --mock the connections of --config are real: whatever a persona does
creates, changes and deletes accounts in those apps.

With --mock their databases and APIs stay out of it. The scenario beside each
script (notes.test.yaml for notes.js) says how the app answers: a schema
becomes an in-memory database, fixtures become answers. --mock=fixtures.json
takes the answers from that file instead.

It signs anybody in, so it only listens on loopback.

Usage: bridgerr dev [--demo] [--config config.yaml [--mock[=fixtures.json]]]`, stderr)
	cfgPath := fs.String("config", "", "run the services of this config.yaml instead of the demo")
	demo := fs.Bool("demo", false, "run the demo homelab (the default without --config)")
	var mock mockFlag
	fs.Var(&mock, "mock", "with --config: use mock connections that answer as the scenarios say, or from a fixtures `file`")
	listen := fs.String("listen", devmode.DefaultListen, "loopback host:port to listen on")
	baseURL := fs.String("base-url", "", "origin the browser uses when it is not --listen, e.g. a Vite dev server that proxies here")
	database := fs.String("database", "", "with --config: keep bridgerr's own state in this SQLite `file`, which must be new or from an earlier run (default: temporary)")
	logLevel := fs.String("log-level", "info", "debug, info, warn or error")
	logFormat := fs.String("log-format", "text", "text or json")
	if code := parse(fs, args); code >= 0 {
		return code
	}
	fail := func(code int, err any) int {
		fmt.Fprintln(stderr, "bridgerr dev:", err)
		return code
	}
	if fs.NArg() > 0 {
		return fail(2, fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	}
	if *demo && *cfgPath != "" {
		return fail(2, "use either --demo or --config")
	}
	log, err := newLogger(stderr, *logLevel, *logFormat)
	if err != nil {
		return fail(2, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = devmode.Run(ctx, devmode.Options{
		Config: *cfgPath, Mock: mock.on, Fixtures: mock.file, Listen: *listen, BaseURL: *baseURL,
		Database: *database, Version: version, Log: log, Out: stderr,
	})
	if err != nil {
		return fail(1, err)
	}
	return 0
}
