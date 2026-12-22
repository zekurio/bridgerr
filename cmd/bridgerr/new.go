package main

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/sdk"
)

//go:embed templates
var templates embed.FS

const newUsage = `Write a working adapter to start from.

Usage: bridgerr new ID --connection postgres|sqlite|http [--dir DIR]

Creates, below DIR (the directory of your config.yaml):

  scripts/ID.js           the adapter, for an app with a plain users table or API
  scripts/ID.test.yaml    a scenario that tests it: bridgerr test scripts/ID.test.yaml
  scripts/bridgerr.d.ts   types for your editor
  scripts/jsconfig.json   turns type checking on for the scripts
  services.d/ID.yaml      the service that uses the adapter
  config.yaml             with the connection; an existing one is kept, and
                          the connection to add to it is printed

Existing files are never overwritten. An existing bridgerr.d.ts or
jsconfig.json is kept.`

// newService is what the templates get to see.
type newService struct {
	ID, Name, Alias, Connection, Scenario string
	// Stanza is the connection for config.yaml.
	Stanza string
}

var stanzas = map[string]string{
	config.ConnPostgres: `connections:
  {{.Connection}}:
    type: postgres
    dsn: { file: /run/secrets/{{.ID}}-dsn } # postgres://role:password@host:5432/database
`,
	config.ConnSQLite: `connections:
  {{.Connection}}:
    type: sqlite
    path: /var/lib/{{.ID}}/app.db
`,
	config.ConnHTTP: `connections:
  {{.Connection}}:
    type: http
    base_url: https://{{.ID}}.example.com/api
    bearer_token: { file: /run/secrets/{{.ID}}-token }
`,
}

// newFile is one file `bridgerr new` writes. Shared files serve every
// adapter in the directory, so an existing one is kept.
type newFile struct {
	path, what, content string
	shared              bool
}

func render(name, text string, data any) (string, error) {
	t, err := template.New(name).Parse(text)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	err = t.Execute(&sb, data)
	return sb.String(), err
}

func newServiceFor(id, kind string) newService {
	s := newService{ID: id, Name: strings.NewReplacer("-", " ", "_", " ").Replace(id), Alias: "db"}
	s.Name = strings.ToUpper(s.Name[:1]) + s.Name[1:]
	if kind == config.ConnHTTP {
		s.Alias = "api"
	}
	s.Connection = strings.ReplaceAll(id, "-", "_") + "_" + s.Alias
	if c := id[0]; c >= '0' && c <= '9' {
		s.Connection = "app_" + s.Connection // connection names are identifiers
	}
	return s
}

// newFiles returns everything to write. config.yaml comes first.
func newFiles(dir, kind string, s newService) ([]newFile, error) {
	scripts := filepath.Join(dir, "scripts")
	files := []newFile{
		{path: filepath.Join(dir, "config.yaml"), what: "the configuration, with the connection", content: "config.yaml", shared: true},
		{path: filepath.Join(scripts, s.ID+".js"), what: "the adapter", content: kind + ".js"},
		{path: s.Scenario, what: "the scenario that tests it", content: kind + ".test.yaml"},
	}
	if kind == config.ConnSQLite {
		files = append(files, newFile{path: filepath.Join(scripts, s.ID+".schema.sql"), what: "the app's tables, for the scenario", content: "sqlite.schema.sql"})
	}
	files = append(files,
		newFile{path: filepath.Join(dir, "services.d", s.ID+".yaml"), what: "the service", content: "service.yaml"},
		newFile{path: filepath.Join(scripts, "jsconfig.json"), what: "type checking for your editor", content: "jsconfig.json", shared: true},
	)
	for i, f := range files {
		raw, err := templates.ReadFile("templates/" + f.content)
		if err != nil {
			return nil, err
		}
		files[i].content = string(raw)
		if strings.HasSuffix(f.path, ".yaml") {
			if files[i].content, err = render(f.path, string(raw), s); err != nil {
				return nil, err
			}
		}
	}
	return append(files, newFile{
		path: filepath.Join(scripts, "bridgerr.d.ts"), what: "the types behind it", content: sdk.AdapterDTS, shared: true,
	}), nil
}

func cmdNew(args []string, stdout, stderr io.Writer) int {
	flags := newFlags("new", newUsage, stderr)
	kind := flags.String("connection", "", "postgres, sqlite or http: how the adapter reaches the app")
	dir := flags.String("dir", ".", "directory of config.yaml")
	rest, code := parseMixed(flags, args)
	if code >= 0 {
		return code
	}
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(stderr, "bridgerr new: "+format+"\n", a...)
		return code
	}
	if len(rest) != 1 {
		return fail(2, "name the service, e.g. bridgerr new notes --connection sqlite")
	}
	id := rest[0]
	if !config.ValidServiceID(id) {
		return fail(2, "%q cannot be a service id: use lower case letters, digits, - and _", id)
	}
	if stanzas[*kind] == "" {
		return fail(2, "--connection must be postgres, sqlite or http, not %q", *kind)
	}

	s := newServiceFor(id, *kind)
	s.Scenario = filepath.Join(*dir, "scripts", id+".test.yaml")
	var err error
	if s.Stanza, err = render("stanza", stanzas[*kind], s); err != nil {
		return fail(1, "%v", err)
	}
	files, err := newFiles(*dir, *kind, s)
	if err != nil {
		return fail(1, "%v", err)
	}
	// Look before writing, so a refusal leaves nothing half done.
	var taken, notes []string
	write := files[:0]
	for _, f := range files {
		old, err := os.ReadFile(f.path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			write = append(write, f)
		case err != nil:
			return fail(1, "%v", err)
		case !f.shared:
			taken = append(taken, f.path)
		case strings.HasSuffix(f.path, ".d.ts") && string(old) != f.content:
			notes = append(notes, fmt.Sprintf("%s is from another version of bridgerr. Refresh it with: bridgerr sdk > %s", f.path, f.path))
		}
	}
	if len(taken) > 0 {
		return fail(1, "%s already exists; nothing was written", strings.Join(taken, ", "))
	}
	for _, f := range write {
		if err := writeNew(f.path, f.content); err != nil {
			return fail(1, "%v", err)
		}
	}

	p := newPrinter(stdout)
	width := 0
	for _, f := range write {
		width = max(width, len(f.path))
	}
	p.printf("Created\n")
	for _, f := range write {
		p.printf("  %s  %s\n", p.bold(fmt.Sprintf("%-*s", width, f.path)), p.dim(f.what))
	}
	cfgPath := filepath.Join(*dir, "config.yaml")
	if len(write) == 0 || write[0].path != cfgPath {
		// Printed at the margin, so that it can be pasted as it is.
		entry, where := s.Stanza, cfgPath
		if hasConnections(cfgPath) {
			_, entry, _ = strings.Cut(entry, "\n")
			where = "connections: in " + cfgPath
		}
		p.printf("\nAdd the connection to %s\n\n%s", where, p.cyan(entry))
	}
	for _, note := range notes {
		p.printf("\n%s  %s\n", p.yellow("note"), note)
	}
	p.printf("\nNext\n")
	p.printf("  %s\n", p.bold("bridgerr test "+s.Scenario))
	p.printf("  %s\n", p.bold("bridgerr dev --config "+cfgPath+" --mock"))
	p.printf("  Both work as written. Then make the adapter and its test match the real app: the table\n  and column names or API paths first.\n")
	return 0
}

// hasConnections reports whether a config.yaml has a connections: section,
// which YAML allows only once.
func hasConnections(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var cfg map[string]any
	_ = yaml.Unmarshal(raw, &cfg)
	_, ok := cfg["connections"]
	return ok
}

// writeNew creates a file and fails when it exists by now.
func writeNew(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, content); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
