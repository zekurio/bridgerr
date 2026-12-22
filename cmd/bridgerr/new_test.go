package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/sdk"
)

var kinds = []string{"postgres", "sqlite", "http"}

// tree returns every file below the current directory with its content.
func tree(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		files[path] = string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestNewAdapterWorksAsWritten(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			t.Chdir(t.TempDir())
			out := mustRun(t, "new", "note-book", "--connection", kind)
			mustContain(t, out, "scripts/note-book.js", "services.d/note-book.yaml", "bridgerr test scripts/note-book.test.yaml")

			got := mustRun(t, "test", "scripts/note-book.test.yaml")
			mustContain(t, got, "1 scenario passed")
			if strings.Contains(got, "warn") || strings.Contains(got, "skip") {
				t.Errorf("the scenario is not clean:\n%s", got)
			}
			// Every hook and action the adapter has is in the scenario.
			for _, hook := range []string{"find", "register", "status", "update", "suspend", "resume", "delete", "action:reset_password"} {
				if !regexp.MustCompile(`ok +` + hook + `\b`).MatchString(got) {
					t.Errorf("the scenario does not run %s:\n%s", hook, got)
				}
			}

			// Only the blanks keep the configuration from being valid.
			raw, _ := os.ReadFile("config.yaml")
			writeFile(t, "config.yaml", strings.NewReplacer(
				`base_url: ""`, `base_url: "https://accounts.example.com"`,
				`issuer: ""`, `issuer: "https://id.example.com"`,
				`client_id: ""`, `client_id: bridgerr`,
				`  # client_secret`, `  client_secret`,
				`admin_groups: []`, `admin_groups: [admins]`,
			).Replace(string(raw)))
			valid := mustRun(t, "validate", "--config", "config.yaml", "--skip-secrets")
			mustContain(t, valid, "service note-book", "\nvalid")
		})
	}
}

// The generated scenarios find an adapter that does the wrong thing.
func TestNewScenariosHaveTeeth(t *testing.T) {
	for _, kind := range kinds {
		t.Chdir(t.TempDir())
		mustRun(t, "new", "notes", "--connection", kind)
		raw, _ := os.ReadFile("scripts/notes.js")
		for name, change := range map[string]struct{ old, new, want string }{
			"suspend leaves the account on":  {`disabled(:| =) (true|1)`, "disabled$1 false", `FAIL +suspend`},
			"no check for a missing account": {`throw new AccountMissingError\(\);`, "return;", `FAIL +action:reset_password +hands out no password`},
			"update sends the old address":   {`(?s)(update\(ctx\) \{.*?)ctx\.options`, "${1}ctx.prevOptions", `FAIL +update`},
		} {
			broken := regexp.MustCompile(change.old).ReplaceAllString(string(raw), change.new)
			if broken == string(raw) {
				t.Fatalf("%s: %s: nothing to break", kind, name)
			}
			writeFile(t, "scripts/notes.js", broken)
			code, out, _ := cli("test", "scripts/notes.test.yaml")
			if code != 1 || !regexp.MustCompile(change.want).MatchString(out) {
				t.Errorf("%s: %s: exit %d\n%s", kind, name, code, out)
			}
		}
	}
}

func TestNewAdaptersTypeCheck(t *testing.T) {
	tsc, err := filepath.Abs("../../web/node_modules/.bin/tsc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tsc); err != nil {
		t.Skip("needs TypeScript: npm ci --prefix web")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("needs node")
	}
	t.Chdir(t.TempDir())
	for _, kind := range kinds {
		mustRun(t, "new", kind+"-app", "--connection", kind)
	}
	if out, err := exec.Command(tsc, "-p", "scripts/jsconfig.json").CombinedOutput(); err != nil {
		t.Errorf("tsc: %v\n%s", err, out)
	}
	// The check has teeth: a typo in a hook is found.
	raw, _ := os.ReadFile("scripts/sqlite-app.js")
	broken := strings.Replace(string(raw), "ctx.options.username", "ctx.options.usrname", 1)
	writeFile(t, "scripts/sqlite-app.js", broken)
	if out, err := exec.Command(tsc, "-p", "scripts/jsconfig.json").CombinedOutput(); err == nil || !strings.Contains(string(out), "usrname") {
		t.Errorf("a misspelled option passes the type check: %v\n%s", err, out)
	}
}

func TestNewNeverOverwrites(t *testing.T) {
	t.Chdir(t.TempDir())
	// One file in the way is enough, and nothing else may appear.
	writeFile(t, "services.d/notes.yaml", "name: mine\n")
	before := tree(t)
	code, _, errs := cli("new", "notes", "--connection", "sqlite")
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	mustContain(t, errs, "services.d/notes.yaml already exists", "nothing was written")
	if after := tree(t); len(after) != len(before) || after["services.d/notes.yaml"] != "name: mine\n" {
		t.Errorf("files changed: %v", after)
	}

	// Files that serve every adapter are kept, and an old one is pointed out.
	writeFile(t, "scripts/jsconfig.json", "{}")
	writeFile(t, "scripts/bridgerr.d.ts", "// older\n")
	out := mustRun(t, "new", "wiki", "--connection", "postgres")
	mustContain(t, out, "bridgerr sdk > scripts/bridgerr.d.ts")
	files := tree(t)
	if files["scripts/jsconfig.json"] != "{}" || files["scripts/bridgerr.d.ts"] != "// older\n" {
		t.Error("a shared file was overwritten")
	}
	writeFile(t, "scripts/bridgerr.d.ts", sdk.AdapterDTS)
	if out := mustRun(t, "new", "chat", "--connection", "http"); strings.Contains(out, "bridgerr sdk") {
		t.Errorf("a current bridgerr.d.ts is called outdated:\n%s", out)
	}
}

// An existing config.yaml stays as it is, and what is printed fits into it.
func TestNewSaysWhatToAddToTheConfig(t *testing.T) {
	for name, before := range map[string]string{
		"without connections": baseConfig,
		"with connections":    baseConfig + "connections:\n  other_db: { type: sqlite, path: other.db }\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			writeFile(t, "config.yaml", before)
			out := mustRun(t, "new", "notes", "--connection", "sqlite")
			if tree(t)["config.yaml"] != before {
				t.Error("config.yaml was changed")
			}
			_, rest, ok := strings.Cut(out, "Add the connection to ")
			if !ok {
				t.Fatalf("no connection was printed:\n%s", out)
			}
			_, rest, _ = strings.Cut(rest, "\n\n")
			add, _, _ := strings.Cut(rest, "\n\n")
			writeFile(t, "config.yaml", before+add+"\n")
			mustContain(t, mustRun(t, "validate", "--config", "config.yaml"), "service notes", "\nvalid")
		})
	}
}

func TestNewInAnotherDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	out := mustRun(t, "new", "--dir", "etc", "--connection", "sqlite", "2fa")
	mustContain(t, out, "bridgerr dev --config etc/config.yaml --mock")
	mustContain(t, tree(t)["etc/config.yaml"], "\n  app_2fa_db:\n    type: sqlite\n")
	mustRun(t, "test", "etc/scripts/2fa.test.yaml")
}

func TestNewArguments(t *testing.T) {
	t.Chdir(t.TempDir())
	for want, args := range map[string][]string{
		"name the service":           {"new", "--connection", "sqlite"},
		"--connection must be":       {"new", "notes"},
		"cannot be a service id":     {"new", "../notes", "--connection", "sqlite"},
		"mysql":                      {"new", "notes", "--connection", "mysql"},
		"flag provided but not defi": {"new", "notes", "--conn", "sqlite"},
	} {
		code, _, errs := cli(args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
		mustContain(t, errs, want)
	}
	if files := tree(t); len(files) != 0 {
		t.Errorf("a refused command wrote %v", files)
	}
}
