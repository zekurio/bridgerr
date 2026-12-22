package engine

import (
	"os"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/sandbox"
)

// A service whose YAML lacks something the adapter requires must not run, and
// the reason has to name the key to add.
func TestRequiresAreChecked(t *testing.T) {
	f := newFixture(t, func(s *config.Service) {
		s.OnRevoke = config.OnRevokeIgnore
		s.Settings = map[string]any{"tabel": "accounts"}
	}, "")
	f.user("u1", "ada", "ada@example.com", "users")
	sc := f.e.Service("demo").Cfg
	if err := os.WriteFile(sc.ScriptPath, []byte(`import { defineAdapter } from "bridgerr";
export default defineAdapter({
  requires: { connections: { db: "sqlite" }, settings: { table: { type: "string" } }, keys: ["signing"] },
  register: () => ({ externalId: "new" }),
});`), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(err error) {
		t.Helper()
		for _, want := range []string{"services.demo.settings.table is missing", "services.demo.keys.signing is missing"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("no %q in: %v", want, err)
			}
		}
	}

	// While running, the version that worked stays.
	_, err := f.e.Reload(f.ctx, System, "demo")
	check(err)
	if !f.e.Service("demo").Adapter.Has(sandbox.HookStatus) {
		t.Error("the unusable version replaced the running one")
	}

	// From the start, there is none.
	f.e = New(f.ctx, f.cfg, f.st, f.e.rt, f.e.conns, nil)
	svc := f.e.Service("demo")
	check(svc.LoadErr)
	if svc.Adapter != nil {
		t.Error("loaded without its settings and keys")
	}
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err == nil {
		t.Error("ran without its settings and keys")
	}

	a, err := f.e.rt.LoadAdapter(f.ctx, sc.ScriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, warnings := CheckRequires(f.cfg, sc, a); len(warnings) != 1 || !strings.Contains(warnings[0], "services.demo.settings.tabel") {
		t.Errorf("warnings = %q", warnings)
	}
	f.cfg.Connections["appdb"].Type = config.ConnHTTP
	problems, _ := CheckRequires(f.cfg, sc, a)
	if all := strings.Join(problems, "\n"); !strings.Contains(all, "services.demo.connections.db is a connection of type http: the adapter needs sqlite") {
		t.Errorf("problems = %s", all)
	}
}
