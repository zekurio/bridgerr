package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const needy = `
export const requires = {
  connections: { db: "postgres", api: ["http"] },
  settings: {
    quota: { type: "number", description: "Megabytes per user." },
    table: { type: "string", default: "users" },
  },
  keys: ["hmac"],
};
export function register(ctx) { return { externalId: "x" }; }
`

func TestValidateNamesWhatToAdd(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "scripts/needy.js", needy)
	conns := `connections:
  main: { type: postgres, dsn: { value: "postgres:///a" } }
  one: { type: http, base_url: "http://one.internal" }
  two: { type: http, base_url: "http://two.internal" }
`
	service := "script: needy.js\non_revoke: ignore\nsettings: { tabel: accounts }\n"
	writeFile(t, "config.yaml", baseConfig+conns)
	writeFile(t, "services.d/needy.yaml", service)

	code, out, _ := cli("validate", "--config", "config.yaml")
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	mustContain(t, out,
		"services.needy.connections.db is missing", "services.needy.settings.quota is missing", "services.needy.keys.hmac is missing",
		"warning  services.needy.settings.tabel is not a setting of this adapter",
		"add to services.d/needy.yaml", "invalid: 4 errors, ")

	// The YAML to add works once its placeholders are filled in. There is one
	// Postgres connection to choose from, but two HTTP ones.
	_, raw, _ := cli("validate", "--config", "config.yaml", "--json")
	var rep validateReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil || rep.OK || len(rep.Services) != 1 {
		t.Fatalf("report: %v\n%s", err, raw)
	}
	add := rep.Services[0].Add
	mustContain(t, add, "db: main", "api: <name>", "quota: <number> # Megabytes per user.")
	writeFile(t, "secret", "signing-key")
	add = strings.NewReplacer("api: <name>", "api: one", "<number>", "500", "/path/to/secret", "secret").Replace(add)
	writeFile(t, "services.d/needy.yaml", "script: needy.js\non_revoke: ignore\n"+add)
	mustContain(t, mustRun(t, "validate", "--config", "config.yaml"), "service needy", "\nvalid")

	// In config.yaml the same lines belong below the service.
	writeFile(t, "services.d/needy.yaml", "")
	writeFile(t, "config.yaml", baseConfig+conns+"services:\n  inline:\n    script: needy.js\n    on_revoke: ignore\n")
	_, raw, _ = cli("validate", "--config", "config.yaml", "--json")
	rep = validateReport{}
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Services {
		if s.ID == "inline" && !strings.HasPrefix(s.Add, "services:\n  inline:\n    connections:\n      api:") {
			t.Errorf("to add: %s", s.Add)
		}
	}
}

func TestValidateShowsTheLine(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "config.yaml", baseConfig+"services:\n  broken: { script: broken.js }\n")
	writeFile(t, "broken.js", "export function register(ctx) {\n  const a = ;\n}\n")
	code, out, _ := cli("validate", "--config", "config.yaml")
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	mustContain(t, out, "SyntaxError", "broken.js:2", "2 |   const a = ;")
}
