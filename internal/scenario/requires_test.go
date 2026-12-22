package scenario

import (
	"strings"
	"testing"
)

const requiring = `
export const requires = {
  connections: { db: ["sqlite", "postgres"], api: "http" },
  settings: { quota: { type: "number" }, table: { type: "string", default: "users" } },
  keys: ["hmac"],
};
export function register(ctx) {
  ctx.conn.api.get("/ping");
  return {
    externalId: ctx.conn.db.type,
    state: { quota: ctx.settings.quota, table: ctx.settings.table, sig: ctx.crypto.hmacSha256(ctx.keys.hmac, "x") },
  };
}
`

func TestTheAdapterDeclaresItsConnections(t *testing.T) {
	files := map[string]string{"r.js": requiring}
	// Types, defaults and a stand-in key come from requires.
	rep := runScenario(t, `
script: r.js
settings: { quota: 5 }
fixtures: { api: { request: [{ path: /ping }] } }
steps:
  - run: register
    expect: { externalId: sqlite, state: { quota: 5, table: users, sig: "/^[0-9a-f]{64}$/" } }
`, files)
	mustPass(t, rep)
	if rep.Connections["db"] != "mock sqlite" || rep.Connections["api"] != "mock http" {
		t.Errorf("connections: %v", rep.Connections)
	}

	// The scenario picks among the accepted types.
	mustPass(t, runScenario(t, `
script: r.js
settings: { quota: 5 }
connections: { db: { type: postgres } }
fixtures: { api: { request: [{ path: /ping }] } }
steps: [{ run: register, expect: { externalId: postgres } }]
`, files))
}

func TestRequiresProblemsNameTheScenarioKey(t *testing.T) {
	files := map[string]string{"r.js": requiring}
	for want, scenario := range map[string]string{
		"settings.quota is missing":                "script: r.js\nsteps: [register]",
		"settings.quota must be a number":          "script: r.js\nsettings: { quota: lots }\nsteps: [register]",
		"connections.db is a connection of type h": "script: r.js\nsettings: { quota: 1 }\nconnections: { db: { type: http } }\nsteps: [register]",
	} {
		rep := runScenario(t, scenario, files)
		if rep.OK || len(rep.Problems) != 1 || !strings.HasPrefix(rep.Problems[0], want) {
			t.Errorf("want %q, got %s", want, dump(rep))
		}
	}
	rep := runScenario(t, `
script: r.js
settings: { quota: 5, tabel: accounts }
fixtures: { api: { request: [{ path: /ping }] } }
steps: [register]
`, files)
	mustPass(t, rep)
	if len(rep.Warnings) != 1 || !strings.HasPrefix(rep.Warnings[0], "settings.tabel is not a setting") {
		t.Errorf("warnings: %q", rep.Warnings)
	}
}
