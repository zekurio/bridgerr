package engine

import (
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/config"
)

// A setting that options() uses changes the accounts it is about.
func TestChangedSettingRunsUpdate(t *testing.T) {
	script := strings.Replace(demoScript,
		`export function options(u) { return { username: u.username, email: u.email }; }`,
		`export function options(u, { settings }) { return { username: u.username, email: u.username + "@" + settings.domain }; }`, 1)
	f := newFixture(t, func(sc *config.Service) { sc.Settings["domain"] = "old.example" }, script)
	f.user("u1", "ada", "ada@example.com", "users")
	if _, err := f.e.Activate(f.ctx, f.admin, "u1", "demo"); err != nil {
		t.Fatal(err)
	}
	if got := f.account("ada").Email; got != "ada@old.example" {
		t.Fatalf("email = %s", got)
	}
	f.cfg.Services[0].Settings = map[string]any{"domain": "new.example"} // as after a restart
	f.login("u1")
	if got := f.account("ada").Email; got != "ada@new.example" {
		t.Errorf("email = %s", got)
	}
}
