package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const fullConfig = `
server:
  listen: "[::1]:9000"
  base_url: https://accounts.example.com/
  session_ttl: 2h
database:
  path: state/bridgerr.db
  audit_retention: 30d
oidc:
  issuer: https://id.example.com
  client_id: bridgerr
  client_secret: { file: secrets/oidc }
  name: Pocket ID
scim:
  enabled: true
  token: { env: BRIDGERR_TEST_SCIM_TOKEN }
admin_groups: [admins]
groups_source: scim
runtime:
  timeout: 5s
  memory_limit: 16MiB
connections:
  invidious_db:
    type: postgres
    dsn: { credential: invidious-dsn }
  appfile:
    type: sqlite
    path: data/app.db
    read_only: true
  api:
    type: http
    base_url: https://app.internal/api
    bearer_token: { value: literal-token }
    headers:
      X-Tenant: { file: secrets/tenant }
services:
  invidious:
    name: Invidious
    url: https://yt.example.com
    connections: { db: invidious_db }
    access: { groups: [media] }
    provision: auto
    on_revoke: delete
    delete_after: 0
    timeout: 20s
    settings: { domain: yt.example.com }
  plain:
    connections: [appfile, api]
`

func TestLoadAppliesDefaultsAndResolvesPaths(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "config.yaml", fullConfig)
	write(t, dir, "secrets/oidc", "oidc-secret\n")
	write(t, dir, "secrets/tenant", "tenant-7")
	write(t, dir, "scripts/invidious.js", "export function register() {}")
	write(t, dir, "scripts/plain.js", "export function register() {}")
	absScript := write(t, dir, "elsewhere/wiki-adapter.js", "export function register() {}")
	write(t, dir, "services.d/wiki.yaml", "name: Wiki\nscript: "+absScript+"\non_revoke: ignore\n")
	write(t, dir, "services.d/zine.yaml", "script: "+absScript+"\non_revoke: delete\n")
	write(t, dir, "services.d/zoo.yaml", "script: "+absScript+"\non_revoke: delete\ndelete_after: 30d\n")
	write(t, dir, "services.d/README.md", "not a service")
	write(t, dir, "data/app.db", "")
	creds := filepath.Join(dir, "creds")
	write(t, creds, "invidious-dsn", "postgres://bridgerr:pw@db/invidious\n")
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	t.Setenv("BRIDGERR_TEST_SCIM_TOKEN", "scim-token-0123456789abcdef0123456789")

	// Load from another working directory: nothing may depend on it.
	t.Chdir(t.TempDir())
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// The only finding is the warning about the one inline secret.
	problems := cfg.Validate()
	if len(problems) != 1 || problems[0].Level != "warning" || problems[0].Path != "connections.api.bearer_token" {
		t.Fatalf("unexpected findings: %v", problems)
	}

	if cfg.Server.BaseURL != "https://accounts.example.com" || cfg.Server.SessionTTL.Std() != 2*time.Hour || !cfg.Secure() {
		t.Errorf("server: %+v", cfg.Server)
	}
	if cfg.Database.Path != filepath.Join(dir, "state/bridgerr.db") || cfg.Database.AuditRetention.Std() != 30*24*time.Hour {
		t.Errorf("database: %+v", cfg.Database)
	}
	if got := strings.Join(cfg.OIDC.Scopes, " "); got != "openid profile email groups" || cfg.OIDC.GroupsClaim != "groups" || cfg.OIDC.UsernameClaim != "preferred_username" {
		t.Errorf("oidc defaults: %+v", cfg.OIDC)
	}
	if cfg.Runtime.Timeout.Std() != 5*time.Second || cfg.Runtime.MemoryLimit != 16<<20 || cfg.GroupsSource != GroupsSCIM {
		t.Errorf("runtime/groups: %+v %q", cfg.Runtime, cfg.GroupsSource)
	}

	// Every secret source resolves, and never from the YAML text itself.
	for name, want := range map[string]struct {
		s    *Secret
		want string
	}{
		"file":       {&cfg.OIDC.ClientSecret, "oidc-secret"},
		"env":        {&cfg.SCIM.Token, "scim-token-0123456789abcdef0123456789"},
		"credential": {&cfg.Connections["invidious_db"].DSN, "postgres://bridgerr:pw@db/invidious"},
		"value":      {&cfg.Connections["api"].BearerToken, "literal-token"},
		"header":     {cfg.Connections["api"].Headers["X-Tenant"], "tenant-7"},
	} {
		if got, err := want.s.Resolve(); err != nil || got != want.want {
			t.Errorf("secret from %s: %q %v", name, got, err)
		}
	}
	if cfg.Connections["appfile"].Path != filepath.Join(dir, "data/app.db") {
		t.Errorf("sqlite path: %s", cfg.Connections["appfile"].Path)
	}

	// Services keep their order: config.yaml first, then drop-ins by name.
	var ids []string
	for _, s := range cfg.Services {
		ids = append(ids, s.ID)
	}
	if strings.Join(ids, ",") != "invidious,plain,wiki,zine,zoo" {
		t.Fatalf("service order: %v", ids)
	}
	inv := cfg.Services.Get("invidious")
	if inv.ScriptPath != filepath.Join(dir, "scripts/invidious.js") || inv.Provision != ProvisionAuto ||
		inv.OnRevoke != OnRevokeDelete || cfg.HookTimeout(inv) != 20*time.Second ||
		len(inv.Connections) != 1 || inv.Connections[0] != (Binding{Alias: "db", Connection: "invidious_db"}) ||
		inv.Settings["domain"] != "yt.example.com" {
		t.Errorf("invidious: %+v", inv)
	}
	plain := cfg.Services.Get("plain")
	if plain.Name != "plain" || plain.Provision != ProvisionManual || plain.OnRevoke != OnRevokeSuspend ||
		cfg.HookTimeout(plain) != 5*time.Second || len(plain.Connections) != 2 || plain.Connections[1].Alias != "api" {
		t.Errorf("plain: %+v", plain)
	}
	wiki := cfg.Services.Get("wiki")
	if wiki.ScriptPath != absScript || wiki.Source != filepath.Join(dir, "services.d/wiki.yaml") || wiki.OnRevoke != OnRevokeIgnore {
		t.Errorf("wiki: %+v", wiki)
	}
	for id, want := range map[string]time.Duration{
		"invidious": 0, "plain": 0, "wiki": 0, "zine": 7 * 24 * time.Hour, "zoo": 30 * 24 * time.Hour,
	} {
		if got := cfg.Services.Get(id).DeleteDelay(); got != want {
			t.Errorf("%s: accounts are deleted after %v, want %v", id, got, want)
		}
	}

	// Access policy.
	if !inv.HasAccess([]string{"x", "media"}) || inv.HasAccess([]string{"Media"}) || inv.HasAccess(nil) || !plain.HasAccess(nil) {
		t.Error("HasAccess")
	}
	if !cfg.IsAdmin([]string{"admins"}) || cfg.IsAdmin([]string{"users"}) {
		t.Error("IsAdmin")
	}
	if got := strings.Join(cfg.ServicesUsing("api"), ","); got != "plain" {
		t.Errorf("ServicesUsing: %s", got)
	}
}

func TestLoadRejectsWhatItDoesNotUnderstand(t *testing.T) {
	for name, yaml := range map[string]string{
		"unknown top-level key": "server: {base_url: https://a.example}\nfrobnicate: true\n",
		"unknown service key":   "services:\n  a: {scirpt: a.js}\n",
		"two secret sources":    "oidc:\n  client_secret: {file: a, env: B}\n",
		"unknown secret source": "oidc:\n  client_secret: {vault: a}\n",
		"bad duration":          "runtime: {timeout: soon}\n",
		"bad size":              "runtime: {memory_limit: lots}\n",
	} {
		dir := t.TempDir()
		if _, err := Load(write(t, dir, "config.yaml", yaml)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// The same service id in config.yaml and in a drop-in is a mistake.
	dir := t.TempDir()
	path := write(t, dir, "config.yaml", "services:\n  a: {}\n")
	write(t, dir, "services.d/a.yaml", "name: Again\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Errorf("duplicate service: %v", err)
	}
}

func TestValidateFindsProblems(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "config.yaml", `
server:
  base_url: http://accounts.example.com/portal
oidc:
  issuer: not a url
  client_secret: { file: missing-secret }
  scopes: [profile]
scim:
  enabled: true
groups_source: ldap
connections:
  db: { type: postgres }
  web: { type: http, base_url: "https://user:pw@app.internal/" }
  odd: { type: mysql }
services:
  Bad_ID:
    script: nope.js
    connections: { "1x": db, y: ghost }
    provision: sometimes
    on_revoke: explode
    delete_after: 7d
  hasty:
    script: nope.js
    on_revoke: delete
    delete_after: -1h
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	problems := cfg.Validate()
	if !problems.HasErrors() || problems.Err() == nil {
		t.Fatal("no errors reported")
	}
	text := problems.Err().Error()
	for _, want := range []string{
		"server.base_url", "oidc.issuer", "oidc.client_id", "oidc.client_secret", "oidc.scopes", "scim.token",
		"groups_source", "connections.db.dsn", "connections.web.base_url", "connections.odd",
		"services.Bad_ID", "services.Bad_ID.script", "services.Bad_ID.connections", "unknown connection \"ghost\"",
		"services.Bad_ID.provision", "services.Bad_ID.on_revoke", "services.hasty.delete_after",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no finding about %s in:\n%s", want, text)
		}
	}
	// Whoever sets on_revoke: suspend in a hurry may leave delete_after in place.
	if !slices.ContainsFunc(problems, func(p Problem) bool {
		return p.Path == "services.Bad_ID.delete_after" && p.Level == "warning"
	}) {
		t.Errorf("no warning about a delete_after without effect in %v", problems)
	}
	// A secret's value never shows up in a finding.
	if strings.Contains(text, "user:pw") {
		t.Errorf("finding leaks credentials:\n%s", text)
	}
}

func TestSecretIsNotPrintable(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "config.yaml", "server: {base_url: https://a.example}\noidc:\n  issuer: https://id.example\n  client_id: x\n  client_secret: hunter2-inline\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := cfg.OIDC.ClientSecret.Resolve(); err != nil || v != "hunter2-inline" {
		t.Fatalf("inline secret: %q %v", v, err)
	}
	if src := cfg.OIDC.ClientSecret.Source(); strings.Contains(src, "hunter2") {
		t.Errorf("Source() reveals the value: %s", src)
	}
	// Inline secrets work but are flagged.
	found := false
	for _, p := range cfg.Validate() {
		if p.Path == "oidc.client_secret" && p.Level == "warning" {
			found = true
		}
		if strings.Contains(p.Message, "hunter2") {
			t.Errorf("finding reveals the value: %s", p)
		}
	}
	if !found {
		t.Error("inline secret was not flagged")
	}
}

func TestServiceKeysAndSkipSecrets(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "scripts/app.js", "export function register() {}\n")
	write(t, dir, "hmac-key", "signing-material\n")
	path := write(t, dir, "config.yaml", `
server: { base_url: "https://accounts.example.com" }
oidc:
  issuer: https://id.example.com
  client_id: bridgerr
  client_secret: { credential: oidc-secret }
admin_groups: [admins]
services:
  app:
    settings: { hmac_key: oops, api_token: session }
    keys:
      signing: { file: hmac-key }
      absent: { env: BRIDGERR_TEST_KEY_THAT_IS_NOT_SET }
      "bad-name": { file: hmac-key }
`)
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	text := func(ps Problems) string {
		var b strings.Builder
		for _, p := range ps {
			b.WriteString(p.String() + "\n")
		}
		return b.String()
	}

	// With secrets: the missing credential and env variable are errors, the
	// readable key is not, and the secret-looking setting is flagged.
	full := text(cfg.Validate())
	for _, want := range []string{
		"error: oidc.client_secret", "error: services.app.keys.absent", "error: services.app.keys.bad-name",
		"warning: services.app.settings.hmac_key",
	} {
		if !strings.Contains(full, want) {
			t.Errorf("no %q in:\n%s", want, full)
		}
	}
	for _, not := range []string{"services.app.keys.signing", "settings.api_token", "signing-material"} {
		if strings.Contains(full, not) {
			t.Errorf("unexpected %q in:\n%s", not, full)
		}
	}

	// Without: nothing is read, only the structural problem remains.
	offline := cfg.ValidateWith(ValidateOptions{SkipSecrets: true})
	if got := text(offline); strings.Contains(got, "oidc.client_secret") || strings.Contains(got, "keys.absent") ||
		!strings.Contains(got, "error: services.app.keys.bad-name") {
		t.Errorf("offline validation:\n%s", got)
	}

	svc := cfg.Services.Get("app")
	if _, err := svc.KeyMaterial(); err == nil || strings.Contains(err.Error(), "signing-material") {
		t.Errorf("KeyMaterial with an unreadable key: %v", err)
	}
	delete(svc.Keys, "absent")
	delete(svc.Keys, "bad-name")
	keys, err := svc.KeyMaterial()
	if err != nil || string(keys["signing"]) != "signing-material" {
		t.Errorf("KeyMaterial = %q, %v", keys, err)
	}
}
