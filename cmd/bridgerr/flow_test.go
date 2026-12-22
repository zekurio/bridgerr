package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// asCommand makes the test binary behave like bridgerr, so that a test can
// run `bridgerr dev` as a process of its own and stop it with a signal.
const asCommand = "BRIDGERR_TEST_AS_COMMAND"

func TestMain(m *testing.M) {
	if os.Getenv(asCommand) != "" {
		os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func command(dir, line string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], strings.Fields(strings.TrimPrefix(line, "bridgerr "))...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), asCommand+"=1")
	return cmd
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// startDev runs `bridgerr dev` on a free port until the test ends.
func startDev(t *testing.T, dir, line string) (origin string, out *buffer) {
	t.Helper()
	cmd, out := command(dir, line+" --listen 127.0.0.1:0"), &buffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// A connection the client opened and never used holds up the shutdown.
		http.DefaultClient.CloseIdleConnections()
		_ = cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Errorf("bridgerr dev: %v\n%s", err, out)
		}
	})
	at := regexp.MustCompile(`running at (http://\S+)`)
	for range 2400 { // a minute: the race detector makes the start slow
		if m := at.FindStringSubmatch(out.String()); m != nil {
			return m[1], out
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("not up in time\n%s", out)
	return "", nil
}

// person is a browser session in the portal.
type person struct {
	t      *testing.T
	origin string
	c      *http.Client
}

// signIn is what `curl -L -c jar -b jar <origin>/dev/login/uma` does. With
// custom fields it fills in the form for somebody else.
func signIn(t *testing.T, origin, persona string, custom url.Values) *person {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	p := &person{t, origin, &http.Client{Jar: jar, Timeout: 20 * time.Second}}
	start := origin + "/dev/login/" + persona
	if custom != nil {
		start = origin + "/auth/login"
	}
	res, err := p.c.Get(start)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if custom != nil {
		to := *res.Request.URL
		to.RawQuery += "&" + custom.Encode()
		if res, err = p.c.Get(to.String()); err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	if res.Request.URL.Path != "/" || res.Request.URL.RawQuery != "" {
		t.Fatalf("signing in ended at %s", res.Request.URL)
	}
	return p
}

type portalService struct {
	ID, Status string
	Info       []struct{ Label, Value string }
}

type portalAnswer struct {
	Services []portalService
	Service  *portalService
	Link     *portalService
	Secrets  []struct{ Label, Value string }
	Error    *struct{ Code, Message string }
}

func (p *person) call(method, path string) portalAnswer {
	p.t.Helper()
	req, _ := http.NewRequest(method, p.origin+"/api/v1"+path, nil)
	req.Header.Set("X-Requested-With", "bridgerr")
	res, err := p.c.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer res.Body.Close()
	var a portalAnswer
	if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
		p.t.Fatalf("%s %s: %v", method, path, err)
	}
	if res.StatusCode != 200 {
		p.t.Fatalf("%s %s: %d %+v", method, path, res.StatusCode, a.Error)
	}
	return a
}

// expect checks the person's only service as the portal shows it.
func (p *person) expect(after, status, email string) {
	p.t.Helper()
	list := p.call("GET", "/services").Services
	if len(list) != 1 || list[0].Status != status {
		p.t.Fatalf("after %s: %+v, want %s", after, list, status)
	}
	if email != "" && (len(list[0].Info) != 2 || list[0].Info[1].Value != email) {
		p.t.Fatalf("after %s: %+v, want %s", after, list[0].Info, email)
	}
}

// The commands of "Connect an app" in the README, as they stand there.
func TestFromNothingToThePortal(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for _, line := range []string{"bridgerr new notes --connection " + kind, "bridgerr test scripts/notes.test.yaml"} {
				if out, err := command(dir, line).CombinedOutput(); err != nil {
					t.Fatalf("%s: %v\n%s", line, err, out)
				}
			}

			origin, out := startDev(t, dir, "bridgerr dev --config config.yaml --mock")
			uma, ada := signIn(t, origin, "uma", nil), signIn(t, origin, "ada", nil)
			uma.expect("signing in", "unlinked", "")
			if a := uma.call("POST", "/services/notes/activate"); len(a.Secrets) != 1 {
				t.Errorf("activate returned %+v", a)
			}
			uma.expect("activate", "active", "uma@bridgerr.example")
			uma.call("POST", "/services/notes/sync")
			changed := url.Values{
				"custom_sub": {"dev-uma"}, "custom_username": {"uma"}, "custom_email": {"new@bridgerr.example"}, "custom_group": {"notes"},
			}
			uma = signIn(t, origin, "", changed)
			uma.expect("a new address", "active", "new@bridgerr.example")
			ada.call("POST", "/admin/links/dev-uma/notes/suspend")
			uma.expect("suspend", "suspended", "")
			ada.call("POST", "/admin/links/dev-uma/notes/resume")
			uma.expect("resume", "active", "")
			if a := uma.call("POST", "/services/notes/actions/reset_password"); len(a.Secrets) != 1 {
				t.Errorf("the action returned %+v", a)
			}
			ada.call("GET", "/admin/links/dev-ada/notes/candidate") // runs find
			if kind == "sqlite" {
				// A real database has room for two.
				ada.call("POST", "/services/notes/activate")
				ada.expect("activate", "active", "ada@bridgerr.example")
			}
			uma.call("POST", "/services/notes/delete")
			uma.expect("delete", "unlinked", "")
			if log := out.String(); strings.Contains(log, "level=WARN") || strings.Contains(log, "level=ERROR") || !strings.Contains(log, "scripts/notes.test.yaml") {
				t.Errorf("the output is not clean:\n%s", log)
			}

			// What is missing for `bridgerr serve`, and nothing else.
			validate := command(dir, "bridgerr validate --config config.yaml --json")
			raw, _ := validate.Output()
			var rep validateReport
			if err := json.Unmarshal(raw, &rep); err != nil {
				t.Fatalf("validate: %v\n%s", err, raw)
			}
			var missing []string
			for _, p := range rep.Problems {
				if p.Level == "error" {
					missing = append(missing, p.Path)
				}
			}
			want := []string{"server.base_url", "oidc.issuer", "oidc.client_id"}
			switch kind {
			case "postgres":
				want = append(want, "connections.notes_db.dsn")
			case "http":
				want = append(want, "connections.notes_api.bearer_token")
			}
			if !slices.Equal(missing, want) || len(rep.Services) != 1 || len(rep.Services[0].Problems) != 0 {
				t.Errorf("validate: missing %v, services %+v", missing, rep.Services)
			}
		})
	}
}

// config.yaml may hold the blanks of `bridgerr new`: these commands need only
// connections and services.
func TestToolsNeedOnlyConnectionsAndServices(t *testing.T) {
	dir := t.TempDir()
	if out, err := command(dir, "bridgerr new notes --connection sqlite").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cfg := filepath.Join(dir, "config.yaml")
	writeFile(t, cfg, "connections:\n  notes_db: { type: sqlite, path: app.db }\n")
	if out, err := command(dir, "bridgerr test --config config.yaml --service notes --event options").CombinedOutput(); err != nil {
		t.Errorf("test: %v\n%s", err, out)
	}
	origin, _ := startDev(t, dir, "bridgerr dev --config config.yaml")
	signIn(t, origin, "uma", nil).expect("signing in", "unlinked", "")
}
