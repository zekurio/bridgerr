package devmode

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/zekurio/bridgerr/internal/directory"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/scim"
	"github.com/zekurio/bridgerr/internal/server"
	"github.com/zekurio/bridgerr/internal/store"
)

//go:embed demo
var demoFS embed.FS

// writeDemo unpacks the demo homelab into dir and returns the path of its
// config. The app databases are built from the SQL next to the scripts.
func writeDemo(dir, origin, appsURL, appsToken string) (string, error) {
	fill := strings.NewReplacer("{{ORIGIN}}", origin, "{{APPS}}", appsURL)
	err := fs.WalkDir(demoFS, "demo", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		to := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(path, "demo")))
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		raw, err := demoFS.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, ".sql") {
			return createDB(strings.TrimSuffix(to, ".sql")+".db", string(raw))
		}
		return os.WriteFile(to, []byte(fill.Replace(string(raw))), 0o600)
	})
	for name, secret := range map[string]string{"scim-token": randomString(), "burrowfile-token": appsToken} {
		err = errors.Join(err, os.WriteFile(filepath.Join(dir, name), []byte(secret+"\n"), 0o600))
	}
	return filepath.Join(dir, "config.yaml"), err
}

func createDB(path, schema string) error {
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

func demoIcons() http.Handler {
	icons, err := fs.Sub(demoFS, "demo/icons")
	if err != nil {
		return http.NotFoundHandler()
	}
	return http.FileServerFS(icons)
}

// person builds a demo identity. The sub is derived from the first username,
// so links to a person survive a restart of the demo.
func person(username, name, note string, groups ...string) Persona {
	given, family, _ := strings.Cut(name, " ")
	h := fmt.Sprintf("%x", sha256.Sum256([]byte("bridgerr demo "+username)))
	return Persona{
		Sub:      h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32],
		Username: username, Email: username + "@hollowoak.example",
		Name: name, GivenName: given, FamilyName: family, Groups: groups, Note: note,
	}
}

// demoPersonas are the personas of the sign-in page, as they are today.
func demoPersonas() []Persona {
	out := []Persona{
		person("juno", "Juno Hartwell", "Administrator. Runs the house and has an account almost everywhere.", "admins", "family", "makers"),
		person("milo", "Milo Hartwell", "Uses several services. Two could not be set up: one app is down, the other has a milo already. One was taken away.", "family", "friends"),
		person("tess", "Tess Okafor", "Has the problems: held by an administrator, out of sync, an error, an account that is gone.", "family", "makers"),
		person("ivo", "Ivo Lindgren", "Never signed in. The first sign-in creates an account and shows its secrets.", "family"),
		person("wren", "Wren Adeyemi", "Signs in fine but may not use any service.", "guests"),
	}
	out[2].Email = "tess.okafor@hollowoak.example"
	return out
}

// seeder replays the history of the demo: real operations through the real
// adapters, at the time they are supposed to have happened. Only everyday
// noise in the audit log is made up.
type seeder struct {
	ctx    context.Context
	srv    *server.Server
	apps   *apps
	dir    string
	scim   *directory.Backend
	queue  *directory.Queue
	people map[string]*Persona
	steps  []step
	errs   []error
}

type step struct {
	ago time.Duration
	run func()
}

const day = 24 * time.Hour

func (s *seeder) at(ago time.Duration, run func()) { s.steps = append(s.steps, step{ago, run}) }

func (s *seeder) must(what string, err error) {
	if err != nil {
		s.errs = append(s.errs, fmt.Errorf("%s: %w", what, err))
	}
}

// mustFail is must for the operations the demo wants to see fail.
func (s *seeder) mustFail(what string, err error) {
	var oe *engine.OpError
	if !errors.As(err, &oe) || oe.Code != engine.CodeHookFailed {
		s.errs = append(s.errs, fmt.Errorf("%s: want a failing hook, got %v", what, err))
	}
}

func (s *seeder) user(name string) engine.Actor {
	return engine.Actor{Type: engine.ActorUser, ID: s.people[name].Username}
}

var demoAdmin = engine.Actor{Type: engine.ActorAdmin, ID: "juno"}

func scimUser(p *Persona, active bool) scim.User {
	return scim.User{
		ID: p.Sub, ExternalID: p.Sub, UserName: p.Username, DisplayName: p.Name,
		GivenName: p.GivenName, FamilyName: p.FamilyName, Email: p.Email, Active: active,
	}
}

// login records a sign-in like auth.Callback does.
func (s *seeder) login(name string, reconcile bool) {
	p := s.people[name]
	_, _, err := s.srv.Store.MutateUser(s.ctx, p.Sub, func(u *store.User, _ bool) error {
		now := s.srv.Store.Now()
		u.Username, u.Email, u.Name, u.GivenName, u.FamilyName = p.Username, p.Email, p.Name, p.GivenName, p.FamilyName
		u.EmailVerified = true
		u.ClaimGroups, u.Claims, u.Source = p.Groups, p.claims(), store.SourceOIDC
		u.Active, u.LastLoginAt = true, &now
		return nil
	})
	s.must("sign-in of "+name, err)
	s.srv.Engine.Audit(s.ctx, s.user(name), p.Sub, "", "login", "ok", "", 0, nil)
	if reconcile {
		s.must("sign-in of "+name, s.srv.Engine.ReconcileUser(s.ctx, s.user(name), p.Sub, engine.Mode{Login: true}))
	}
}

func (s *seeder) activate(name, service string) error {
	_, err := s.srv.Engine.Activate(s.ctx, s.user(name), s.people[name].Sub, service)
	return err
}

func (s *seeder) action(name, service, action string, input map[string]any) error {
	_, err := s.srv.Engine.RunAction(s.ctx, s.user(name), s.people[name].Sub, service, action, input)
	return err
}

func (s *seeder) appExec(app, query string, args ...any) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(s.dir, "data", app+".db"))
	if err == nil {
		_, err = db.Exec(query, args...)
		db.Close()
	}
	s.must(app, err)
}

// seedDemo fills a fresh server with the demo's past.
func seedDemo(ctx context.Context, srv *server.Server, a *apps, dir string) error {
	s := &seeder{ctx: ctx, srv: srv, apps: a, dir: dir, people: map[string]*Persona{}}
	for _, p := range demoPersonas() {
		s.people[p.Username] = &p
	}
	for _, p := range []Persona{
		person("nadia", "Nadia Ferreira", "", "friends"),
		person("otis", "Otis Blackwood", "", "friends", "makers"),
		person("pim", "Pim Hartwell", "", "family"),
		person("greta", "Greta Vandersloot-Achterberg", "", "family", "friends"),
		person("rosa", "Rosa Delgado", "", "friends"),
		person("silas", "Silas Quint", "", "friends"),
		person("ursa", "Ursa Malinowski", "", "makers"),
		person("vera", "Vera Lindqvist", "", "friends"),
		person("kit", "Kit Sandoval", "", "friends"),
		person("theo", "Theo Marchetti", "", "friends"),
	} {
		s.people[p.Username] = &p
	}
	p, eng := s.people, srv.Engine
	s.queue = directory.NewQueue(time.Hour, time.Hour, func(subs []string) {
		eng.ReconcileUsers(ctx, engine.SCIM, subs, engine.Mode{})
	})
	defer s.queue.Stop()
	s.scim = directory.New(srv.Store, eng, s.queue, nil)

	// People as they were at first.
	p["milo"].Email, p["milo"].Groups = "milo.h@oldmail.example", []string{"family", "friends", "makers"}
	p["tess"].Username, p["tess"].Email = "tessa", "tessa@hollowoak.example"
	p["pim"].Email, p["greta"].Email = "family@hollowoak.example", "greta.vandersloot-achterberg@hollowoak.example"

	push := func(name string, active bool) {
		_, err := s.scim.ReplaceUser(ctx, p[name].Sub, scimUser(p[name], active))
		s.must("push of "+name, err)
		s.queue.Flush()
	}

	s.at(46*day, func() {
		for _, name := range []string{"juno", "milo", "tess", "pim", "greta", "nadia", "otis", "rosa", "silas", "ursa", "vera", "wren"} {
			_, err := s.scim.CreateUser(ctx, scimUser(p[name], true))
			s.must("push of "+name, err)
		}
		members := map[string][]string{}
		for _, x := range p {
			if x.Username != "ivo" && x.Username != "kit" && x.Username != "theo" {
				for _, g := range x.Groups {
					members[g] = append(members[g], x.Sub)
				}
			}
		}
		for _, g := range []string{"admins", "family", "friends", "makers", "guests"} {
			_, err := s.scim.CreateGroup(ctx, scim.Group{ExternalID: "group-" + g, DisplayName: g, MemberIDs: members[g]})
			s.must("push of group "+g, err)
		}
		s.queue.Flush()
	})

	// The first weeks: everybody arrives and activates what they need.
	arrivals := []struct {
		name     string
		ago      time.Duration
		services []string
	}{
		{"juno", 45*day + 20*time.Hour, []string{"lanternbox", "pagemoth", "thistlenote", "kettlewick", "gullwire", "oxbow"}},
		{"milo", 45*day + 2*time.Hour, []string{"lanternbox", "thistlenote", "oxbow"}},
		{"tess", 44*day + 9*time.Hour, []string{"lanternbox", "thistlenote", "kettlewick", "gullwire", "oxbow"}},
		{"greta", 43*day + 5*time.Hour, []string{"lanternbox", "pagemoth"}},
		{"nadia", 42*day + 7*time.Hour, []string{"lanternbox"}},
		{"silas", 41*day + 3*time.Hour, []string{"lanternbox", "pagemoth"}},
		{"ursa", 40*day + 8*time.Hour, []string{"oxbow"}},
		{"rosa", 39*day + 4*time.Hour, []string{"pagemoth"}},
		{"vera", 37*day + 6*time.Hour, []string{"lanternbox"}},
		{"wren", 35 * day, nil},
		{"otis", 33 * day, []string{"oxbow"}},
		{"pim", 32 * day, nil},
	}
	for _, a := range arrivals {
		s.at(a.ago, func() {
			s.login(a.name, true)
			for _, svc := range a.services {
				s.must(a.name+" activates "+svc, s.activate(a.name, svc))
			}
		})
	}

	s.at(31*day, func() {
		_, err := eng.Adopt(ctx, demoAdmin, p["otis"].Sub, "lanternbox", "999", nil)
		s.mustFail("adopting an account that does not exist", err)
		// The wrong one: it is Kit's. Kit's candidate shows who holds it.
		_, err = eng.Adopt(ctx, demoAdmin, p["otis"].Sub, "lanternbox", "2", nil)
		s.must("adopting otis's account", err)
	})
	s.at(24*day, func() {
		s.must("password action", s.action("nadia", "lanternbox", "set_password", nil))
		s.mustFail("password with the login in it", s.action("greta", "lanternbox", "set_password", map[string]any{"password": "greta-forever-1"}))
	})
	s.at(21*day, func() {
		p["tess"].Username, p["tess"].Email = "tess", "tess@hollowoak.example"
		push("tess", true)
	})
	s.at(20*day+22*time.Hour, func() {
		_, err := eng.Resolve(ctx, demoAdmin, p["tess"].Sub, "thistlenote")
		s.must("resolving tess's rename", err)
	})
	s.at(14*day, func() {
		p["milo"].Groups = []string{"family", "friends"}
		s.login("milo", true) // Oxbow Radio is suspended
	})
	s.at(12*day, func() { push("silas", false) })
	s.at(10*day, func() {
		s.must("deletion of ursa", s.scim.DeleteUser(ctx, p["ursa"].Sub))
		s.queue.Flush()
	})
	s.at(9*day, func() {
		_, err := eng.Suspend(ctx, demoAdmin, p["tess"].Sub, "lanternbox")
		s.must("holding tess", err)
	})
	s.at(8*day, func() {
		s.login("theo", true)
		s.login("kit", true)
	})
	s.at(6*day, func() {
		p["milo"].Email = "milo@hollowoak.example"
		push("milo", true) // Thistlenote has no update(): out of sync
	})
	s.at(5*day, func() {
		p["vera"].Username = "verity"
		p["vera"].Name, p["vera"].GivenName = "Verity Lindqvist", "Verity"
		push("vera", true) // the login is taken in Lanternbox
	})
	s.at(4*day, func() {
		// Only the hold is left, and it keeps her from setting up another.
		_, err := eng.Suspend(ctx, demoAdmin, p["tess"].Sub, "burrowfile")
		s.must("holding tess on burrowfile", err)
		_, err = eng.Delete(ctx, demoAdmin, p["tess"].Sub, "burrowfile")
		s.must("deleting tess's burrowfile account", err)
	})
	s.at(3*day, func() {
		s.apps.gullwireDown.Store(true)
		s.mustFail("activating during the outage", s.activate("milo", "gullwire"))
	})
	s.at(3*day-2*time.Hour, func() {
		p["tess"].Email = "tess.okafor@hollowoak.example"
		push("tess", true) // Gullwire is down, Thistlenote out of sync
	})
	s.at(2*day, func() {
		s.appExec("pagemoth", "DELETE FROM readers WHERE username = 'rosa'")
		_, err := eng.Sync(ctx, s.user("rosa"), p["rosa"].Sub, "pagemoth", true)
		s.mustFail("syncing a missing account", err)
	})
	s.at(30*time.Hour, func() {
		// The script says why, and trying again cannot help.
		s.mustFail("setting up milo's second cook", s.activate("milo", "kettlewick"))
	})
	s.at(26*time.Hour, func() {
		s.appExec("kettlewick", "DELETE FROM cooks WHERE name = 'tess'")
		_, err := eng.Sync(ctx, s.user("tess"), p["tess"].Sub, "kettlewick", true)
		s.mustFail("checking tess's missing account", err)
	})
	s.at(22*time.Hour, func() {
		// bridgerr stopped while it set up tess's account. Only an admin can go on.
		s.must("starting tess's library account", srv.Store.BeginRegistration(ctx, p["tess"].Sub, "pagemoth"))
		s.must("the next start", eng.RecoverInterrupted(ctx))
	})
	s.at(5*time.Hour, func() {
		s.must("profile action", s.action("milo", "lanternbox", "edit_profile", map[string]any{
			"display_name": "Milo", "quality": "uhd", "daily_limit": 3.0, "pin": "2718", "about": "Mostly documentaries.", "autoplay": false,
		}))
		s.appExec("lanternbox", "INSERT INTO devices SELECT id, 'Living room TV' FROM members WHERE login = 'milo'")
		s.appExec("lanternbox", "INSERT INTO history SELECT id, 'The Long Hedge' FROM members WHERE login = 'milo'")
	})

	s.everyday()

	sort.SliceStable(s.steps, func(i, j int) bool { return s.steps[i].ago > s.steps[j].ago })
	start := time.Now()
	defer srv.Store.SetClock(nil)
	for _, st := range s.steps {
		began := time.Now()
		then := start.Add(-st.ago)
		srv.Store.SetClock(func() time.Time { return then.Add(time.Since(began)) })
		st.run()
	}
	srv.Store.SetClock(nil)
	for _, p := range s.people { // they saved their passwords long ago
		for _, it := range eng.PendingSecrets(p.Sub) {
			eng.ConfirmSecrets(p.Sub, []string{it.ID})
		}
	}
	s.must("last push", srv.Store.SetMeta(ctx, directory.MetaLastPush, start.Add(-37*time.Minute).UTC().Format(time.RFC3339)))
	return errors.Join(s.errs...)
}

// everyday adds what fills an audit log between the interesting moments. It
// writes entries only, no hook runs. The same noise appears on every start.
func (s *seeder) everyday() {
	rng := rand.New(rand.NewPCG(7, 11))
	regulars := []string{"juno", "milo", "tess", "nadia", "otis", "greta", "pim", "rosa", "wren"}
	actions := map[string][]string{
		"lanternbox": {"set_password", "edit_profile", "sign_out"}, "burrowfile": {"add_device", "reset_password"},
		"pagemoth": {"pair_reader"}, "kettlewick": {"diet"}, "oxbow": {"start_station"}, "thistlenote": {"new_token"},
	}
	ms := func(from, to int) time.Duration { return time.Duration(from+rng.IntN(to-from)) * time.Millisecond }

	for d := 30; d >= 0; d-- {
		for _, name := range regulars {
			if rng.IntN(100) >= 30 {
				continue
			}
			s.at(time.Duration(d)*day+time.Hour+time.Duration(rng.IntN(20*60))*time.Minute, func() {
				s.login(name, false)
				links, err := s.srv.Store.ListLinks(s.ctx, store.LinkFilter{UserSub: s.people[name].Sub, Statuses: []string{store.StatusActive}})
				s.must("links of "+name, err)
				if len(links) == 0 || rng.IntN(100) < 55 {
					return
				}
				svc := links[rng.IntN(len(links))].ServiceID
				event := "status"
				if a := actions[svc]; len(a) > 0 && rng.IntN(2) == 0 {
					event = "action:" + a[rng.IntN(len(a))]
				}
				outcome, message := "ok", ""
				if rng.IntN(100) < 6 {
					outcome, message = "error", "SQLITE_BUSY: database is locked"
				}
				s.srv.Engine.Audit(s.ctx, s.user(name), s.people[name].Sub, svc, event, outcome, message, ms(24, 160), nil)
			})
		}
		if d%5 == 2 {
			conn := []string{"lanternbox_db", "burrowfile_api", "gullwire_api"}[rng.IntN(3)]
			s.at(time.Duration(d)*day+3*time.Hour, func() {
				took := ms(1, 30)
				check := store.ConnectionCheck{OK: true, LatencyMS: took.Milliseconds(), At: s.srv.Store.Now()}
				outcome, message := "ok", "connection "+conn
				if conn == "gullwire_api" && s.apps.gullwireDown.Load() {
					check.OK, check.Error = false, "server answered 503"
					outcome, message = "error", message+": "+check.Error
				}
				s.must("check of "+conn, s.srv.Store.PutConnectionCheck(s.ctx, conn, check))
				s.srv.Engine.Audit(s.ctx, demoAdmin, "", "", "connection.check", outcome, message, took, nil)
			})
		}
	}
	// The sweep keeps trying Gullwire while it is down.
	for h := 60; h > 0; h -= 6 {
		s.at(time.Duration(h)*time.Hour+11*time.Minute, func() {
			s.srv.Engine.Audit(s.ctx, engine.System, s.people["tess"].Sub, "gullwire", "update", "error",
				"changed: email; Gullwire answered 503: upstream chat server is not responding", ms(20, 90), nil)
		})
	}
}
