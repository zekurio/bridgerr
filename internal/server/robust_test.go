package server

import (
	"context"
	"database/sql"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/store"
)

// own opens bridgerr's database next to the running server.
func (f *fixture) own() *sql.DB {
	f.t.Helper()
	db, err := sql.Open("sqlite", "file:"+f.dbPath+"?_pragma=busy_timeout(2000)")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { db.Close() })
	return db
}

func (f *fixture) exec(db *sql.DB, q string) {
	f.t.Helper()
	if _, err := db.Exec(q); err != nil {
		f.t.Fatal(err)
	}
}

func TestStorageTroubleDoesNotSignAnybodyOut(t *testing.T) {
	f := newFixture(t)
	ada := f.browser()
	ada.login(claimsOf("ada-sub", "ada", "users"))
	db := f.own()
	f.exec(db, `ALTER TABLE users RENAME COLUMN username TO hidden`)
	if r := ada.get("/api/v1/me"); r.status == 200 {
		t.Fatalf("the user table is unreadable, but /me says %s", r.raw)
	}
	f.exec(db, `ALTER TABLE users RENAME COLUMN hidden TO username`)
	ada.want(ada.get("/api/v1/me"), 200)
}

func TestRightsFollowTheDirectoryDuringASession(t *testing.T) {
	f := newFixture(t)
	ada := f.browser()
	ada.login(claimsOf("ada-sub", "ada", "users", "admins"))
	ada.want(ada.get("/api/v1/admin/overview"), 200)
	f.scim("PUT", "/Users/ada-sub", scimUser("ada-sub", "ada", true), 200)
	// The first pushed group makes SCIM the source: ada is in no group now.
	f.scim("POST", "/Groups", scimGroup("g1", "admins"), 201)
	ada.want(ada.get("/api/v1/admin/overview"), 403)
	if ada.service("demo") != nil {
		t.Fatal("a service of a group that was taken away is still offered")
	}

	f.srv.Store.SetClock(func() time.Time { return time.Now().Add(f.srv.Config.Server.SessionTTL.Std()) })
	ada.want(ada.get("/api/v1/me"), 401)
}

const slowSuspend = `
export function options(user) { return { username: user.username }; }
export function register(ctx) { return { externalId: ctx.options.username }; }
export function suspend(ctx) { const until = Date.now() + 700; while (Date.now() < until); }
export function resume() {}
`

// Work that goes on after its request must be finished before the database
// closes. Otherwise the app has changed and the link does not say so.
func TestCloseWaitsForBackgroundWork(t *testing.T) {
	f := newFixture(t, func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "scripts", "app.js"), []byte(slowSuspend), 0o644); err != nil {
			t.Fatal(err)
		}
		// wiki has on_revoke: delete, which this script does not support
		if err := os.Remove(filepath.Join(dir, "services.d", "wiki.yaml")); err != nil {
			t.Fatal(err)
		}
	})
	f.browser().login(claimsOf("eve-sub", "eve")) // no access, so an adopted account is suspended
	if _, err := f.srv.Engine.Adopt(t.Context(), engine.System, "eve-sub", "demo", "eve", nil); err != nil {
		t.Fatal(err)
	}
	f.srv.Close()
	var status string
	if err := f.own().QueryRow(`SELECT status FROM links WHERE user_sub = 'eve-sub'`).Scan(&status); err != nil || status != store.StatusSuspended {
		t.Fatalf("after closing the link is %q (%v)", status, err)
	}
}

func TestStartReportsInterruptedRegistrations(t *testing.T) {
	f := newFixture(t)
	f.browser().login(claimsOf("ada-sub", "ada", "users"))
	if err := f.srv.Store.BeginRegistration(t.Context(), "ada-sub", "demo"); err != nil {
		t.Fatal(err)
	}
	f.srv.Close()
	next, err := New(f.srv.Config, Options{Log: f.srv.log})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	l, err := next.Engine.Link(t.Context(), "ada-sub", "demo")
	if err != nil || l == nil || l.ErrorKind != engine.ErrKindUnfinished {
		t.Fatalf("after a restart: %+v %v", l, err)
	}
}

func TestHangupReloadsScripts(t *testing.T) {
	f := newFixture(t)
	script := filepath.Join(f.dir, "scripts", "app.js")
	label := func() string { return f.srv.Engine.Service("demo").Adapter.Action("reset_password").Label }
	save := func(src string) {
		if err := os.WriteFile(script, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for range 200 {
			if ok() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal(what)
	}

	// Run listens on a port of its own.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Config.Server.Listen = probe.Addr().String()
	probe.Close()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.srv.Run(ctx) }()
	wait("Run does not listen", func() bool {
		c, err := net.Dial("tcp", f.srv.Config.Server.Listen)
		if err == nil {
			c.Close()
		}
		return err == nil
	})

	save(strings.Replace(testAdapter, `label: "Reset password"`, `label: "New password"`, 1))
	wait("the new script was not loaded", func() bool { return label() == "New password" })
	save("export function register(ctx {")
	wait("the broken script was not reported", func() bool {
		a, _ := f.srv.Store.ListAudit(t.Context(), store.AuditFilter{Event: "adapter.reload", Outcome: "error"})
		return len(a) == 2 // demo and wiki share it
	})
	if label() != "New password" {
		t.Fatal("a broken script replaced a working one")
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
