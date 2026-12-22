package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/zekurio/bridgerr/internal/config"
)

// loginApp is an app that needs a login. Each login makes the last one
// invalid when it is told to expire.
type loginApp struct {
	mu       sync.Mutex
	logins   int
	valid    string
	posts    int // POST /users that had an effect
	password string
	cookies  bool
	answer   http.HandlerFunc // replaces the login route
	slow     time.Duration
}

func (a *loginApp) expire() { a.mu.Lock(); a.valid = "gone"; a.mu.Unlock() }

func (a *loginApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/base/auth/login" {
		time.Sleep(a.slow)
		a.mu.Lock()
		defer a.mu.Unlock()
		a.logins++
		if a.answer != nil {
			a.answer(w, r)
			return
		}
		var in struct{ Username, Password string }
		if a.cookies {
			in.Username, in.Password = r.FormValue("username"), r.FormValue("password")
		} else if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if in.Username != "admin" || in.Password != a.password || r.Header.Get("X-Tenant") != "t1" {
			w.WriteHeader(401)
			fmt.Fprintf(w, "no such login: %s %s", in.Username, in.Password)
			return
		}
		a.valid = fmt.Sprintf("session-%d", a.logins)
		if a.cookies {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "old"})
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: a.valid, Path: "/", Secure: true, HttpOnly: true})
			http.SetCookie(w, &http.Cookie{Name: "theme", Value: "", MaxAge: -1})
			http.SetCookie(w, &http.Cookie{Name: "lang", Value: "en"})
			return
		}
		fmt.Fprintf(w, `{"data":{"token":%q}}`, a.valid)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	want, got := "Token "+a.valid, r.Header.Get("X-App-Auth")
	if a.cookies {
		want, got = "sid="+a.valid+"; lang=en", r.Header.Get("Cookie")
	}
	if got != want {
		status := 401
		if a.cookies {
			status = 403
		}
		w.WriteHeader(status)
		return
	}
	if r.Method == "POST" {
		a.posts++
	}
	// Like Navidrome, which renews the token with every answer.
	if !a.cookies {
		w.Header().Set("X-App-Auth", a.valid)
	}
	w.Header().Set("Set-Cookie", "sid="+a.valid)
	w.Header().Set("X-Total", "1")
	body, _ := io.ReadAll(r.Body)
	fmt.Fprintf(w, "%s %s", r.Method, body)
}

func openLogin(t *testing.T, app *loginApp, login string) HTTP {
	t.Helper()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	return openTestHTTP(t, srv.URL+"/base", func(c *config.Connection) {
		tenant := config.NewLiteralSecret("t1")
		c.Headers = map[string]*config.Secret{"X-Tenant": &tenant}
		c.Timeout = config.Duration(300 * time.Millisecond)
		c.Login = &config.Login{}
		if err := yaml.Unmarshal([]byte(login), c.Login); err != nil {
			t.Fatal(err)
		}
	})
}

const (
	tokenLogin  = `{ path: /auth/login, json: { username: admin, password: hunter2 }, token: data.token, header: x-app-auth, prefix: "Token " }`
	cookieLogin = `{ path: /auth/login, form: { username: admin, password: hunter2 }, cookies: true }`
)

func TestLogin(t *testing.T) {
	for name, login := range map[string]string{"token": tokenLogin, "cookies": cookieLogin} {
		t.Run(name, func(t *testing.T) {
			app := &loginApp{password: "hunter2", cookies: name == "cookies"}
			api := openLogin(t, app, login)
			post := func() {
				t.Helper()
				resp, err := api.Do(context.Background(), HTTPRequest{Method: "POST", Path: "/users", Body: []byte("ada"),
					Headers: map[string]string{"X-App-Auth": "mine", "Cookie": "sid=mine"}})
				if err != nil || resp.Status != 200 || string(resp.Body) != "POST ada" {
					t.Fatalf("response = %+v, error = %v", resp, err)
				}
				if resp.Headers["x-total"] != "1" || strings.Contains(fmt.Sprint(resp.Headers), "session-") {
					t.Errorf("headers for the script: %v", resp.Headers)
				}
			}
			post()
			post()
			if app.logins != 1 || app.posts != 2 {
				t.Errorf("%d logins and %d posts, want 1 and 2", app.logins, app.posts)
			}
			app.expire()
			post()
			if app.logins != 2 || app.posts != 3 {
				t.Errorf("after the session ended: %d logins and %d posts, want 2 and 3", app.logins, app.posts)
			}

			// The app may refuse for good. Then the script gets its answer.
			app.answer = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Set-Cookie", "sid=useless")
				_, _ = io.WriteString(w, `{"data":{"token":"useless"}}`)
			}
			app.expire()
			resp, err := api.Do(context.Background(), HTTPRequest{Method: "GET", Path: "/users"})
			if err != nil || resp.Status/100 != 4 || app.logins != 3 {
				t.Errorf("response = %+v, error = %v, %d logins", resp, err, app.logins)
			}
		})
	}
}

// Without cookies a 403 says that the account may not do this. Another login
// would not change that.
func TestLoginKeepsAForbiddenAnswer(t *testing.T) {
	var requests, logins int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			logins++
			_, _ = io.WriteString(w, `{"token":"t"}`)
			return
		}
		requests++
		w.WriteHeader(403)
	}))
	defer srv.Close()
	api := openTestHTTP(t, srv.URL, func(c *config.Connection) {
		c.Login = &config.Login{Path: "/auth/login", JSON: &config.Body{}, Token: "token"}
	})
	resp, err := api.Do(context.Background(), HTTPRequest{Method: "GET", Path: "/users"})
	if err != nil || resp.Status != 403 || requests != 1 || logins != 1 {
		t.Errorf("response = %+v, error = %v, %d requests, %d logins", resp, err, requests, logins)
	}
}

func TestHooksShareALogin(t *testing.T) {
	app := &loginApp{password: "hunter2", slow: 50 * time.Millisecond}
	api := openLogin(t, app, tokenLogin)
	all := func(ctx context.Context) (failed int) {
		var wg sync.WaitGroup
		errs := make(chan error, 20)
		for i := range cap(errs) {
			wg.Go(func() {
				c := ctx
				if i == 0 { // a hook that is cut off does not take the others with it
					var cancel func()
					c, cancel = context.WithTimeout(ctx, 10*time.Millisecond)
					defer cancel()
				}
				resp, err := api.Do(c, HTTPRequest{Method: "GET", Path: "/users"})
				if err == nil && resp.Status != 200 {
					err = fmt.Errorf("status %d", resp.Status)
				}
				errs <- err
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				failed++
			}
		}
		return failed
	}
	if failed := all(context.Background()); failed > 1 || app.logins != 1 {
		t.Errorf("%d hooks failed, %d logins", failed, app.logins)
	}
	app.expire()
	if failed := all(context.Background()); failed > 1 || app.logins != 2 {
		t.Errorf("after the session ended: %d hooks failed, %d logins", failed, app.logins)
	}
	// They share a failure too: a wrong password must not lock the account.
	app.password = "changed"
	app.expire()
	if failed := all(context.Background()); failed != 20 || app.logins > 4 {
		t.Errorf("with a wrong password: %d hooks failed, %d logins", failed, app.logins)
	}
}

// Every attempt with a wrong password can bring the app closer to locking the
// account.
func TestLoginPausesAfterAFailure(t *testing.T) {
	ctx := context.Background()
	app := &loginApp{password: "changed"}
	api := openLogin(t, app, tokenLogin)
	get := func() (*HTTPResponse, error) { return api.Do(ctx, HTTPRequest{Method: "GET", Path: "/users"}) }
	const failed = "could not log in: POST /auth/login answered 401"
	if _, err := get(); err == nil || err.Error() != failed {
		t.Fatalf("error = %v", err)
	}
	for range 5 {
		if _, err := get(); err == nil || !strings.HasPrefix(err.Error(), failed+". bridgerr does not try again before ") {
			t.Fatalf("error = %v", err)
		}
	}
	if app.logins != 1 {
		t.Errorf("%d logins, want 1", app.logins)
	}
	// A check always tries, and hooks go on with what it got.
	if err := api.Check(ctx); err == nil || err.Error() != failed || app.logins != 2 {
		t.Errorf("check: %v, %d logins", err, app.logins)
	}
	app.password = "hunter2"
	if err := api.Check(ctx); err != nil || app.logins != 3 {
		t.Errorf("check after the password was put right: %v, %d logins", err, app.logins)
	}
	if resp, err := get(); err != nil || resp.Status != 200 || app.logins != 3 {
		t.Errorf("response = %+v, error = %v, %d logins", resp, err, app.logins)
	}

	// After a while hooks try again by themselves.
	app.password = "changed again"
	app.expire()
	api.(*httpConn).login.pause = 50 * time.Millisecond
	if _, err := get(); err == nil {
		t.Fatal("logged in with the wrong password")
	}
	app.password = "hunter2"
	time.Sleep(60 * time.Millisecond)
	if resp, err := get(); err != nil || resp.Status != 200 {
		t.Errorf("after the pause: %+v, %v", resp, err)
	}
}

// Another login does not help when the app refuses what it has just handed
// out. The script gets the app's answer, and can go on with other requests.
func TestNoLoginAfterAFreshTokenWasRefused(t *testing.T) {
	for name, login := range map[string]string{"token": tokenLogin, "cookies": cookieLogin} {
		app := &loginApp{password: "hunter2", cookies: name == "cookies"}
		app.answer = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Set-Cookie", "sid=useless")
			_, _ = io.WriteString(w, `{"data":{"token":"useless"}}`)
		}
		api := openLogin(t, app, login)
		for range 10 {
			resp, err := api.Do(context.Background(), HTTPRequest{Method: "GET", Path: "/users"})
			if err != nil || resp.Status/100 != 4 {
				t.Fatalf("%s: response = %+v, error = %v", name, resp, err)
			}
		}
		if app.logins != 2 {
			t.Errorf("%s: %d logins, want 2", name, app.logins)
		}
		app.answer = nil
		if err := api.Check(context.Background()); err != nil {
			t.Errorf("%s: check: %v", name, err)
		}
	}
}

// An app that is starting does not count the attempts.
func TestNoPauseWhenTheAppWasOut(t *testing.T) {
	api := openTestHTTP(t, "http://127.0.0.1:1", func(c *config.Connection) {
		c.Login = &config.Login{Path: "/login", JSON: &config.Body{}, Token: "t"}
	})
	for range 2 {
		if _, err := api.Do(context.Background(), HTTPRequest{Method: "GET", Path: "/"}); err == nil || strings.Contains(err.Error(), "try again") {
			t.Errorf("error = %v", err)
		}
	}
}

func TestLoginErrors(t *testing.T) {
	big := strings.Repeat("x", 4096)
	for name, tc := range map[string]struct {
		login  string
		answer http.HandlerFunc
		want   string
	}{
		"wrong password": {tokenLogin, nil, "could not log in: POST /auth/login answered 401"},
		"not JSON":       {tokenLogin, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>hunter2") }, "could not log in: POST /auth/login answered 200, but not with JSON"},
		"no token":       {tokenLogin, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"data":["hunter2"]}`) }, `could not log in: POST /auth/login answered 200 without a text at "data.token"`},
		"not a text":     {tokenLogin, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"data":{"token":{"a":1}}}`) }, `could not log in: POST /auth/login answered 200 without a text at "data.token"`},
		"no cookie":      {cookieLogin, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Fails.") }, "could not log in: POST /auth/login answered 200 without a cookie. Are the username and password right?"},
		"too large":      {tokenLogin, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, big) }, "could not log in: response body exceeds max_response_size (1024 bytes)"},
		"too slow":       {tokenLogin, func(http.ResponseWriter, *http.Request) { time.Sleep(400 * time.Millisecond) }, "could not log in: request timed out"},
		"redirect": {tokenLogin, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://127.0.0.1:1/")
			w.WriteHeader(307)
		}, "could not log in: POST /auth/login answered 307"},
		"header injection": {tokenLogin, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"data":{"token":"hunter2\r\nX-A: b"}}`)
		}, `get request failed: net/http: invalid header field value for "X-App-Auth"`},
	} {
		t.Run(name, func(t *testing.T) {
			app := &loginApp{password: "other", answer: tc.answer}
			_, err := openLogin(t, app, tc.login).Do(context.Background(), HTTPRequest{Method: "GET", Path: "/users"})
			if err == nil || err.Error() != tc.want {
				t.Errorf("error = %v, want %s", err, tc.want)
			}
		})
	}
	// The login stays below base_url like everything else.
	_, err := Open(&config.Connection{Name: "api", Type: config.ConnHTTP, BaseURL: "http://127.0.0.1/base",
		Login: &config.Login{Path: "/../auth", JSON: &config.Body{}, Token: "t"}})
	if err == nil || !strings.Contains(err.Error(), "login: path") {
		t.Errorf("error = %v", err)
	}
}

func TestHTTPCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok/", "/ok/me":
			if r.Method == "HEAD" {
				w.WriteHeader(404) // an app that only knows GET
			}
		case "/down/":
			w.WriteHeader(502)
		case "/moved/", "/ok/old":
			w.WriteHeader(302)
		case "/ok/auth":
			_, _ = io.WriteString(w, `{"token":"t"}`)
		case "/locked/", "/ok/locked":
			w.WriteHeader(401)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	const hint = "Set `check:` to a path that needs the credentials"
	for _, tc := range []struct {
		base, check, want string
		login, warning    bool
	}{
		{base: "/ok"},
		{base: "/moved"},
		{base: "/locked", want: "reached it, but it answered 401. " + hint, warning: true},
		{base: "/nothing", want: "reached it, but it answered 404. " + hint, warning: true},
		{base: "/down", want: "server answered 502"},
		{base: "/ok", check: "/me"},
		{base: "/ok", check: "/locked", want: "GET /locked answered 401"},
		{base: "/ok", check: "/old", want: "GET /old answered 302"},
		{base: "/ok", check: "/typo", want: "GET /typo answered 404"},
		{base: "", login: true}, // no page there, but the login worked
	} {
		api := openTestHTTP(t, srv.URL+tc.base, func(c *config.Connection) {
			c.CheckPath = tc.check
			if tc.login {
				c.Login = &config.Login{Path: "/ok/auth", JSON: &config.Body{}, Token: "token"}
			}
		})
		err := api.Check(context.Background())
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != tc.want || CheckWarning(err) != tc.warning {
			t.Errorf("%s check %q: %q (warning %v), want %q", tc.base, tc.check, got, CheckWarning(err), tc.want)
		}
	}
}

// Both sessions count as secrets for a while: another hook may still wait for
// an answer to a request with the older one.
func TestLoginSecrets(t *testing.T) {
	app := &loginApp{password: "hunter2"}
	api := openLogin(t, app, tokenLogin)
	for _, want := range []string{"hunter2", "hunter2 session-1", "hunter2 session-2 session-1"} {
		if want != "hunter2" {
			if _, err := api.Do(context.Background(), HTTPRequest{Method: "GET", Path: "/users"}); err != nil {
				t.Fatal(err)
			}
			app.expire()
		}
		// Recording calls for `bridgerr test` does not hide them.
		for _, c := range []Connector{api, Record("api", api, &Recorder{})} {
			if got := strings.Join(Secrets(c), " "); got != want {
				t.Errorf("secrets = %q, want %q", got, want)
			}
		}
	}
	if s := Secrets(NewMockHTTP("api", nil, nil)); s != nil {
		t.Errorf("the mock has secrets: %q", s)
	}
}
