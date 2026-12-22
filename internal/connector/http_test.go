package connector

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
)

func openTestHTTP(t *testing.T, baseURL string, mutate func(*config.Connection)) HTTP {
	t.Helper()
	cfg := &config.Connection{
		Name: "api", Type: config.ConnHTTP, BaseURL: baseURL,
		Timeout: config.Duration(5 * time.Second), MaxResponseSize: 1 << 10,
	}
	if mutate != nil {
		mutate(cfg)
	}
	c, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(HTTP)
}

// TestHTTPStaysUnderBaseURL checks the boundary scripts cannot cross: every
// request goes to the configured host, below the configured path.
func TestHTTPStaysUnderBaseURL(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request escaped to another host: %s", r.URL)
	}))
	defer other.Close()

	api := openTestHTTP(t, srv.URL+"/api/v1/", nil)
	ctx := context.Background()

	allowed := map[string]string{
		"/users":             "GET /api/v1/users",
		"users":              "GET /api/v1/users",
		"/users/":            "GET /api/v1/users/",
		"/users/a%20b":       "GET /api/v1/users/a%20b",
		"/users?limit=5&x=1": "GET /api/v1/users?limit=5&x=1",
		"/":                  "GET /api/v1/",
		"":                   "GET /api/v1/",
		"/a//b":              "GET /api/v1/a/b",
		// What path`…` escaped stays escaped: to Tomcat and others a bare ";"
		// starts parameters, and "admin;x" is admin.
		"/users/admin%3Bx":       "GET /api/v1/users/admin%3Bx",
		"/users/a%3Db%26c%2Cd/x": "GET /api/v1/users/a%3Db%26c%2Cd/x",
		"/gr\u00fcn e/admin%3Bx": "GET /api/v1/gr%C3%BCn%20e/admin%3Bx",
		"/users;v=1/a":           "GET /api/v1/users;v=1/a",
		"/a|b/%252e%252e/":       "GET /api/v1/a%7Cb/%252e%252e/",
	}
	for p, want := range allowed {
		seen = nil
		if _, err := api.Do(ctx, HTTPRequest{Method: "GET", Path: p}); err != nil {
			t.Errorf("path %q: %v", p, err)
			continue
		}
		if len(seen) != 1 || seen[0] != want {
			t.Errorf("path %q reached %v, want %q", p, seen, want)
		}
	}

	host := strings.TrimPrefix(other.URL, "http://")
	refused := []string{
		other.URL + "/steal",
		"//" + host + "/steal",
		"/../admin",
		"/users/../../admin",
		"/users/%2e%2e/%2e%2e/admin",
		"/users/..%2f..%2fadmin",
		"/%2e%2e",
		"/./x",
		"/..;/admin",
		"/..;a=b/admin",
		"/%2e%2e;/admin",
		"/..%3Bx/admin",
		"/users/.;/admin",
		`/\` + host,
		"/users\r\nHost: " + host,
		"/a%00b",
		"/bad%zz",
	}
	for _, p := range refused {
		seen = nil
		if _, err := api.Do(ctx, HTTPRequest{Method: "GET", Path: p}); err == nil {
			t.Errorf("path %q was accepted and reached %v", p, seen)
		} else if len(seen) != 0 {
			t.Errorf("path %q was refused but a request was sent: %v", p, seen)
		}
	}

	if _, err := api.Do(ctx, HTTPRequest{Method: "CONNECT", Path: "/"}); err == nil {
		t.Error("CONNECT was accepted")
	}
}

func TestHTTPCredentialsAreHostOwned(t *testing.T) {
	var got http.Header
	var gotHost string
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect was followed with headers %v", r.Header)
	}))
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotHost = r.Header.Clone(), r.Host
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, elsewhere.URL+"/landing", http.StatusFound)
		case "/big":
			_, _ = io.WriteString(w, strings.Repeat("x", 4096))
		default:
			w.Header().Set("X-Reply", "yes")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer srv.Close()

	api := openTestHTTP(t, srv.URL, func(c *config.Connection) {
		c.BearerToken = config.NewLiteralSecret("host-token")
		key := config.NewLiteralSecret("host-key")
		c.Headers = map[string]*config.Secret{"X-Api-Key": &key}
	})
	ctx := context.Background()

	// A script cannot replace what the host injects.
	resp, err := api.Do(ctx, HTTPRequest{Method: "POST", Path: "/x", Body: []byte(`{}`), Headers: map[string]string{
		"Authorization": "Bearer script-token", "x-api-key": "script-key", "Content-Type": "application/json", "X-Custom": "1",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != "Bearer host-token" || got.Get("X-Api-Key") != "host-key" ||
		got.Get("X-Custom") != "1" || got.Get("Content-Type") != "application/json" {
		t.Errorf("headers sent: %v", got)
	}
	if resp.Status != 200 || resp.Headers["x-reply"] != "yes" || string(resp.Body) != `{"ok":true}` {
		t.Errorf("response: %+v", resp)
	}
	// The response never contains the request's credentials.
	for k, v := range resp.Headers {
		if strings.Contains(v, "host-token") || strings.Contains(v, "host-key") {
			t.Errorf("response header %s leaks a credential", k)
		}
	}

	// Routing headers are off limits.
	for _, h := range []string{"Host", "host", "Content-Length", "Transfer-Encoding", "Proxy-Authorization"} {
		if _, err := api.Do(ctx, HTTPRequest{Method: "GET", Path: "/", Headers: map[string]string{h: "evil.example"}}); err == nil {
			t.Errorf("header %s was accepted", h)
		}
	}
	if _, err := api.Do(ctx, HTTPRequest{Method: "GET", Path: "/", Headers: map[string]string{"X-A": "b\r\nHost: evil.example"}}); err == nil {
		t.Error("header injection was accepted")
	}
	if gotHost != strings.TrimPrefix(srv.URL, "http://") {
		t.Errorf("Host header was %q", gotHost)
	}

	// Redirects are handed to the script, not followed: following one would
	// send the injected credentials to wherever the app points.
	resp, err = api.Do(ctx, HTTPRequest{Method: "GET", Path: "/redirect"})
	if err != nil || resp.Status != http.StatusFound || !strings.HasSuffix(resp.Headers["location"], "/landing") {
		t.Errorf("redirect: %+v %v", resp, err)
	}

	// Oversized responses are refused instead of filling the sandbox.
	if _, err := api.Do(ctx, HTTPRequest{Method: "GET", Path: "/big"}); err == nil || !strings.Contains(err.Error(), "max_response_size") {
		t.Errorf("oversized response: %v", err)
	}
}

func TestHTTPErrorsDoNotLeakTheURL(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens any more
	api := openTestHTTP(t, url+"/secret-path", nil)
	_, err := api.Do(context.Background(), HTTPRequest{Method: "GET", Path: "/x"})
	if err == nil {
		t.Fatal("request to a closed port succeeded")
	}
	if strings.Contains(err.Error(), "secret-path") || strings.Contains(err.Error(), url) {
		t.Errorf("error leaks the target: %v", err)
	}
	if c := api.(Connector); strings.Contains(c.Target(), "@") {
		t.Errorf("target shows credentials: %s", c.Target())
	}
}

// The body of a 101 is the bare connection. Reading it ends when the app
// wants it to, whatever the deadline of the hook.
func TestSwitchingProtocolsIsRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { // answers 101 and then keeps quiet
				defer c.Close()
				_, _ = http.ReadRequest(bufio.NewReader(c))
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n")
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	for name, change := range map[string]func(*config.Connection){
		"request": nil,
		"check":   func(c *config.Connection) { c.CheckPath = "/me" },
		"login":   func(c *config.Connection) { c.Login = &config.Login{Path: "/in", JSON: &config.Body{}, Token: "t"} },
	} {
		api := openTestHTTP(t, "http://"+l.Addr().String(), change)
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		done := make(chan error, 1)
		go func() {
			if name == "check" {
				done <- api.Check(ctx)
				return
			}
			_, err := api.Do(ctx, HTTPRequest{Method: "GET", Path: "/x"})
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "answered 101") {
				t.Errorf("%s: error = %v", name, err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%s: still waiting after the deadline", name)
		}
		cancel()
	}
}

// A test against mocks refuses what production refuses.
func TestMockRefusesTheSameRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") }))
	defer srv.Close()
	header := func(k, v string) HTTPRequest {
		return HTTPRequest{Method: "GET", Path: "/x", Headers: map[string]string{k: v}}
	}
	path := func(p string) HTTPRequest { return HTTPRequest{Method: "GET", Path: p} }
	for _, req := range []HTTPRequest{
		path("//evil/x"), path("/../admin"), path("/..;/admin"), path("/users/a%2Fb"), path("http://evil/"), path("/a%zz"), path("/a?b=%zz"),
		{Method: "CONNECT", Path: "/"}, header("Host", "evil"), header("X-A", "a\r\nX-B: c"), header("X-A", "a\x00"), header("", "x"), header("X A", "x"), header("X-A\t", "x"),
		path("/users/a%20b"), path("/x?q=1"), header("X-A", "é"),
	} {
		_, want := openTestHTTP(t, srv.URL, nil).Do(context.Background(), req)
		_, got := NewMockHTTP("api", nil, nil).Do(context.Background(), req)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%+v: the mock says %v, the connection %v", req, got, want)
		}
	}
}

// Whatever the app does, a request ends with the context of the hook.
func TestSlowAnswersEndWithTheContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			_, _ = io.WriteString(w, "x")
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := openTestHTTP(t, srv.URL, nil).Do(ctx, HTTPRequest{Method: "GET", Path: "/"})
	if err == nil || err.Error() != "request timed out" || time.Since(start) > 2*time.Second {
		t.Errorf("error = %v after %s", err, time.Since(start))
	}
}
