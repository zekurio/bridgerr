package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// loginCookies returns the cookies of sign-ins under way.
func (b *browser) loginCookies() (out []*http.Cookie) {
	for _, c := range b.c.Jar.Cookies(mustURL(b.f.base + "/auth/callback")) {
		if strings.Contains(c.Name, "login") {
			out = append(out, c)
		}
	}
	return out
}

func TestSignInsInTwoTabs(t *testing.T) {
	f := newFixture(t)
	eve := claimsOf("eve-sub", "eve", "users")
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		b := f.browser()
		tabs := []string{b.holdCallback(eve), b.holdCallback(eve)}
		for _, i := range order {
			if code := b.deliver(tabs[i]); code != "" {
				t.Errorf("order %v, tab %d: login_error = %q", order, i, code)
			}
		}
		if n := len(b.loginCookies()); n != 0 {
			t.Errorf("%d login cookies are left", n)
		}
		if code := b.deliver(tabs[0]); code != "expired" {
			t.Errorf("the same callback again: login_error = %q", code)
		}
	}
}

// Every request carries these cookies, and a reverse proxy refuses headers of
// more than a few KiB.
func TestOnlyAFewSignInsAreRemembered(t *testing.T) {
	f := newFixture(t)
	eve := claimsOf("eve-sub", "eve", "users")
	b := f.browser()
	var tabs []string
	for range 5 {
		tabs = append(tabs, b.holdCallback(eve))
	}
	if n := len(b.loginCookies()); n != 3 {
		t.Fatalf("%d login cookies", n)
	}
	for i, want := range []string{"expired", "expired", "", "", ""} {
		if code := b.deliver(tabs[i]); code != want {
			t.Errorf("tab %d: login_error = %q, want %q", i, code, want)
		}
	}

	b = f.browser()
	long := "/" + strings.Repeat("a", 2000)
	for range 3 {
		b.holdCallbackFor(eve, long)
	}
	size := 0
	for _, c := range b.loginCookies() {
		size += len(c.Name) + len(c.Value)
	}
	if size == 0 || size > 5000 {
		t.Errorf("%d bytes of login cookies", size)
	}

	// Leftovers of an earlier process are of no use.
	b = f.browser()
	b.c.Jar.SetCookies(mustURL(f.base), []*http.Cookie{{Name: "bridgerr_login_old", Value: "x", Path: "/"}})
	b.holdCallback(eve)
	if n := len(b.loginCookies()); n != 1 {
		t.Errorf("%d login cookies after a restart", n)
	}
}

// Any page can send a browser to the callback. That must not end a sign-in
// under way, nor choose the words on the next page.
func TestForgedErrorDoesNotEndASignIn(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	callback := b.holdCallback(claimsOf("eve-sub", "eve", "users"))
	for _, q := range []string{"error=x", "error=x&state=forged", "state=forged", "code=x", ""} {
		if code := b.deliver("/auth/callback?" + q); code != "expired" {
			t.Errorf("%q: login_error = %q", q, code)
		}
	}
	if n := len(b.loginCookies()); n != 1 {
		t.Fatalf("%d login cookies are left", n)
	}

	// The provider's own refusal ends it.
	state := mustURL(callback).Query().Get("state")
	if code := b.deliver("/auth/callback?error=access_denied&state=" + url.QueryEscape(state)); code != "not_completed" {
		t.Errorf("refused by the provider: login_error = %q", code)
	}
	if code := b.deliver(callback); code != "expired" {
		t.Errorf("after the refusal: login_error = %q", code)
	}
}

// Visitors share one request for the provider's metadata, and whoever gives
// up can leave.
func TestVisitorsDoNotQueueForAHangingProvider(t *testing.T) {
	var mu sync.Mutex
	asked := 0
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked++
		mu.Unlock()
		select {
		case <-r.Context().Done():
		case <-release:
		}
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer hang.Close()
	f := newFixture(t, func(dir string) {
		p := filepath.Join(dir, "config.yaml")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, regexp.MustCompile(`issuer: \S+`).ReplaceAll(b, []byte("issuer: "+hang.URL)), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	login := func(ctx context.Context) string {
		req, _ := http.NewRequestWithContext(ctx, "GET", f.base+"/auth/login", nil)
		res, err := noFollow.Do(req)
		if err != nil {
			return err.Error()
		}
		res.Body.Close()
		return res.Header.Get("Location")
	}
	impatient, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	first := login(impatient) // it started the request, which goes on without it
	if !strings.Contains(first, "deadline exceeded") {
		t.Fatalf("the first visitor: %s", first)
	}
	answers := make(chan string)
	for range 5 {
		go func() { answers <- login(t.Context()) }()
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	for range 5 {
		if to := <-answers; !strings.Contains(to, "login_error=provider_unavailable") {
			t.Errorf("sign-in ended at %q", to)
		}
	}
	mu.Lock()
	n := asked
	mu.Unlock()
	if n != 1 {
		t.Errorf("the provider was asked %d times", n)
	}
	// A failure is not kept.
	login(t.Context())
	if mu.Lock(); asked != 2 {
		t.Errorf("asked %d times after the next visitor", asked)
	}
	mu.Unlock()
}
