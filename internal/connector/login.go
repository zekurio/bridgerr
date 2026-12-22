package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
)

// login gets the credentials of an app that hands them out at a login route,
// and keeps them in memory. Hooks that need them at the same moment share one
// login.
type login struct {
	h           *httpConn
	url         *url.URL
	path        string // for messages
	body        []byte
	contentType string

	token   []string // where the JSON answer has it
	header  string
	prefix  string
	cookies bool

	typed []string // the secrets in body

	mu       sync.Mutex
	current  *credentials // nil before the first login
	previous *credentials // another hook may still wait for an answer to it
	running  *loginRun
	// failure is why the last login failed. Until retry nobody repeats it: the
	// app may count the attempts and lock the account.
	failure error
	retry   time.Time
	pause   time.Duration
}

// credentials are the headers that prove who bridgerr is.
type credentials struct {
	header http.Header
	values []string // the token or the cookies in it
	// keep is set when the app refused them right after a login. Until then
	// another login would not help either.
	keep time.Time
}

type loginRun struct {
	done chan struct{}
	got  *credentials
	err  error
}

func newLogin(h *httpConn, cfg *config.Login) (*login, error) {
	l := &login{h: h, header: "Authorization", prefix: "Bearer ", cookies: cfg.Cookies, pause: time.Minute}
	var err error
	if l.url, err = resolve(h.base, cfg.Path, nil); err != nil {
		return nil, fmt.Errorf("path: %w", err)
	}
	l.path, _, _ = strings.Cut(cfg.Path, "?")
	if l.body, l.contentType, err = cfg.Request(); err != nil {
		return nil, err
	}
	l.typed = cfg.Secrets()
	if cfg.Token != "" {
		l.token = strings.Split(cfg.Token, ".")
	}
	if cfg.Header != "" {
		l.header = http.CanonicalHeaderKey(cfg.Header)
	}
	if cfg.Prefix != nil {
		l.prefix = *cfg.Prefix
	}
	if l.cookies {
		l.header = "Cookie"
	}
	return l, nil
}

// refused reports whether the app turned a request away because of its
// credentials. Such a request had no effect, so it can be repeated. Apps with
// cookies often answer 403 where others answer 401.
func (l *login) refused(status int) bool {
	return status == http.StatusUnauthorized || l.cookies && status == http.StatusForbidden
}

// keepFor makes get return creds for a while, although the app refused them.
func (l *login) keepFor(creds *credentials) {
	l.mu.Lock()
	defer l.mu.Unlock()
	creds.keep = time.Now().Add(l.pause)
}

// forgive ends every pause, so that the next request logs in if it has to.
func (l *login) forgive() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failure = nil
	if l.current != nil {
		l.current.keep = time.Time{}
	}
}

// get returns credentials other than stale, which the app refused. It logs in
// if nobody has done so since. It returns stale itself when a login would be
// no use.
func (l *login) get(ctx context.Context, stale *credentials) (*credentials, error) {
	l.mu.Lock()
	if l.current != stale || stale != nil && time.Now().Before(stale.keep) {
		defer l.mu.Unlock()
		return l.current, nil
	}
	if l.failure != nil && time.Now().Before(l.retry) {
		defer l.mu.Unlock()
		return nil, fmt.Errorf("%w. bridgerr does not try again before %s", l.failure, l.retry.Format("15:04:05 MST"))
	}
	run := l.running
	if run == nil {
		run = &loginRun{done: make(chan struct{})}
		l.running = run
		// It belongs to everybody who waits, so it does not end with the hook
		// that happened to come first.
		go func() {
			var reached bool
			run.got, reached, run.err = l.do(context.WithoutCancel(ctx))
			l.mu.Lock()
			l.failure = nil
			if run.err == nil {
				l.previous, l.current = l.current, run.got
			} else if reached {
				l.failure, l.retry = run.err, time.Now().Add(l.pause)
			}
			l.running = nil
			l.mu.Unlock()
			close(run.done)
		}()
	}
	l.mu.Unlock()
	select {
	case <-run.done:
		return run.got, run.err
	case <-ctx.Done():
		return nil, l.h.cleanErr(ctx.Err())
	}
}

// do logs in. The app's answer may repeat what it was sent, so errors never
// quote it. reached reports whether the app can have seen the attempt.
func (l *login) do(ctx context.Context) (got *credentials, reached bool, err error) {
	fail := func(format string, args ...any) (*credentials, bool, error) {
		return nil, true, fmt.Errorf("could not log in: POST %s %s", l.path, fmt.Sprintf(format, args...))
	}
	header := http.Header{"Content-Type": {l.contentType}, "Accept": {"application/json, */*;q=0.5"}}
	resp, data, err := l.h.send(ctx, http.MethodPost, l.url, header, l.body)
	if err != nil {
		// Not %w: the script's own request was not lost, it never left.
		var lost lostError
		return nil, errors.As(err, &lost), fmt.Errorf("could not log in: %v", err)
	}
	if ok := resp.StatusCode/100 == 2 || l.cookies && resp.StatusCode/100 == 3; !ok {
		return fail("answered %d", resp.StatusCode)
	}
	if l.cookies {
		r := &http.Request{Header: http.Header{}}
		var values []string
		for _, c := range lastCookies(resp.Cookies(), time.Now()) {
			r.AddCookie(c)
			values = append(values, c.Value)
		}
		if len(r.Header) == 0 {
			// Some apps answer 200 to a wrong password.
			return fail("answered %d without a cookie. Are the username and password right?", resp.StatusCode)
		}
		return &credentials{header: r.Header, values: values}, true, nil
	}
	var answer any
	if json.Unmarshal(data, &answer) != nil {
		return fail("answered %d, but not with JSON", resp.StatusCode)
	}
	for _, name := range l.token {
		m, _ := answer.(map[string]any)
		answer = m[name]
	}
	token, _ := answer.(string)
	if token == "" {
		return fail("answered %d without a text at %q", resp.StatusCode, strings.Join(l.token, "."))
	}
	return &credentials{header: http.Header{l.header: {l.prefix + token}}, values: []string{token}}, true, nil
}

func (l *login) secrets() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := slices.Clone(l.typed)
	for _, c := range []*credentials{l.current, l.previous} {
		if c != nil {
			out = append(out, c.values...)
		}
	}
	return out
}

// lastCookies returns the cookies a browser would have after an answer: the
// last of each name, without those it deletes.
func lastCookies(set []*http.Cookie, now time.Time) []*http.Cookie {
	var out []*http.Cookie
	for i, c := range set {
		gone := c.Value == "" || c.MaxAge < 0 || !c.Expires.IsZero() && c.Expires.Before(now)
		for _, later := range set[i+1:] {
			gone = gone || later.Name == c.Name
		}
		if !gone {
			out = append(out, &http.Cookie{Name: c.Name, Value: c.Value, Quoted: c.Quoted})
		}
	}
	return out
}
