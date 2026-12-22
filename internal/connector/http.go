package connector

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
)

type httpConn struct {
	name    string
	base    *url.URL
	timeout time.Duration
	maxBody int64
	// inject holds headers the host adds to every request; scripts can
	// neither read nor override them.
	inject  http.Header
	secrets []string // the credentials in inject
	// login is nil when the credentials in inject are all there is.
	login  *login
	check  string
	client *http.Client
}

func openHTTP(cfg *config.Connection) (Connector, error) {
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || base.Host == "" {
		return nil, errors.New("base_url: invalid URL")
	}
	base.Path = strings.TrimRight(base.Path, "/")
	base.RawPath = ""
	inject := http.Header{}
	var secrets []string
	for name, sec := range cfg.Headers {
		v, err := sec.Resolve()
		if err != nil {
			return nil, fmt.Errorf("headers.%s: %w", name, err)
		}
		inject.Set(name, v)
		if sec.Literal == "" || config.CarriesCredential(name) {
			_, key, _ := strings.Cut(v, " ") // "Token abc"
			secrets = append(secrets, v, key)
		}
	}
	if cfg.BearerToken.IsSet() {
		v, err := cfg.BearerToken.Resolve()
		if err != nil {
			return nil, fmt.Errorf("bearer_token: %w", err)
		}
		inject.Set("Authorization", "Bearer "+v)
		secrets = append(secrets, v)
	}
	if cfg.BasicAuth != nil {
		pw, err := cfg.BasicAuth.Password.Resolve()
		if err != nil {
			return nil, fmt.Errorf("basic_auth.password: %w", err)
		}
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(cfg.BasicAuth.Username, pw)
		inject.Set("Authorization", r.Header.Get("Authorization"))
		secrets = append(secrets, pw, strings.TrimPrefix(r.Header.Get("Authorization"), "Basic "))
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 4
	if cfg.TLSSkipVerify {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit opt-in
	}
	h := &httpConn{
		name:    cfg.Name,
		base:    base,
		timeout: cfg.Timeout.Std(),
		maxBody: int64(cfg.MaxResponseSize),
		inject:  inject,
		secrets: secrets,
		check:   cfg.CheckPath,
		client: &http.Client{
			Transport: tr,
			// Redirects are returned to the script instead of being followed:
			// following them could carry injected credentials off the base URL.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if cfg.Login != nil {
		if h.login, err = newLogin(h, cfg.Login); err != nil {
			return nil, fmt.Errorf("login: %w", err)
		}
	}
	return h, nil
}

func (h *httpConn) Name() string { return h.name }
func (h *httpConn) Type() string { return config.ConnHTTP }
func (h *httpConn) Target() string {
	u := *h.base
	u.User = nil // never show credentials someone put into the URL
	return u.String()
}

// Secrets returns the credentials of the connection, see the function Secrets.
func (h *httpConn) Secrets() []string {
	if h.login == nil {
		return h.secrets
	}
	return append(h.login.secrets(), h.secrets...)
}

func (h *httpConn) Close() error { h.client.CloseIdleConnections(); return nil }

// Check gets the configured path, which has to succeed. Without one it asks
// for the base URL, where most answers only prove that something is there. It
// logs in even if that has just failed.
func (h *httpConn) Check(ctx context.Context) error {
	if h.login != nil {
		h.login.forgive()
	}
	if h.check != "" {
		resp, err := h.Do(ctx, HTTPRequest{Method: http.MethodGet, Path: h.check})
		if err != nil {
			return err
		}
		if resp.Status/100 != 2 {
			return fmt.Errorf("GET %s answered %d", h.check, resp.Status)
		}
		return nil
	}
	resp, err := h.Do(ctx, HTTPRequest{Method: http.MethodHead, Path: "/"})
	if err == nil && resp.Status >= 400 { // some apps only know GET
		resp, err = h.Do(ctx, HTTPRequest{Method: http.MethodGet, Path: "/"})
	}
	if err != nil {
		return err
	}
	switch s := resp.Status; {
	case s >= 500:
		return fmt.Errorf("server answered %d", s)
	case s == http.StatusUnauthorized || s == http.StatusForbidden || s == http.StatusNotFound && h.login == nil:
		// A login that worked has shown that address and credentials are right.
		return fmt.Errorf("%w, but it answered %d. Set `check:` to a path that needs the credentials", errReached, s)
	}
	return nil
}

// forbidden request headers a script may not set.
var forbiddenHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Proxy-Authorization": true, "Upgrade": true, "Te": true, "Trailer": true,
}

var headerNameRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// resolve joins a script-supplied path onto the base URL and guarantees the
// result stays underneath it.
func resolve(base *url.URL, p string, query map[string][]string) (*url.URL, error) {
	if strings.ContainsAny(p, "\r\n\t\\") {
		return nil, errors.New("invalid characters in path")
	}
	rawQuery := ""
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p, rawQuery = p[:i], p[i+1:]
	}
	if strings.Contains(p, "://") || strings.HasPrefix(p, "//") {
		return nil, errors.New("path must be relative to the connection's base_url")
	}
	decoded, err := url.PathUnescape(p)
	if err != nil {
		return nil, errors.New("invalid percent-encoding in path")
	}
	if strings.Count(decoded, "/") != strings.Count(p, "/") || strings.ContainsAny(decoded, "\\\x00") {
		return nil, errors.New("encoded slashes are not allowed in path")
	}
	for _, seg := range strings.Split(decoded, "/") {
		// Tomcat and others take "..;x" for "..": what follows is a parameter.
		if seg, _, _ = strings.Cut(seg, ";"); seg == ".." || seg == "." {
			return nil, errors.New("path must not contain \".\" or \"..\" segments")
		}
	}
	u := *base
	u.Path = base.Path + clean(decoded)
	// The script's own escapes go out as they are. "admin%3Bx" is one name,
	// but "admin;x" can be the resource "admin".
	u.RawPath = base.EscapedPath() + clean(escape(p))
	if !strings.HasPrefix(u.Path, base.Path+"/") || u.EscapedPath() != u.RawPath {
		return nil, errors.New("path escapes the connection's base_url")
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errors.New("invalid query string in path")
	}
	for k, vs := range query {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	u.Fragment = ""
	return &u, nil
}

// clean makes p absolute and drops empty segments.
func clean(p string) string {
	joined := path.Join("/", p)
	if strings.HasSuffix(p, "/") && joined != "/" {
		joined += "/"
	}
	return joined
}

// escape percent-encodes what cannot stand in a path, and keeps the escapes
// that are there.
func escape(p string) string {
	var b strings.Builder
	for i := range len(p) {
		if c := p[i]; c <= ' ' || c > '~' || strings.IndexByte("\"<>^`{|}", c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// prepare checks what a script wants to send. Real connections and mocks
// refuse the same requests.
func prepare(base *url.URL, req HTTPRequest) (method string, u *url.URL, header http.Header, err error) {
	method = strings.ToUpper(strings.TrimSpace(req.Method))
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
	default:
		return "", nil, nil, fmt.Errorf("unsupported HTTP method %q", req.Method)
	}
	if u, err = resolve(base, req.Path, req.Query); err != nil {
		return "", nil, nil, err
	}
	header = http.Header{}
	for k, v := range req.Headers {
		ck := http.CanonicalHeaderKey(k)
		if forbiddenHeaders[ck] || !headerNameRe.MatchString(k) {
			return "", nil, nil, fmt.Errorf("header %q cannot be set by a script", k)
		}
		if strings.ContainsFunc(v, func(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f }) {
			return "", nil, nil, fmt.Errorf("the value of header %q has characters that cannot be sent", k)
		}
		header.Set(ck, v)
	}
	return method, u, header, nil
}

func (h *httpConn) Do(ctx context.Context, req HTTPRequest) (*HTTPResponse, error) {
	method, u, header, err := prepare(h.base, req)
	if err != nil {
		return nil, err
	}
	if h.login == nil {
		return response(h.send(ctx, method, u, header, req.Body))
	}

	creds, err := h.login.get(ctx, nil)
	if err != nil {
		return nil, err
	}
	maps.Copy(header, creds.header)
	resp, data, err := h.send(ctx, method, u, header, req.Body)
	if err == nil && h.login.refused(resp.StatusCode) {
		next, loginErr := h.login.get(ctx, creds)
		if loginErr != nil {
			return nil, loginErr
		}
		if next != creds {
			maps.Copy(header, next.header)
			if resp, data, err = h.send(ctx, method, u, header, req.Body); err == nil && h.login.refused(resp.StatusCode) {
				h.login.keepFor(next)
			}
		}
	}
	if err == nil {
		// Apps renew a session in any answer. That is not for the script.
		resp.Header.Del("Set-Cookie")
		resp.Header.Del(h.login.header)
	}
	return response(resp, data, err)
}

// send makes one request. The connection's own headers win over header.
func (h *httpConn) send(ctx context.Context, method string, u *url.URL, header http.Header, body []byte) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	// Without a connection the app cannot have seen anything of the request.
	connected := false
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected = true }})
	fail := func(err error) (*http.Response, []byte, error) {
		if connected {
			err = lostError{err}
		}
		return nil, nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, nil, errors.New("cannot build request")
	}
	maps.Copy(hr.Header, header)
	maps.Copy(hr.Header, h.inject)
	if hr.Header.Get("User-Agent") == "" {
		hr.Header.Set("User-Agent", "bridgerr")
	}
	resp, err := h.client.Do(hr)
	if err != nil {
		return fail(h.cleanErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// Its body is the bare connection, which knows nothing of ctx.
		return fail(errors.New("the app answered 101 (switching protocols), which only a WebSocket client can use"))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, h.maxBody+1))
	if err != nil {
		return fail(h.cleanErr(err))
	}
	if int64(len(data)) > h.maxBody {
		return fail(fmt.Errorf("response body exceeds max_response_size (%d bytes)", h.maxBody))
	}
	return resp, data, nil
}

// response is what the script gets.
func response(resp *http.Response, data []byte, err error) (*HTTPResponse, error) {
	if err != nil {
		return nil, err
	}
	out := &HTTPResponse{Status: resp.StatusCode, Headers: map[string]string{}, Body: data}
	for k, vs := range resp.Header {
		out.Headers[strings.ToLower(k)] = strings.Join(vs, ", ")
	}
	return out, nil
}

func (h *httpConn) cleanErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("request timed out")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("request cancelled")
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		// url.Error embeds the full URL; keep only the cause.
		return fmt.Errorf("%s request failed: %v", strings.ToLower(ue.Op), ue.Err)
	}
	return errors.New(scrub(err.Error()))
}
