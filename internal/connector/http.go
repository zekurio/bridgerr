package connector

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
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
	inject http.Header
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
	for name, sec := range cfg.Headers {
		v, err := sec.Resolve()
		if err != nil {
			return nil, fmt.Errorf("headers.%s: %w", name, err)
		}
		inject.Set(name, v)
	}
	if cfg.BearerToken.IsSet() {
		v, err := cfg.BearerToken.Resolve()
		if err != nil {
			return nil, fmt.Errorf("bearer_token: %w", err)
		}
		inject.Set("Authorization", "Bearer "+v)
	}
	if cfg.BasicAuth != nil {
		pw, err := cfg.BasicAuth.Password.Resolve()
		if err != nil {
			return nil, fmt.Errorf("basic_auth.password: %w", err)
		}
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(cfg.BasicAuth.Username, pw)
		inject.Set("Authorization", r.Header.Get("Authorization"))
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 4
	if cfg.TLSSkipVerify {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit opt-in
	}
	return &httpConn{
		name:    cfg.Name,
		base:    base,
		timeout: cfg.Timeout.Std(),
		maxBody: int64(cfg.MaxResponseSize),
		inject:  inject,
		client: &http.Client{
			Transport: tr,
			// Redirects are returned to the script instead of being followed:
			// following them could carry injected credentials off the base URL.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (h *httpConn) Name() string { return h.name }
func (h *httpConn) Type() string { return config.ConnHTTP }
func (h *httpConn) Target() string {
	u := *h.base
	u.User = nil // never show credentials someone put into the URL
	return u.String()
}
func (h *httpConn) Close() error { h.client.CloseIdleConnections(); return nil }

// Check sends a HEAD (falling back to GET) to the base URL. Any HTTP answer
// below 500 counts as reachable.
func (h *httpConn) Check(ctx context.Context) error {
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		resp, err := h.Do(ctx, HTTPRequest{Method: method, Path: "/"})
		if err != nil {
			return err
		}
		if resp.Status == http.StatusMethodNotAllowed && method == http.MethodHead {
			continue
		}
		if resp.Status >= 500 {
			return fmt.Errorf("server answered %d", resp.Status)
		}
		return nil
	}
	return nil
}

// forbidden request headers a script may not set.
var forbiddenHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Proxy-Authorization": true, "Upgrade": true, "Te": true, "Trailer": true,
}

// resolve joins a script-supplied path onto the base URL and guarantees the
// result stays underneath it.
func (h *httpConn) resolve(p string, query map[string][]string) (*url.URL, error) {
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
		if seg == ".." || seg == "." {
			return nil, errors.New("path must not contain \".\" or \"..\" segments")
		}
	}
	joined := path.Join("/", decoded)
	if strings.HasSuffix(decoded, "/") && joined != "/" {
		joined += "/"
	}
	u := *h.base
	u.Path = h.base.Path + joined
	u.RawPath = ""
	if !strings.HasPrefix(u.Path, h.base.Path+"/") {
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

func (h *httpConn) Do(ctx context.Context, req HTTPRequest) (*HTTPResponse, error) {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
	default:
		return nil, fmt.Errorf("unsupported HTTP method %q", req.Method)
	}
	u, err := h.resolve(req.Path, req.Query)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, errors.New("cannot build request")
	}
	for k, v := range req.Headers {
		ck := http.CanonicalHeaderKey(k)
		if forbiddenHeaders[ck] || strings.ContainsAny(v, "\r\n") || strings.ContainsAny(k, "\r\n: ") {
			return nil, fmt.Errorf("header %q cannot be set by a script", k)
		}
		if _, injected := h.inject[ck]; injected {
			continue // the host's value wins
		}
		hr.Header.Set(ck, v)
	}
	for k, vs := range h.inject {
		hr.Header[k] = vs
	}
	if hr.Header.Get("User-Agent") == "" {
		hr.Header.Set("User-Agent", "bridgerr")
	}
	resp, err := h.client.Do(hr)
	if err != nil {
		return nil, h.cleanErr(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, h.maxBody+1))
	if err != nil {
		return nil, h.cleanErr(err)
	}
	if int64(len(data)) > h.maxBody {
		return nil, fmt.Errorf("response body exceeds max_response_size (%d bytes)", h.maxBody)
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
