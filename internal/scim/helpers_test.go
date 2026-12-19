package scim_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zekurio/bridgerr/internal/scim"
	"github.com/zekurio/bridgerr/internal/scim/scimtest"
)

const testToken = "s3cret-token"

type env struct {
	t       *testing.T
	backend *scimtest.MemoryBackend
	server  http.Handler
}

func newEnv(t *testing.T) *env {
	t.Helper()
	b := scimtest.NewMemoryBackend()
	return newEnvWith(t, b, b, scim.Options{Token: testToken})
}

func newEnvWith(t *testing.T, mem *scimtest.MemoryBackend, b scim.Backend, opts scim.Options) *env {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	h, err := scim.NewHandler(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", h))
	return &env{t: t, backend: mem, server: mux}
}

type response struct {
	*httptest.ResponseRecorder
	t *testing.T
}

// do sends a request to /scim/v2+path. body may be a string (sent verbatim)
// or any value (JSON-encoded). Extra headers are given as key, value pairs.
func (e *env) do(method, path string, body any, headers ...string) response {
	e.t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	case []byte:
		r = bytes.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		r = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, "http://example.com/scim/v2"+path, r)
	req.Header.Set("Authorization", "Bearer "+testToken)
	if body != nil {
		req.Header.Set("Content-Type", scim.MediaType)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			req.Header.Del(headers[i])
		} else {
			req.Header.Set(headers[i], headers[i+1])
		}
	}
	rec := httptest.NewRecorder()
	e.server.ServeHTTP(rec, req)
	return response{rec, e.t}
}

func (r response) json() map[string]any {
	r.t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body.Bytes(), &m); err != nil {
		r.t.Fatalf("decoding %q: %v", r.Body.String(), err)
	}
	return m
}

func (r response) expect(status int) map[string]any {
	r.t.Helper()
	if r.Code != status {
		r.t.Fatalf("status = %d, want %d; body: %s", r.Code, status, r.Body.String())
	}
	if status == http.StatusNoContent || status == http.StatusNotModified {
		return nil
	}
	if ct := r.Header().Get("Content-Type"); ct != scim.MediaType {
		r.t.Fatalf("Content-Type = %q, want %q", ct, scim.MediaType)
	}
	return r.json()
}

// expectError checks the RFC 7644 §3.12 error body.
func (r response) expectError(status int, scimType string) map[string]any {
	r.t.Helper()
	m := r.expect(status)
	if s, _ := m["schemas"].([]any); len(s) != 1 || s[0] != scim.SchemaError {
		r.t.Fatalf("error schemas = %v", m["schemas"])
	}
	if m["status"] != itoa(status) {
		r.t.Fatalf("error status = %#v, want %q", m["status"], itoa(status))
	}
	if got, _ := m["scimType"].(string); got != scimType {
		r.t.Fatalf("scimType = %q, want %q; body: %s", got, scimType, r.Body.String())
	}
	if d, _ := m["detail"].(string); d == "" {
		r.t.Fatalf("error without detail: %s", r.Body.String())
	}
	return m
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// get walks a decoded JSON document: get(m, "name", "givenName"),
// get(m, "emails", 0, "value").
func get(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[k]
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

func ids(list map[string]any) []string {
	var out []string
	for _, r := range list["Resources"].([]any) {
		out = append(out, r.(map[string]any)["id"].(string))
	}
	return out
}

func memberValues(group map[string]any) []string {
	out := []string{}
	for _, m := range group["members"].([]any) {
		out = append(out, m.(map[string]any)["value"].(string))
	}
	return out
}

func newUser(externalID, userName string) map[string]any {
	return map[string]any{
		"schemas":    []string{scim.SchemaUser},
		"externalId": externalID,
		"userName":   userName,
		"name":       map[string]any{"givenName": "Given " + userName, "familyName": "Family"},
		"emails":     []any{map[string]any{"value": userName + "@example.com", "type": "work", "primary": true}},
	}
}

func (e *env) createUser(externalID, userName string) map[string]any {
	e.t.Helper()
	return e.do("POST", "/Users", newUser(externalID, userName)).expect(http.StatusCreated)
}

func (e *env) createGroup(name string, members ...string) map[string]any {
	e.t.Helper()
	mem := []any{}
	for _, m := range members {
		mem = append(mem, map[string]any{"value": m})
	}
	return e.do("POST", "/Groups", map[string]any{
		"schemas": []string{scim.SchemaGroup}, "displayName": name, "members": mem,
	}).expect(http.StatusCreated)
}

func patchOp(ops ...map[string]any) map[string]any {
	if ops == nil {
		ops = []map[string]any{}
	}
	return map[string]any{"schemas": []string{scim.SchemaPatchOp}, "Operations": ops}
}

func op(name, path string, value any) map[string]any {
	m := map[string]any{"op": name}
	if path != "" {
		m["path"] = path
	}
	if value != nil {
		m["value"] = value
	}
	return m
}
