package scim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxBodyBytes = 1 << 20
	// maxResults caps a page of a listing. Pocket ID requests pages of
	// exactly 1000 and fails a sync when a page holds more.
	maxResults = 1000
)

// Options configures the handler.
type Options struct {
	// Token is the bearer token clients must present. Required; NewHandler
	// refuses an empty one.
	Token string
	// BaseURL is the externally visible URL of the SCIM root, e.g.
	// "https://accounts.example.com/scim/v2", used for meta.location.
	// When empty, it is derived from the request (scheme/host + mount
	// prefix, honoring X-Forwarded-Proto and X-Forwarded-Host).
	BaseURL string
	Logger  *slog.Logger // nil → slog.Default()
	// OnRefusal is called for user and group writes that were refused, for
	// the same refusal once a day. It does not see requests without a token.
	OnRefusal func(context.Context, Refusal)
	Now       func() time.Time // nil → time.Now
}

type handler struct {
	backend   Backend
	tokenHash [sha256.Size]byte
	baseURL   string
	log       *slog.Logger
	onRefusal func(context.Context, Refusal)
	refusals  refusals
	now       func() time.Time
	// writeMu serializes read-modify-write requests (PUT, PATCH, DELETE),
	// so concurrent PATCHes of the same group cannot lose memberships.
	writeMu sync.Mutex
}

// NewHandler returns the SCIM root handler. It serves paths relative to the
// SCIM root ("/Users", "/Users/{id}", "/Groups", "/ServiceProviderConfig", …);
// the caller mounts it with http.StripPrefix("/scim/v2", h).
func NewHandler(b Backend, opts Options) (http.Handler, error) {
	if b == nil {
		return nil, errors.New("scim: backend is required")
	}
	if opts.Token == "" {
		return nil, errors.New("scim: bearer token is required")
	}
	base := strings.TrimRight(opts.BaseURL, "/")
	if base != "" {
		u, err := url.Parse(base)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("scim: base URL %q must be an absolute URL", opts.BaseURL)
		}
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &handler{
		backend:   b,
		tokenHash: sha256.Sum256([]byte(opts.Token)),
		baseURL:   base,
		log:       log,
		onRefusal: opts.OnRefusal,
		now:       now,
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		h.log.WarnContext(r.Context(), "scim: unauthorized request",
			slog.String("method", r.Method), slog.String("path", r.URL.Path), slog.String("remote", r.RemoteAddr))
		w.Header().Set("WWW-Authenticate", `Bearer realm="SCIM"`)
		h.writeError(w, &httpError{status: http.StatusUnauthorized, detail: "missing or invalid bearer token"})
		return
	}
	segs, err := splitPath(r.URL.EscapedPath())
	if err != nil {
		h.writeError(w, &httpError{status: http.StatusNotFound, detail: "invalid path"})
		return
	}
	h.log.DebugContext(r.Context(), "scim: request", slog.String("method", r.Method), slog.String("path", r.URL.Path))
	h.route(w, r, segs)
}

func (h *handler) authorized(r *http.Request) bool {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	return subtle.ConstantTimeCompare(sum[:], h.tokenHash[:]) == 1
}

func splitPath(p string) ([]string, error) {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil, nil
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		u, err := url.PathUnescape(s)
		if err != nil {
			return nil, err
		}
		segs[i] = u
	}
	return segs, nil
}

const (
	kindUsers  = "Users"
	kindGroups = "Groups"
)

func (h *handler) route(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		h.notFound(w)
		return
	}
	first, n := segs[0], len(segs)
	is := func(name string) bool { return strings.EqualFold(first, name) }
	switch {
	case (is("ServiceProviderConfig") || is("ServiceProviderConfigs")) && n == 1:
		if h.allow(w, r, http.MethodGet) {
			h.writeJSON(w, http.StatusOK, serviceProviderConfig(h.base(r)))
		}
	case is("Schemas") && n <= 2:
		if h.allow(w, r, http.MethodGet) {
			h.serveSchemas(w, r, segs[1:])
		}
	case is("ResourceTypes") && n <= 2:
		if h.allow(w, r, http.MethodGet) {
			h.serveResourceTypes(w, r, segs[1:])
		}
	case is("Bulk") && n == 1, is("Me"):
		h.writeError(w, &httpError{status: http.StatusNotImplemented, detail: "/" + first + " is not supported"})
	case is(kindUsers) || is(kindGroups):
		kind := kindUsers
		if is(kindGroups) {
			kind = kindGroups
		}
		switch {
		case n == 1:
			switch r.Method {
			case http.MethodGet:
				h.serveList(w, r, kind)
			case http.MethodPost:
				h.servePush(w, r, kind, "create", "")
			default:
				h.methodNotAllowed(w, http.MethodGet, http.MethodPost)
			}
		case n == 2 && segs[1] == ".search":
			if h.allow(w, r, http.MethodPost) {
				h.serveSearch(w, r, kind)
			}
		case n == 2:
			id := segs[1]
			switch r.Method {
			case http.MethodGet:
				h.serveGet(w, r, kind, id)
			case http.MethodPut, http.MethodPatch:
				h.servePush(w, r, kind, "update", id)
			case http.MethodDelete:
				h.servePush(w, r, kind, "delete", id)
			default:
				h.methodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete)
			}
		default:
			h.notFound(w)
		}
	default:
		h.notFound(w)
	}
}

func (h *handler) allow(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	h.methodNotAllowed(w, method)
	return false
}

func (h *handler) methodNotAllowed(w http.ResponseWriter, methods ...string) {
	w.Header().Set("Allow", strings.Join(methods, ", "))
	h.writeError(w, &httpError{status: http.StatusMethodNotAllowed, detail: "method not allowed"})
}

func (h *handler) notFound(w http.ResponseWriter) {
	h.writeError(w, &httpError{status: http.StatusNotFound, detail: "unknown endpoint"})
}

// base returns the externally visible SCIM root URL without trailing slash.
func (h *handler) base(r *http.Request) string {
	if h.baseURL != "" {
		return h.baseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := firstHeaderValue(r, "X-Forwarded-Proto"); p == "http" || p == "https" {
		scheme = p
	}
	host := r.Host
	if fh := firstHeaderValue(r, "X-Forwarded-Host"); fh != "" {
		host = fh
	}
	return scheme + "://" + host + mountPrefix(r)
}

func firstHeaderValue(r *http.Request, name string) string {
	v, _, _ := strings.Cut(r.Header.Get(name), ",")
	return strings.TrimSpace(v)
}

// mountPrefix recovers the prefix http.StripPrefix removed by comparing the
// original request URI with the remaining path.
func mountPrefix(r *http.Request) string {
	u, err := url.ParseRequestURI(r.RequestURI)
	if err != nil {
		return ""
	}
	orig, rest := u.EscapedPath(), r.URL.EscapedPath()
	if rest == "" || !strings.HasSuffix(orig, rest) {
		return ""
	}
	return strings.TrimRight(strings.TrimSuffix(orig, rest), "/")
}

func (h *handler) writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		h.log.Error("scim: encoding response", slog.Any("error", err))
		status = http.StatusInternalServerError
		buf.Reset()
		_ = json.NewEncoder(&buf).Encode(errorBody(&httpError{status: status, detail: "internal server error"}))
	}
	w.Header().Set("Content-Type", MediaType)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *handler) writeError(w http.ResponseWriter, e *httpError) {
	h.writeJSON(w, e.status, errorBody(e))
}

// fail writes err, which is an *httpError or a backend error.
func (h *handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	h.writeError(w, h.asHTTPError(r.Context(), err))
}

func (h *handler) asHTTPError(ctx context.Context, err error) *httpError {
	if he := (*httpError)(nil); errors.As(err, &he) {
		return he
	}
	return h.backendError(ctx, err)
}

// backendError maps the Backend's sentinel errors to SCIM errors. Anything
// else is logged and reported as a 500 without details.
func (h *handler) backendError(ctx context.Context, err error) *httpError {
	switch {
	case errors.Is(err, ErrNotFound):
		return &httpError{status: http.StatusNotFound, detail: "resource not found"}
	case errors.Is(err, ErrConflict):
		return &httpError{status: http.StatusConflict, scimType: scimTypeUniqueness, detail: err.Error()}
	case errors.Is(err, ErrInvalid):
		return badRequest(scimTypeInvalidValue, "%s", err.Error())
	}
	h.log.ErrorContext(ctx, "scim: backend error", slog.Any("error", err))
	return &httpError{status: http.StatusInternalServerError, detail: "internal server error"}
}

// readBody decodes a JSON object request body and lower-cases its keys.
func (h *handler) readBody(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || (mt != MediaType && mt != "application/json" && !strings.HasSuffix(mt, "+json")) {
			return nil, &httpError{status: http.StatusUnsupportedMediaType,
				detail: "request body must be application/scim+json or application/json"}
		}
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, &httpError{status: http.StatusRequestEntityTooLarge, detail: "request body exceeds 1 MiB"}
		}
		return nil, badRequest(scimTypeInvalidSyntax, "reading request body failed")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, badRequest(scimTypeInvalidSyntax, "request body is required")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, badRequest(scimTypeInvalidSyntax, "request body is not valid JSON")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, badRequest(scimTypeInvalidSyntax, "request body must be a JSON object")
	}
	return normalizeKeys(m).(map[string]any), nil
}

// ETag handling: meta.version is a weak ETag, also sent as the ETag header
// on single-resource responses.

func etagMatches(header, version string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || strings.TrimPrefix(t, "W/") == strings.TrimPrefix(version, "W/") {
			return true
		}
	}
	return false
}

func checkIfMatch(r *http.Request, version string) error {
	if im := r.Header.Get("If-Match"); im != "" && !etagMatches(im, version) {
		return &httpError{status: http.StatusPreconditionFailed, detail: "resource version does not match If-Match"}
	}
	return nil
}

func (h *handler) writeResource(w http.ResponseWriter, status int, res map[string]any) {
	if meta, ok := res["meta"].(map[string]any); ok {
		if v, ok := meta["version"].(string); ok {
			w.Header().Set("ETag", v)
		}
		if status == http.StatusCreated {
			if loc, ok := meta["location"].(string); ok {
				w.Header().Set("Location", loc)
			}
		}
	}
	h.writeJSON(w, status, res)
}

// Rendering helpers that need the backend.

func (h *handler) userNames(ctx context.Context, groups []Group) map[string]string {
	need := false
	for _, g := range groups {
		if len(g.MemberIDs) > 0 {
			need = true
			break
		}
	}
	if !need {
		return nil
	}
	users, err := h.backend.ListUsers(ctx)
	if err != nil {
		// Member display names are cosmetic; serve the group without them.
		h.log.WarnContext(ctx, "scim: listing users for member display names", slog.Any("error", err))
		return nil
	}
	names := make(map[string]string, len(users))
	for _, u := range users {
		n := u.DisplayName
		if n == "" {
			n = u.UserName
		}
		names[u.ID] = n
	}
	return names
}

func (h *handler) loadAll(ctx context.Context, kind, base string) ([]map[string]any, error) {
	if kind == kindUsers {
		users, err := h.backend.ListUsers(ctx)
		if err != nil {
			return nil, err
		}
		sortByCreated(users, func(u User) (int64, string) { return u.Created.UnixNano(), u.ID })
		out := make([]map[string]any, len(users))
		for i, u := range users {
			out[i] = renderUser(u, base)
		}
		return out, nil
	}
	groups, err := h.backend.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	sortByCreated(groups, func(g Group) (int64, string) { return g.Created.UnixNano(), g.ID })
	names := h.userNames(ctx, groups)
	out := make([]map[string]any, len(groups))
	for i, g := range groups {
		out[i] = renderGroup(g, base, names)
	}
	return out, nil
}

func (h *handler) loadOne(ctx context.Context, kind, id, base string) (map[string]any, error) {
	if kind == kindUsers {
		u, err := h.backend.GetUser(ctx, id)
		if err != nil {
			return nil, err
		}
		return renderUser(u, base), nil
	}
	g, err := h.backend.GetGroup(ctx, id)
	if err != nil {
		return nil, err
	}
	return renderGroup(g, base, h.userNames(ctx, []Group{g})), nil
}

func (h *handler) renderGroupOne(ctx context.Context, g Group, base string) map[string]any {
	return renderGroup(g, base, h.userNames(ctx, []Group{g}))
}

// Endpoint handlers.

func (h *handler) serveList(w http.ResponseWriter, r *http.Request, kind string) {
	q, err := parseListQuery(r.URL.Query())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.list(w, r, kind, q)
}

func (h *handler) serveSearch(w http.ResponseWriter, r *http.Request, kind string) {
	body, err := h.readBody(w, r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	q, err := parseSearchRequest(body)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.list(w, r, kind, q)
}

func (h *handler) list(w http.ResponseWriter, r *http.Request, kind string, q listQuery) {
	all, err := h.loadAll(r.Context(), kind, h.base(r))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, q.apply(all))
}

func (h *handler) serveGet(w http.ResponseWriter, r *http.Request, kind, id string) {
	q, err := parseListQuery(r.URL.Query())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	res, err := h.loadOne(r.Context(), kind, id, h.base(r))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	version := res["meta"].(map[string]any)["version"].(string)
	if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatches(inm, version) {
		w.Header().Set("ETag", version)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.writeResource(w, http.StatusOK, project(res, q.attributes, q.excluded))
}

// servePush serves the requests that write.
func (h *handler) servePush(w http.ResponseWriter, r *http.Request, kind, action, id string) {
	p := &push{Refusal: Refusal{Kind: "group", Action: action, ID: id}}
	if kind == kindUsers {
		p.Kind = "user"
	}
	var err error
	switch r.Method {
	case http.MethodPost:
		err = h.serveCreate(w, r, kind, p)
	case http.MethodPut:
		err = h.serveReplace(w, r, kind, id, p)
	case http.MethodPatch:
		err = h.servePatch(w, r, kind, id, p)
	default:
		err = h.serveDelete(w, r, kind, id)
	}
	if err != nil {
		h.refuse(w, r, p, err)
		return
	}
	h.refusals.forget(p.Kind, p.ID)
}

func (h *handler) serveCreate(w http.ResponseWriter, r *http.Request, kind string, p *push) error {
	body, err := h.readBody(w, r)
	if err != nil {
		return err
	}
	p.read(body)
	ctx, base := r.Context(), h.base(r)
	if kind == kindUsers {
		in, err := decodeUser(body)
		if err != nil {
			return err
		}
		if in.UserName == "" {
			return badRequest(scimTypeInvalidValue, "userName is required")
		}
		u := in.User
		u.ID, u.Groups = "", nil // assigned by the backend / read-only
		if !in.hasActive {
			u.Active = true
		}
		created, err := h.backend.CreateUser(ctx, u)
		if err != nil {
			return err
		}
		h.writeResource(w, http.StatusCreated, renderUser(created, base))
		return nil
	}
	in, err := decodeGroup(body)
	if err != nil {
		return err
	}
	if in.DisplayName == "" {
		return badRequest(scimTypeInvalidValue, "displayName is required")
	}
	g := in.Group
	g.ID = ""
	created, err := h.backend.CreateGroup(ctx, g)
	if err != nil {
		return err
	}
	h.writeResource(w, http.StatusCreated, h.renderGroupOne(ctx, created, base))
	return nil
}

// mutabilityError turns ErrInvalid into a "mutability" error when the
// request tried to change an immutable identifier.
func mutabilityError(err error, changedID bool) error {
	if changedID && errors.Is(err, ErrInvalid) {
		return badRequest(scimTypeMutability, "id and externalId cannot be changed: %s", err.Error())
	}
	return err
}

func (h *handler) serveReplace(w http.ResponseWriter, r *http.Request, kind, id string, p *push) error {
	body, err := h.readBody(w, r)
	if err != nil {
		return err
	}
	p.read(body)
	ctx, base := r.Context(), h.base(r)
	h.writeMu.Lock()
	defer h.writeMu.Unlock()

	if kind == kindUsers {
		cur, err := h.backend.GetUser(ctx, id)
		if err != nil {
			return err
		}
		if err := checkIfMatch(r, userVersion(cur)); err != nil {
			return err
		}
		in, err := decodeUser(body)
		if err != nil {
			return err
		}
		if in.UserName == "" {
			return badRequest(scimTypeInvalidValue, "userName is required")
		}
		u := in.User
		u.Groups = nil
		if !in.hasID {
			u.ID = id
		}
		if !in.hasExternalID {
			u.ExternalID = cur.ExternalID
		}
		if !in.hasActive {
			u.Active = cur.Active
		}
		changed := u.ID != id || u.ExternalID != cur.ExternalID
		updated, err := h.backend.ReplaceUser(ctx, id, u)
		if err != nil {
			return mutabilityError(err, changed)
		}
		h.writeResource(w, http.StatusOK, renderUser(updated, base))
		return nil
	}

	cur, err := h.backend.GetGroup(ctx, id)
	if err != nil {
		return err
	}
	if err := checkIfMatch(r, groupVersion(cur)); err != nil {
		return err
	}
	in, err := decodeGroup(body)
	if err != nil {
		return err
	}
	if in.DisplayName == "" {
		return badRequest(scimTypeInvalidValue, "displayName is required")
	}
	g := in.Group
	if !in.hasID {
		g.ID = id
	}
	if !in.hasExternalID {
		g.ExternalID = cur.ExternalID
	}
	updated, err := h.backend.ReplaceGroup(ctx, id, g)
	if err != nil {
		return mutabilityError(err, g.ID != id)
	}
	h.writeResource(w, http.StatusOK, h.renderGroupOne(ctx, updated, base))
	return nil
}

func (h *handler) servePatch(w http.ResponseWriter, r *http.Request, kind, id string, p *push) error {
	body, err := h.readBody(w, r)
	if err != nil {
		return err
	}
	p.read(body)
	ops, err := decodePatch(body)
	if err != nil {
		return err
	}
	ctx, base := r.Context(), h.base(r)
	h.writeMu.Lock()
	defer h.writeMu.Unlock()

	if kind == kindUsers {
		cur, err := h.backend.GetUser(ctx, id)
		if err != nil {
			return err
		}
		if err := checkIfMatch(r, userVersion(cur)); err != nil {
			return err
		}
		work := userPatchBase(cur)
		if err := applyPatch(work, ops, userSchemaInfo); err != nil {
			return err
		}
		in, err := decodeUser(work)
		if err != nil {
			return err
		}
		if in.UserName == "" {
			return badRequest(scimTypeInvalidValue, "userName is required")
		}
		next := in.User
		next.ID, next.Groups = cur.ID, nil
		if !in.hasExternalID {
			next.ExternalID = cur.ExternalID
		}
		if !in.hasActive {
			next.Active = cur.Active
		}
		if sameUser(next, cur) && !cur.Drifted {
			h.writeResource(w, http.StatusOK, renderUser(cur, base))
			return nil
		}
		updated, err := h.backend.ReplaceUser(ctx, id, next)
		if err != nil {
			return mutabilityError(err, next.ExternalID != cur.ExternalID)
		}
		h.writeResource(w, http.StatusOK, renderUser(updated, base))
		return nil
	}

	cur, err := h.backend.GetGroup(ctx, id)
	if err != nil {
		return err
	}
	if err := checkIfMatch(r, groupVersion(cur)); err != nil {
		return err
	}
	work := groupPatchBase(cur)
	if err := applyPatch(work, ops, groupSchemaInfo); err != nil {
		return err
	}
	in, err := decodeGroup(work)
	if err != nil {
		return err
	}
	if in.DisplayName == "" {
		return badRequest(scimTypeInvalidValue, "displayName is required")
	}
	next := in.Group
	next.ID = cur.ID
	if sameGroup(next, cur) {
		h.writeResource(w, http.StatusOK, h.renderGroupOne(ctx, cur, base))
		return nil
	}
	updated, err := h.backend.ReplaceGroup(ctx, id, next)
	if err != nil {
		return err
	}
	h.writeResource(w, http.StatusOK, h.renderGroupOne(ctx, updated, base))
	return nil
}

func (h *handler) serveDelete(w http.ResponseWriter, r *http.Request, kind, id string) error {
	ctx := r.Context()
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if r.Header.Get("If-Match") != "" {
		res, err := h.loadOne(ctx, kind, id, "")
		if err != nil {
			return err
		}
		if err := checkIfMatch(r, res["meta"].(map[string]any)["version"].(string)); err != nil {
			return err
		}
	}
	var err error
	if kind == kindUsers {
		err = h.backend.DeleteUser(ctx, id)
	} else {
		err = h.backend.DeleteGroup(ctx, id)
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
