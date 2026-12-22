// Package api serves the JSON API described in docs/api.md.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/zekurio/bridgerr/internal/auth"
	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

const (
	maxBody = 1 << 20
	// opTimeout bounds one portal or admin operation. Hooks have their own
	// (much shorter) limits; this only stops a pile-up behind a lock.
	opTimeout = 2 * time.Minute
)

// API holds what the handlers need.
type API struct {
	Config  *config.Config
	Store   *store.Store
	Engine  *engine.Engine
	Conns   *connector.Registry
	Auth    *auth.Auth
	Version string
	Log     *slog.Logger
	// NextSweep tells when the next sweep is due, nil when that is not known.
	NextSweep func() *time.Time
}

type ctxKey int

const userKey ctxKey = 0

// Handler returns the router for /api/v1 (mount it there).
func (a *API) Handler() http.Handler {
	if a.Log == nil {
		a.Log = slog.Default()
	}
	r := chi.NewRouter()
	r.Use(a.guard)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "No such API route.", 0)
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, "bad_request", "Method not allowed.", 0)
	})

	// The only route a stranger may read. The sign-in page needs it.
	r.Get("/hello", a.hello)

	r.Group(func(r chi.Router) {
		r.Use(a.requireUser)
		r.Get("/me", a.me)
		r.Get("/services", a.services)
		r.Get("/services/{id}/history", a.history)
		r.Post("/services/{id}/activate", a.activate)
		r.Post("/services/{id}/sync", a.sync)
		r.Post("/services/{id}/actions/{action}", a.action)
		r.Post("/services/{id}/delete", a.deleteAccount)
		// Reading them empties the queue, so a link must not be able to.
		r.Post("/pending-secrets", a.pendingSecrets)
		r.Post("/pending-secrets/confirm", a.confirmSecrets)

		r.Route("/admin", func(r chi.Router) {
			r.Use(a.requireAdmin)
			r.Get("/overview", a.adminOverview)
			r.Get("/users", a.adminUsers)
			r.Get("/users/{sub}", a.adminUser)
			r.Post("/users/{sub}/reconcile", a.adminReconcileUser)
			r.Get("/links", a.adminLinks)
			r.Get("/links/{sub}/{service}/candidate", a.adminCandidate)
			r.Post("/links/{sub}/{service}/{op}", a.adminLinkOp)
			r.Get("/services", a.adminServices)
			r.Get("/connections", a.adminConnections)
			r.Post("/connections/{name}/check", a.adminCheckConnection)
			r.Get("/audit", a.adminAudit)
		})
	})
	return r
}

// ---------------------------------------------------------------------------
// plumbing
// ---------------------------------------------------------------------------

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	AuditID int64  `json:"audit_id,omitempty"`
}

type errorBody struct {
	Error   errorDetail  `json:"error"`
	Service *ServiceView `json:"service,omitempty"`
	// Link is a pointer to a pointer so that "link": null can be sent.
	Link *linkOrNull `json:"link,omitempty"`
}

type linkOrNull struct{ link *AdminLink }

func (l linkOrNull) MarshalJSON() ([]byte, error) { return json.Marshal(l.link) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string, auditID int64) {
	writeJSON(w, status, errorBody{Error: errorDetail{Code: code, Message: message, AuditID: auditID}})
}

// statusOf maps engine error codes to HTTP statuses.
func statusOf(code string) int {
	switch code {
	case "bad_request", engine.CodeInvalidInput:
		return http.StatusBadRequest
	case engine.CodeForbidden:
		return http.StatusForbidden
	case engine.CodeNotFound:
		return http.StatusNotFound
	case engine.CodeConflict:
		return http.StatusConflict
	case engine.CodeHookFailed:
		return http.StatusUnprocessableEntity
	}
	return http.StatusInternalServerError
}

// guard applies the rules every API request shares.
func (a *API) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if why := a.Auth.CrossSite(r); why != "" {
				writeError(w, http.StatusForbidden, "forbidden", why, 0)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r)
	})
}

func (a *API) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := a.Auth.User(r)
		if u == nil {
			writeError(w, http.StatusUnauthorized, "unauthenticated", "Please sign in.", 0)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

func (a *API) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.Config.IsAdmin(currentUser(r).Groups) {
			writeError(w, http.StatusForbidden, "forbidden", "This area is for administrators.", 0)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func currentUser(r *http.Request) *store.User {
	u, _ := r.Context().Value(userKey).(*store.User)
	return u
}

// param returns a decoded path parameter. chi routes on the raw path when
// the URL has one, in which case parameters are still percent-encoded.
func param(r *http.Request, name string) string {
	v := chi.URLParam(r, name)
	if r.URL.RawPath != "" {
		if d, err := url.PathUnescape(v); err == nil {
			return d
		}
	}
	return v
}

// readJSON decodes an optional JSON body into v. An empty body is fine.
func readJSON(r *http.Request, v any) error {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return errors.New("The request body is too large or unreadable.")
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("The request body is not valid JSON for this endpoint.")
	}
	return nil
}

// opContext detaches an operation from the request: once a hook has started
// changing an app, a closed browser tab must not abort it half way.
func opContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), opTimeout)
}

func (a *API) internal(w http.ResponseWriter, err error) {
	a.Log.Error("api: internal error", "error", err)
	writeError(w, http.StatusInternalServerError, "internal", "Something went wrong.", 0)
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func timePtr(t *time.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	return strPtr(fmtTime(*t))
}

func fmtTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// ---------------------------------------------------------------------------
// portal views
// ---------------------------------------------------------------------------

// Can says what the current user may do with a service right now.
type Can struct {
	Activate bool `json:"activate"`
	Sync     bool `json:"sync"`
	Delete   bool `json:"delete"`
}

// ServiceView is a service card.
type ServiceView struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Icon        *string `json:"icon"`
	URL         *string `json:"url"`
	Provision   string  `json:"provision"`
	Status      string  `json:"status"`
	// Available is false when the adapter did not load.
	Available     bool             `json:"available"`
	HasAccess     bool             `json:"has_access"`
	ExternalID    *string          `json:"external_id"`
	Info          []store.InfoItem `json:"info"`
	LastSyncedAt  *string          `json:"last_synced_at"`
	StatusMessage *string          `json:"status_message"`
	// DeleteAt is when the account is due to be deleted because access ended.
	DeleteAt   *string     `json:"delete_at"`
	NeedsAdmin bool        `json:"needs_admin"`
	Can        Can         `json:"can"`
	Actions    []actionDef `json:"actions"`
}

type actionDef = sandbox.ActionDef

// actionDefs lists a service's custom actions for JSON (never null).
func actionDefs(svc *engine.Service) []actionDef {
	out := []actionDef{}
	if svc.Adapter == nil {
		return out
	}
	for _, d := range svc.Adapter.Actions {
		if d.Inputs == nil {
			d.Inputs = []sandbox.InputField{}
		}
		out = append(out, d)
	}
	return out
}

func serviceName(svc *engine.Service) string {
	if svc.Cfg.Name != "" {
		return svc.Cfg.Name
	}
	return svc.Cfg.ID
}

// needsAdmin reports whether something is wrong with the account that its
// owner cannot put right by trying again: nothing would run, or the same
// input would get the same answer.
func needsAdmin(svc *engine.Service, link *store.Link, hasAccess bool) bool {
	switch {
	case link == nil:
		return false
	case link.Held, link.UserError != "", link.Status == store.StatusOutOfSync:
		return true
	case link.Status == store.StatusError:
		return svc.Adapter == nil || !hasAccess || link.ErrorKind == engine.ErrKindUnfinished ||
			link.ErrorKind == engine.ErrKindMissing || link.ErrorKind == engine.ErrKindRevoke || link.ErrorKind == engine.ErrKindDelete
	case link.Status == store.StatusSuspended:
		return hasAccess && !svc.Adapter.Has(sandbox.HookResume)
	}
	return false
}

// statusMessage explains a link's state to its owner. Of the adapter's errors
// only a UserError is written for them. All other error text stays in the
// admin panel: it may quote SQL or internal host names.
func statusMessage(svc *engine.Service, link *store.Link, hasAccess bool) string {
	if link == nil {
		return ""
	}
	if link.Held {
		// Also when suspending it again failed: that is for the admin to see.
		if link.Linked() {
			return "Suspended by an administrator."
		}
		return "An administrator put this on hold. Ask them to lift the hold before you set up an account."
	}
	const accessEnded = "Your access ended, but the account could not be closed yet."
	if link.UserError != "" {
		if link.ErrorKind == engine.ErrKindRevoke || link.ErrorKind == engine.ErrKindDelete {
			return accessEnded + " " + link.UserError // the script does not say why it ran
		}
		return link.UserError
	}

	var what string
	next := "Try again, and ask an administrator if it keeps failing."
	switch link.Status {
	case store.StatusError:
		switch link.ErrorKind {
		case engine.ErrKindRegister:
			what = "Creating your account did not work."
		case engine.ErrKindUnfinished:
			what = "Creating your account did not finish, so the app may already have one."
		case engine.ErrKindRevoke, engine.ErrKindDelete:
			what = accessEnded
		case engine.ErrKindMissing:
			what = "The account could not be found in the app any more."
		default:
			what = "The app did not accept your current profile."
		}
	case store.StatusOutOfSync:
		return "Your profile changed, but this app cannot be updated automatically. An administrator needs to apply the change."
	case store.StatusSuspended:
		switch {
		case !hasAccess && svc.Cfg.OnRevoke == config.OnRevokeDelete:
			// It is deleted later, see ServiceView.DeleteAt.
			return "You no longer have access, so this account is suspended."
		case !hasAccess:
			return "You no longer have access, so this account is suspended. Nothing in it was deleted."
		case link.ErrorKind == engine.ErrKindResume:
			what = "Your access is back, but turning the account on again did not work."
			next = "Use Check now, and ask an administrator if it keeps failing."
		default:
			what, next = "Suspended.", "Use Check now to turn the account on again."
		}
	default:
		return ""
	}
	if needsAdmin(svc, link, hasAccess) {
		next = "An administrator needs to look at this."
	}
	return what + " " + next
}

func (a *API) serviceView(u *store.User, svc *engine.Service, link *store.Link) ServiceView {
	hasAccess := engine.Eligible(u, svc)
	loaded := svc.Adapter != nil
	v := ServiceView{
		ID:          svc.Cfg.ID,
		Name:        serviceName(svc),
		Description: strPtr(svc.Cfg.Description),
		Icon:        strPtr(svc.Cfg.Icon),
		URL:         strPtr(svc.Cfg.URL),
		Provision:   svc.Cfg.Provision,
		Status:      store.StatusUnlinked,
		Available:   loaded,
		HasAccess:   hasAccess,
		Info:        []store.InfoItem{},
		Actions:     []actionDef{},
	}
	if link != nil {
		v.Status = link.Status
		v.LastSyncedAt = timePtr(link.LastSyncedAt)
		if link.Linked() {
			v.ExternalID = strPtr(link.ExternalID)
			if link.Info != nil {
				v.Info = link.Info
			}
		}
	}
	v.StatusMessage = strPtr(statusMessage(svc, link, hasAccess))
	if !hasAccess {
		v.DeleteAt = timePtr(engine.DeleteAt(svc, link))
	}
	v.NeedsAdmin = needsAdmin(svc, link, hasAccess)
	v.Can = Can{
		Activate: loaded && hasAccess && (link == nil || !link.Linked() && !link.Held && link.ErrorKind != engine.ErrKindUnfinished),
		Sync:     loaded && link.Linked(),
		Delete:   loaded && link.Linked() && !link.Held && svc.Adapter.Has(sandbox.HookDelete),
	}
	if loaded && hasAccess && engine.ActionsAllowed(link) {
		v.Actions = actionDefs(svc)
	}
	return v
}

// visible reports whether a service belongs on the user's portal: they may
// use it, or they still hold an account there.
func visible(u *store.User, svc *engine.Service, link *store.Link) bool {
	return engine.Eligible(u, svc) || link.Linked()
}

// ---------------------------------------------------------------------------
// portal handlers
// ---------------------------------------------------------------------------

func (a *API) idpName() string {
	if a.Config.OIDC.Name != "" {
		return a.Config.OIDC.Name
	}
	return "your identity provider"
}

// hello answers before there is a session. Anyone who can reach bridgerr can
// read it, so it holds nothing but the name on the sign-in button.
func (a *API) hello(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"idp_name": a.idpName()})
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	groups := u.Groups
	if groups == nil {
		groups = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"sub": u.Sub, "username": u.Username, "email": u.Email, "name": u.Name, "groups": groups,
		},
		"is_admin": a.Config.IsAdmin(u.Groups),
		"version":  a.Version,
		"idp_name": a.idpName(),
	})
}

func (a *API) services(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	links, err := a.Store.ListLinks(r.Context(), store.LinkFilter{UserSub: u.Sub})
	if err != nil {
		a.internal(w, err)
		return
	}
	byService := make(map[string]*store.Link, len(links))
	for _, l := range links {
		byService[l.ServiceID] = l
	}
	out := []ServiceView{}
	for _, svc := range a.Engine.Services() {
		link := byService[svc.Cfg.ID]
		if visible(u, svc, link) {
			out = append(out, a.serviceView(u, svc, link))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": out})
}

// historyBy names the cause of an event for its subject. It says what kind of
// cause it was, never who.
var historyBy = map[string]string{
	engine.ActorUser:   "you",
	engine.ActorAdmin:  "admin",
	engine.ActorSCIM:   "identity",
	engine.CauseSignIn: "sign_in",
	engine.ActorSystem: "system",
}

const (
	defaultHistory = 20
	maxHistory     = 100
)

func (a *API) history(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	id := param(r, "id")
	limit := defaultHistory
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be a positive number.", 0)
			return
		}
		limit = min(n, maxHistory)
	}
	link, err := a.Engine.Link(r.Context(), u.Sub, id)
	if err != nil {
		a.internal(w, err)
		return
	}
	// The same rule as the service list: a service that is not on the user's
	// portal does not exist for them, and neither does its past.
	if svc := a.Engine.Service(id); svc == nil || !visible(u, svc, link) {
		writeError(w, http.StatusNotFound, "not_found", "Unknown service.", 0)
		return
	}
	events, err := a.Store.AccountHistory(r.Context(), u.Sub, id, limit)
	if err != nil {
		a.internal(w, err)
		return
	}
	type entry struct {
		TS      string `json:"ts"`
		Event   string `json:"event"`
		Outcome string `json:"outcome"`
		By      string `json:"by"`
	}
	out := make([]entry, 0, len(events))
	for _, e := range events {
		by, ok := historyBy[e.Cause]
		if !ok {
			by = "system"
		}
		out = append(out, entry{TS: fmtTime(e.TS), Event: e.Event, Outcome: e.Outcome, By: by})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

// freshView rebuilds the card of one service from current storage.
func (a *API) freshView(ctx context.Context, sub, serviceID string) *ServiceView {
	svc := a.Engine.Service(serviceID)
	if svc == nil {
		return nil
	}
	u, err := a.Store.GetUser(ctx, sub)
	if err != nil {
		return nil
	}
	link, err := a.Engine.Link(ctx, sub, serviceID)
	if err != nil {
		return nil
	}
	v := a.serviceView(u, svc, link)
	return &v
}

// portalOp runs one operation of the signed-in user on their own account.
func (a *API) portalOp(w http.ResponseWriter, r *http.Request, run func(ctx context.Context, actor engine.Actor, sub, service string) (*engine.Result, error)) {
	u := currentUser(r)
	id := param(r, "id")
	svc := a.Engine.Service(id)
	if svc == nil {
		writeError(w, http.StatusNotFound, "not_found", "Unknown service.", 0)
		return
	}
	// A service the user neither may use nor holds an account on does not
	// exist as far as they are concerned.
	if link, err := a.Engine.Link(r.Context(), u.Sub, id); err != nil {
		a.internal(w, err)
		return
	} else if !visible(u, svc, link) {
		writeError(w, http.StatusNotFound, "not_found", "Unknown service.", 0)
		return
	}
	ctx, cancel := opContext(r)
	defer cancel()
	res, err := run(ctx, engine.Actor{Type: engine.ActorUser, ID: u.Username}, u.Sub, id)
	view := a.freshView(ctx, u.Sub, id)
	if err != nil {
		var oe *engine.OpError
		if !errors.As(err, &oe) {
			a.internal(w, err)
			return
		}
		body := errorBody{Error: errorDetail{Code: oe.Code, Message: oe.Message, AuditID: oe.AuditID}}
		status := statusOf(oe.Code)
		if status == http.StatusUnprocessableEntity || status == http.StatusConflict {
			body.Service = view
		}
		writeJSON(w, status, body)
		return
	}
	if view == nil {
		a.internal(w, errors.New("service view unavailable after operation"))
		return
	}
	secrets := []engine.Secret{}
	var message, secretsID *string
	if res != nil {
		if len(res.Secrets) > 0 {
			secrets, secretsID = res.Secrets, strPtr(res.SecretsID)
			a.Engine.SecretsShown(u.Sub, res.SecretsID)
		}
		message = strPtr(res.Message)
	}
	writeJSON(w, http.StatusOK, map[string]any{"service": view, "message": message, "secrets": secrets, "secrets_id": secretsID})
}

func (a *API) activate(w http.ResponseWriter, r *http.Request) {
	a.portalOp(w, r, a.Engine.Activate)
}

func (a *API) sync(w http.ResponseWriter, r *http.Request) {
	a.portalOp(w, r, func(ctx context.Context, actor engine.Actor, sub, service string) (*engine.Result, error) {
		return a.Engine.Sync(ctx, actor, sub, service, true)
	})
}

func (a *API) deleteAccount(w http.ResponseWriter, r *http.Request) {
	a.portalOp(w, r, a.Engine.Delete)
}

func (a *API) action(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Input map[string]any `json:"input"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error(), 0)
		return
	}
	action := param(r, "action")
	a.portalOp(w, r, func(ctx context.Context, actor engine.Actor, sub, service string) (*engine.Result, error) {
		return a.Engine.RunAction(ctx, actor, sub, service, action, body.Input)
	})
}

func (a *API) pendingSecrets(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	type item struct {
		ServiceID   string          `json:"service_id"`
		ServiceName string          `json:"service_name"`
		Secrets     []engine.Secret `json:"secrets"`
		SecretsID   string          `json:"secrets_id"`
	}
	items := []item{}
	for _, p := range a.Engine.PendingSecrets(u.Sub) {
		name := p.ServiceID
		if svc := a.Engine.Service(p.ServiceID); svc != nil {
			name = serviceName(svc)
		}
		items = append(items, item{ServiceID: p.ServiceID, ServiceName: name, Secrets: p.Secrets, SecretsID: p.ID})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// confirmSecrets forgets secrets once their owner says that they have them.
func (a *API) confirmSecrets(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error(), 0)
		return
	}
	a.Engine.ConfirmSecrets(currentUser(r).Sub, body.IDs)
	w.WriteHeader(http.StatusNoContent)
}
