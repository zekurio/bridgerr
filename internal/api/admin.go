package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zekurio/bridgerr/internal/directory"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/store"
)

// AdminLink is a link as the admin panel shows it.
type AdminLink struct {
	UserSub        string             `json:"user_sub"`
	Username       string             `json:"username"`
	Email          string             `json:"email"`
	UserActive     bool               `json:"user_active"`
	ServiceID      string             `json:"service_id"`
	ServiceName    string             `json:"service_name"`
	Status         string             `json:"status"`
	Held           bool               `json:"held"`
	HasAccess      bool               `json:"has_access"`
	ExternalID     string             `json:"external_id"`
	Info           []store.InfoItem   `json:"info"`
	State          map[string]any     `json:"state"`
	LastOptions    json.RawMessage    `json:"last_options"`
	DesiredOptions json.RawMessage    `json:"desired_options"`
	OptionsDiff    []engine.DiffEntry `json:"options_diff"`
	LastSyncedAt   *string            `json:"last_synced_at"`
	LastError      string             `json:"last_error"`
	CreatedAt      string             `json:"created_at"`
	UpdatedAt      string             `json:"updated_at"`
}

// AdminUser is a user with their links.
type AdminUser struct {
	Sub              string      `json:"sub"`
	Username         string      `json:"username"`
	Email            string      `json:"email"`
	Name             string      `json:"name"`
	Groups           []string    `json:"groups"`
	Active           bool        `json:"active"`
	Deleted          bool        `json:"deleted"`
	Source           string      `json:"source"`
	LastLoginAt      *string     `json:"last_login_at"`
	CreatedAt        string      `json:"created_at"`
	UpdatedAt        string      `json:"updated_at"`
	Links            []AdminLink `json:"links"`
	EligibleServices []string    `json:"eligible_services"`
}

var jsonNull = json.RawMessage("null")

func rawOrNull(r json.RawMessage) json.RawMessage {
	if len(r) == 0 {
		return jsonNull
	}
	return r
}

func (a *API) adminLink(u *store.User, l *store.Link) AdminLink {
	v := AdminLink{
		UserSub:        l.UserSub,
		ServiceID:      l.ServiceID,
		ServiceName:    l.ServiceID,
		Status:         l.Status,
		Held:           l.Held,
		ExternalID:     l.ExternalID,
		Info:           l.Info,
		State:          l.State,
		LastOptions:    rawOrNull(l.LastOptions),
		DesiredOptions: rawOrNull(l.DesiredOptions),
		OptionsDiff:    []engine.DiffEntry{},
		LastSyncedAt:   timePtr(l.LastSyncedAt),
		LastError:      l.LastError,
		CreatedAt:      fmtTime(l.CreatedAt),
		UpdatedAt:      fmtTime(l.UpdatedAt),
	}
	if v.Info == nil {
		v.Info = []store.InfoItem{}
	}
	if v.State == nil {
		v.State = map[string]any{}
	}
	if u != nil {
		v.Username, v.Email, v.UserActive = u.Username, u.Email, u.Usable()
	}
	if svc := a.Engine.Service(l.ServiceID); svc != nil {
		v.ServiceName = serviceName(svc)
		v.HasAccess = u != nil && engine.Eligible(u, svc)
	} else {
		v.ServiceName = l.ServiceID + " (no longer configured)"
	}
	if len(l.DesiredOptions) > 0 {
		if d := engine.DiffOptions(l.LastOptions, l.DesiredOptions); d != nil {
			v.OptionsDiff = d
		}
	}
	return v
}

func (a *API) adminUserView(u *store.User, links []*store.Link) AdminUser {
	v := AdminUser{
		Sub: u.Sub, Username: u.Username, Email: u.Email, Name: u.Name,
		Groups: u.Groups, Active: u.Active, Deleted: u.Deleted(), Source: u.Source,
		LastLoginAt: timePtr(u.LastLoginAt), CreatedAt: fmtTime(u.CreatedAt), UpdatedAt: fmtTime(u.UpdatedAt),
		Links: []AdminLink{}, EligibleServices: []string{},
	}
	if v.Groups == nil {
		v.Groups = []string{}
	}
	if v.Source != store.SourceSCIM {
		v.Source = store.SourceOIDC
	}
	for _, l := range links {
		v.Links = append(v.Links, a.adminLink(u, l))
	}
	for _, svc := range a.Engine.Services() {
		if engine.Eligible(u, svc) {
			v.EligibleServices = append(v.EligibleServices, svc.Cfg.ID)
		}
	}
	return v
}

func adminActor(r *http.Request) engine.Actor {
	return engine.Actor{Type: engine.ActorAdmin, ID: currentUser(r).Username}
}

func containsFold(q string, fields ...string) bool {
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// overview
// ---------------------------------------------------------------------------

func (a *API) adminOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	total, active, err := a.Store.CountUsers(ctx)
	if err != nil {
		a.internal(w, err)
		return
	}
	counts, err := a.Store.CountLinks(ctx, "")
	if err != nil {
		a.internal(w, err)
		return
	}
	counts[store.StatusUnlinked] = 0
	var lastPush *string
	if v, err := a.Store.GetMeta(ctx, directory.MetaLastPush); err == nil {
		lastPush = strPtr(v)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users":             map[string]int{"total": total, "active": active},
		"links":             counts,
		"attention":         counts[store.StatusOutOfSync] + counts[store.StatusError],
		"services":          len(a.Engine.Services()),
		"scim_enabled":      a.Config.SCIM.Enabled,
		"last_scim_push_at": lastPush,
	})
}

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

func (a *API) adminUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	filter := r.URL.Query().Get("filter")
	switch filter {
	case "", "attention", "inactive":
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "Unknown filter.", 0)
		return
	}
	users, err := a.Store.ListUsers(ctx, true)
	if err != nil {
		a.internal(w, err)
		return
	}
	links, err := a.Store.ListLinks(ctx, store.LinkFilter{})
	if err != nil {
		a.internal(w, err)
		return
	}
	bySub := map[string][]*store.Link{}
	for _, l := range links {
		bySub[l.UserSub] = append(bySub[l.UserSub], l)
	}
	sort.SliceStable(users, func(i, j int) bool {
		return strings.ToLower(users[i].Username) < strings.ToLower(users[j].Username)
	})
	out := []AdminUser{}
	for _, u := range users {
		if q != "" && !containsFold(q, u.Username, u.Email, u.Name, u.Sub) {
			continue
		}
		switch filter {
		case "inactive":
			if u.Usable() {
				continue
			}
		case "attention":
			found := false
			for _, l := range bySub[u.Sub] {
				if l.Status == store.StatusOutOfSync || l.Status == store.StatusError {
					found = true
				}
			}
			if !found {
				continue
			}
		}
		out = append(out, a.adminUserView(u, bySub[u.Sub]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (a *API) loadAdminUser(ctx context.Context, sub string) (*AdminUser, error) {
	u, err := a.Store.GetUser(ctx, sub)
	if err != nil {
		return nil, err
	}
	links, err := a.Store.ListLinks(ctx, store.LinkFilter{UserSub: sub})
	if err != nil {
		return nil, err
	}
	v := a.adminUserView(u, links)
	return &v, nil
}

func (a *API) writeAdminUser(w http.ResponseWriter, ctx context.Context, sub, goneMessage string) {
	v, err := a.loadAdminUser(ctx, sub)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", goneMessage, 0)
		return
	}
	if err != nil {
		a.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) adminUser(w http.ResponseWriter, r *http.Request) {
	a.writeAdminUser(w, r.Context(), param(r, "sub"), "Unknown user.")
}

func (a *API) adminReconcileUser(w http.ResponseWriter, r *http.Request) {
	sub := param(r, "sub")
	ctx, cancel := opContext(r)
	defer cancel()
	err := a.Engine.ReconcileUser(ctx, adminActor(r), sub, engine.Mode{Force: true})
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Unknown user.", 0)
		return
	}
	if err != nil {
		a.internal(w, err)
		return
	}
	a.writeAdminUser(w, ctx, sub, "The user was removed at the identity provider and held no more accounts, so the record is gone.")
}

// ---------------------------------------------------------------------------
// links
// ---------------------------------------------------------------------------

func (a *API) adminLinks(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	query := r.URL.Query()
	f := store.LinkFilter{ServiceID: query.Get("service")}
	if s := query.Get("status"); s != "" {
		for _, st := range strings.Split(s, ",") {
			st = strings.TrimSpace(st)
			valid := false
			for _, known := range store.Statuses {
				valid = valid || known == st
			}
			if !valid {
				writeError(w, http.StatusBadRequest, "bad_request", "Unknown status "+strconv.Quote(st)+".", 0)
				return
			}
			f.Statuses = append(f.Statuses, st)
		}
	}
	q := strings.ToLower(strings.TrimSpace(query.Get("q")))
	links, err := a.Store.ListLinks(ctx, f)
	if err != nil {
		a.internal(w, err)
		return
	}
	users := map[string]*store.User{}
	out := []AdminLink{}
	for _, l := range links {
		u, seen := users[l.UserSub]
		if !seen {
			u, _ = a.Store.GetUser(ctx, l.UserSub)
			users[l.UserSub] = u
		}
		v := a.adminLink(u, l)
		if q != "" && !containsFold(q, v.Username, v.Email, v.ExternalID) {
			continue
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"links": out})
}

// freshAdminLink reads the link as it is now; nil when it is gone.
func (a *API) freshAdminLink(ctx context.Context, sub, service string) *AdminLink {
	l, err := a.Store.GetLink(ctx, sub, service)
	if err != nil {
		return nil
	}
	u, _ := a.Store.GetUser(ctx, sub)
	v := a.adminLink(u, l)
	return &v
}

func (a *API) adminLinkOp(w http.ResponseWriter, r *http.Request) {
	sub, service, op := param(r, "sub"), param(r, "service"), param(r, "op")
	actor := adminActor(r)
	ctx, cancel := opContext(r)
	defer cancel()

	var run func() (*engine.Result, error)
	switch op {
	case "retry":
		// Sync forces the failed step again and, when the adapter can tell,
		// checks that the app account still exists.
		run = func() (*engine.Result, error) { return a.Engine.Sync(ctx, actor, sub, service, false) }
	case "resolve":
		run = func() (*engine.Result, error) { return a.Engine.Resolve(ctx, actor, sub, service) }
	case "suspend":
		run = func() (*engine.Result, error) { return a.Engine.Suspend(ctx, actor, sub, service) }
	case "resume":
		run = func() (*engine.Result, error) { return a.Engine.Resume(ctx, actor, sub, service) }
	case "delete":
		run = func() (*engine.Result, error) { return a.Engine.Delete(ctx, actor, sub, service) }
	case "unlink":
		run = func() (*engine.Result, error) {
			if a.Engine.Service(service) == nil {
				return a.unlinkOrphan(ctx, actor, sub, service)
			}
			return a.Engine.Unlink(ctx, actor, sub, service)
		}
	case "adopt":
		var body struct {
			ExternalID string         `json:"external_id"`
			State      map[string]any `json:"state"`
		}
		if err := readJSON(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error(), 0)
			return
		}
		if strings.TrimSpace(body.ExternalID) == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "external_id is required.", 0)
			return
		}
		run = func() (*engine.Result, error) {
			return a.Engine.Adopt(ctx, actor, sub, service, body.ExternalID, body.State)
		}
	default:
		writeError(w, http.StatusNotFound, "not_found", "Unknown link operation.", 0)
		return
	}

	res, err := run()
	link := a.freshAdminLink(ctx, sub, service)
	if err != nil {
		var oe *engine.OpError
		if !errors.As(err, &oe) {
			a.internal(w, err)
			return
		}
		// Admins get the real reason, not the end-user wording.
		msg := oe.Message
		if oe.Detail != "" && oe.Code != engine.CodeInternal {
			msg = oe.Detail
		}
		body := errorBody{Error: errorDetail{Code: oe.Code, Message: msg, AuditID: oe.AuditID}}
		status := statusOf(oe.Code)
		if status == http.StatusUnprocessableEntity || status == http.StatusConflict {
			body.Link = &linkOrNull{link}
		}
		writeJSON(w, status, body)
		return
	}
	var message *string
	if res != nil {
		message = strPtr(res.Message)
	}
	writeJSON(w, http.StatusOK, map[string]any{"link": link, "message": message})
}

// unlinkOrphan forgets a link whose service is no longer in the config.
func (a *API) unlinkOrphan(ctx context.Context, actor engine.Actor, sub, service string) (*engine.Result, error) {
	l, err := a.Store.GetLink(ctx, sub, service)
	if errors.Is(err, store.ErrNotFound) {
		return nil, &engine.OpError{Code: engine.CodeNotFound, Message: "There is no link to remove."}
	}
	if err != nil {
		return nil, err
	}
	if err := a.Store.DeleteLink(ctx, sub, service); err != nil {
		return nil, err
	}
	a.Engine.Audit(ctx, actor, sub, service, "unlink", "ok",
		"link to a service that is no longer configured removed (account "+l.ExternalID+" left as is)", 0, nil)
	return &engine.Result{Changed: true}, nil
}

// ---------------------------------------------------------------------------
// services and connections
// ---------------------------------------------------------------------------

func (a *API) adminServices(w http.ResponseWriter, r *http.Request) {
	type view struct {
		ID           string         `json:"id"`
		Name         string         `json:"name"`
		Description  *string        `json:"description"`
		Icon         *string        `json:"icon"`
		URL          *string        `json:"url"`
		Script       string         `json:"script"`
		Provision    string         `json:"provision"`
		OnRevoke     string         `json:"on_revoke"`
		AccessGroups []string       `json:"access_groups"`
		Connections  []string       `json:"connections"`
		Hooks        []string       `json:"hooks"`
		Actions      []actionDef    `json:"actions"`
		LoadError    *string        `json:"load_error"`
		Counts       map[string]int `json:"counts"`
	}
	out := []view{}
	for _, svc := range a.Engine.Services() {
		counts, err := a.Store.CountLinks(r.Context(), svc.Cfg.ID)
		if err != nil {
			a.internal(w, err)
			return
		}
		v := view{
			ID: svc.Cfg.ID, Name: serviceName(svc),
			Description: strPtr(svc.Cfg.Description), Icon: strPtr(svc.Cfg.Icon), URL: strPtr(svc.Cfg.URL),
			Script: svc.Cfg.ScriptPath, Provision: svc.Cfg.Provision, OnRevoke: svc.Cfg.OnRevoke,
			AccessGroups: append([]string{}, svc.Cfg.Access.Groups...),
			Connections:  []string{}, Hooks: []string{}, Actions: actionDefs(svc), Counts: counts,
		}
		for name := range svc.Conns {
			v.Connections = append(v.Connections, name)
		}
		sort.Strings(v.Connections)
		if svc.Adapter != nil {
			v.Hooks = append(v.Hooks, svc.Adapter.Hooks...)
		}
		if svc.LoadErr != nil {
			v.LoadError = strPtr(svc.LoadErr.Error())
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": out})
}

func (a *API) adminConnections(w http.ResponseWriter, r *http.Request) {
	type view struct {
		Name     string   `json:"name"`
		Type     string   `json:"type"`
		Target   string   `json:"target"`
		Services []string `json:"services"`
	}
	out := []view{}
	for _, name := range a.Conns.Names() {
		c, ok := a.Conns.Get(name)
		if !ok {
			continue
		}
		services := a.Config.ServicesUsing(name)
		if services == nil {
			services = []string{}
		}
		out = append(out, view{Name: name, Type: c.Type(), Target: c.Target(), Services: services})
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": out})
}

func (a *API) adminCheckConnection(w http.ResponseWriter, r *http.Request) {
	name := param(r, "name")
	c, ok := a.Conns.Get(name)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "Unknown connection.", 0)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	err := c.Check(ctx)
	latency := time.Since(start).Milliseconds()
	var msg *string
	outcome := "ok"
	if err != nil {
		outcome = "error"
		msg = strPtr(err.Error())
	}
	detail := "connection " + name
	if err != nil {
		detail += ": " + err.Error()
	}
	a.Engine.Audit(r.Context(), adminActor(r), "", "", "connection.check", outcome, detail, time.Since(start), nil)
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "ok": err == nil, "latency_ms": latency, "error": msg})
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

func (a *API) adminAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AuditFilter{
		Limit:     50,
		ServiceID: q.Get("service"),
		UserSub:   q.Get("user"),
		Event:     q.Get("event"),
		Outcome:   q.Get("outcome"),
		ActorType: q.Get("actor_type"),
	}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be a positive number.", 0)
			return
		}
		f.Limit = min(n, 200)
	}
	if s := q.Get("before"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "bad_request", "before must be an audit id.", 0)
			return
		}
		f.Before = n
	}
	entries, err := a.Store.ListAudit(r.Context(), f)
	if err != nil {
		a.internal(w, err)
		return
	}
	type entry struct {
		ID         int64           `json:"id"`
		TS         string          `json:"ts"`
		ActorType  string          `json:"actor_type"`
		Actor      string          `json:"actor"`
		UserSub    string          `json:"user_sub"`
		Username   string          `json:"username"`
		ServiceID  string          `json:"service_id"`
		Event      string          `json:"event"`
		Outcome    string          `json:"outcome"`
		DurationMS int64           `json:"duration_ms"`
		Message    string          `json:"message"`
		Logs       []store.LogLine `json:"logs"`
	}
	out := make([]entry, 0, len(entries))
	for _, e := range entries {
		logs := e.Logs
		if logs == nil {
			logs = []store.LogLine{}
		}
		out = append(out, entry{
			ID: e.ID, TS: fmtTime(e.TS), ActorType: e.ActorType, Actor: e.Actor,
			UserSub: e.UserSub, Username: e.Username, ServiceID: e.ServiceID, Event: e.Event,
			Outcome: e.Outcome, DurationMS: e.DurationMS, Message: e.Message, Logs: logs,
		})
	}
	var next *int64
	if len(entries) == f.Limit && len(entries) > 0 {
		id := entries[len(entries)-1].ID
		next = &id
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out, "next_before": next})
}
