// Package auth signs users in with OpenID Connect (Authorization Code flow
// with PKCE) and keeps their browser sessions.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/store"
)

const (
	// SessionCookie holds the opaque session token.
	SessionCookie = "bridgerr_session"
	loginCookie   = "bridgerr_login"
	loginTTL      = 10 * time.Minute
	// reconcileWait bounds how long the login redirect waits for the
	// user's reconciliation; it continues in the background afterwards.
	reconcileWait = 8 * time.Second
	maxPending    = 10000
)

// CSRFHeader must be present on state-changing requests. Browsers do not
// let other origins send custom headers without a CORS preflight, which
// bridgerr never grants.
const (
	CSRFHeader = "X-Requested-With"
	CSRFValue  = "bridgerr"
)

type pendingLogin struct {
	nonce    string
	verifier string
	returnTo string
	expires  time.Time
}

// Auth implements the /auth routes and session lookup.
type Auth struct {
	cfg    *config.Config
	store  *store.Store
	engine *engine.Engine
	log    *slog.Logger

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
	pending  map[string]pendingLogin

	// HTTPClient is used for discovery, token exchange and userinfo.
	HTTPClient *http.Client
}

// New creates the authenticator. Discovery happens lazily on first login so
// that bridgerr starts even while the identity provider is down.
func New(cfg *config.Config, st *store.Store, eng *engine.Engine, log *slog.Logger) *Auth {
	if log == nil {
		log = slog.Default()
	}
	return &Auth{
		cfg: cfg, store: st, engine: eng, log: log,
		pending:    map[string]pendingLogin{},
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
	}
}

func (a *Auth) clientCtx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, a.HTTPClient)
}

// discover resolves the provider metadata once.
func (a *Auth) discover(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, *oidc.Provider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.provider == nil {
		// The provider keeps the context for later key refreshes, so it must
		// not be tied to the request that happened to trigger discovery.
		p, err := oidc.NewProvider(a.clientCtx(context.Background()), a.cfg.OIDC.Issuer)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("OIDC discovery failed: %w", err)
		}
		secret, err := a.cfg.OIDC.ClientSecret.Resolve()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("oidc.client_secret: %w", err)
		}
		a.provider = p
		a.verifier = p.Verifier(&oidc.Config{ClientID: a.cfg.OIDC.ClientID})
		a.oauth = &oauth2.Config{
			ClientID:     a.cfg.OIDC.ClientID,
			ClientSecret: secret,
			Endpoint:     p.Endpoint(),
			RedirectURL:  a.cfg.Server.BaseURL + "/auth/callback",
			Scopes:       a.cfg.OIDC.Scopes,
		}
	}
	return a.oauth, a.verifier, a.provider, nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// safeReturnTo accepts only same-origin absolute paths.
func safeReturnTo(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return "/"
	}
	if u, err := url.Parse(p); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	if strings.HasPrefix(p, "/auth/") {
		return "/"
	}
	return p
}

func (a *Auth) cookie(name, value, path string, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name: name, Value: value, Path: path,
		HttpOnly: true, Secure: a.cfg.Secure(), SameSite: http.SameSiteLaxMode,
	}
	if value == "" {
		c.MaxAge = -1
	} else {
		c.MaxAge = int(maxAge.Seconds())
	}
	return c
}

func (a *Auth) fail(w http.ResponseWriter, r *http.Request, public string, err error) {
	if err != nil {
		a.log.Warn("login failed", "reason", public, "error", err)
	}
	http.SetCookie(w, a.cookie(loginCookie, "", "/auth", 0))
	http.Redirect(w, r, "/?login_error="+url.QueryEscape(public), http.StatusSeeOther)
}

// Login starts the authorization code flow.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	oauthCfg, _, _, err := a.discover(r.Context())
	if err != nil {
		a.fail(w, r, "The identity provider is not reachable. Try again in a moment.", err)
		return
	}
	state, err1 := randomToken(32)
	nonce, err2 := randomToken(32)
	if err1 != nil || err2 != nil {
		a.fail(w, r, "Could not start sign-in.", errors.Join(err1, err2))
		return
	}
	verifier := oauth2.GenerateVerifier()

	a.mu.Lock()
	now := time.Now()
	for k, p := range a.pending {
		if p.expires.Before(now) {
			delete(a.pending, k)
		}
	}
	if len(a.pending) >= maxPending {
		a.mu.Unlock()
		a.fail(w, r, "Too many sign-in attempts in progress. Try again in a moment.", nil)
		return
	}
	a.pending[state] = pendingLogin{nonce: nonce, verifier: verifier, returnTo: safeReturnTo(r.URL.Query().Get("return_to")), expires: now.Add(loginTTL)}
	a.mu.Unlock()

	// Binds the flow to this browser: the callback must present the same state.
	http.SetCookie(w, a.cookie(loginCookie, state, "/auth", loginTTL))
	http.Redirect(w, r, oauthCfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

// Callback completes the flow, upserts the user, creates the session and
// reconciles the user's services.
func (a *Auth) Callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		desc := q.Get("error_description")
		a.fail(w, r, "Sign-in was not completed.", fmt.Errorf("idp error %s: %s", e, desc))
		return
	}
	state := q.Get("state")
	c, err := r.Cookie(loginCookie)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		a.fail(w, r, "Sign-in expired or was started in another browser. Please try again.", errors.New("state mismatch"))
		return
	}
	a.mu.Lock()
	p, ok := a.pending[state]
	delete(a.pending, state)
	a.mu.Unlock()
	if !ok || p.expires.Before(time.Now()) {
		a.fail(w, r, "Sign-in expired. Please try again.", errors.New("unknown or expired state"))
		return
	}
	http.SetCookie(w, a.cookie(loginCookie, "", "/auth", 0))

	oauthCfg, verifier, provider, err := a.discover(r.Context())
	if err != nil {
		a.fail(w, r, "The identity provider is not reachable. Try again in a moment.", err)
		return
	}
	ctx := a.clientCtx(r.Context())
	token, err := oauthCfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(p.verifier))
	if err != nil {
		a.fail(w, r, "Sign-in could not be verified.", fmt.Errorf("code exchange: %w", err))
		return
	}
	rawID, _ := token.Extra("id_token").(string)
	if rawID == "" {
		a.fail(w, r, "Sign-in could not be verified.", errors.New("token response has no id_token"))
		return
	}
	idToken, err := verifier.Verify(ctx, rawID)
	if err != nil {
		a.fail(w, r, "Sign-in could not be verified.", fmt.Errorf("id_token: %w", err))
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(p.nonce)) != 1 {
		a.fail(w, r, "Sign-in could not be verified.", errors.New("nonce mismatch"))
		return
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		a.fail(w, r, "Sign-in could not be verified.", fmt.Errorf("claims: %w", err))
		return
	}
	// Userinfo may carry claims the ID token omits (groups, profile).
	if ui, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token)); err == nil {
		extra := map[string]any{}
		if ui.Claims(&extra) == nil {
			if s, _ := extra["sub"].(string); s == idToken.Subject {
				for k, v := range extra {
					if _, exists := claims[k]; !exists {
						claims[k] = v
					}
				}
			}
		}
	}

	u, err := a.upsertUser(r.Context(), idToken.Subject, claims)
	if err != nil {
		a.fail(w, r, "Your account could not be loaded.", err)
		return
	}

	sessionToken, err := randomToken(32)
	if err != nil {
		a.fail(w, r, "Could not create a session.", err)
		return
	}
	ttl := a.cfg.Server.SessionTTL.Std()
	if err := a.store.CreateSession(r.Context(), hashToken(sessionToken), u.Sub, time.Now().Add(ttl)); err != nil {
		a.fail(w, r, "Could not create a session.", err)
		return
	}
	http.SetCookie(w, a.cookie(SessionCookie, sessionToken, "/", ttl))

	actor := engine.Actor{Type: engine.ActorUser, ID: u.Username}
	a.engine.Audit(r.Context(), actor, u.Sub, "", "login", "ok", "", 0, nil)

	// Reconcile with the fresh claims. Hooks may be slow, so the redirect
	// only waits a little; the work finishes in the background.
	done := make(chan struct{})
	go func() {
		defer close(done)
		bg, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
		defer cancel()
		if err := a.engine.ReconcileUser(bg, actor, u.Sub, engine.Mode{Login: true}); err != nil {
			a.log.Error("login reconciliation failed", "user", u.Sub, "error", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(reconcileWait):
	}
	http.Redirect(w, r, p.returnTo, http.StatusSeeOther)
}

// Logout ends the session.
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(CSRFHeader) != CSRFValue {
		http.Error(w, "missing "+CSRFHeader+" header", http.StatusForbidden)
		return
	}
	if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
		_ = a.store.DeleteSession(r.Context(), hashToken(c.Value))
	}
	http.SetCookie(w, a.cookie(SessionCookie, "", "/", 0))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// User returns the signed-in user of a request, or nil.
func (a *Auth) User(r *http.Request) *store.User {
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	h := hashToken(c.Value)
	sub, err := a.store.SessionUser(r.Context(), h)
	if err != nil {
		return nil
	}
	u, err := a.store.GetUser(r.Context(), sub)
	if err != nil || !u.Usable() {
		// Deactivated or deleted at the IdP: the session dies with the user.
		_ = a.store.DeleteSession(r.Context(), h)
		return nil
	}
	return u
}

func claimString(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		if k == "" {
			continue
		}
		if s, ok := claims[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// claimGroups reads a groups claim given as a list of strings, a list of
// objects with a name, or a single (comma separated) string.
func claimGroups(v any) ([]string, bool) {
	switch x := v.(type) {
	case nil:
		return nil, false
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			switch g := e.(type) {
			case string:
				out = append(out, g)
			case map[string]any:
				if n := claimString(g, "name", "displayName", "display_name"); n != "" {
					out = append(out, n)
				}
			}
		}
		return out, true
	case []string:
		return x, true
	case string:
		if strings.TrimSpace(x) == "" {
			return []string{}, true
		}
		parts := strings.Split(x, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts, true
	}
	return nil, false
}

// upsertUser mirrors the claims of a successful login into the store.
func (a *Auth) upsertUser(ctx context.Context, sub string, claims map[string]any) (*store.User, error) {
	if sub == "" {
		return nil, errors.New("id_token has no sub")
	}
	// Drop volatile token plumbing; keep what describes the person.
	clean := make(map[string]any, len(claims))
	for k, v := range claims {
		switch k {
		case "nonce", "at_hash", "c_hash", "sid", "jti", "iat", "exp", "nbf", "auth_time", "azp", "aud", "iss":
		default:
			clean[k] = v
		}
	}
	u, _, err := a.store.MutateUser(ctx, sub, func(u *store.User, _ bool) error {
		if v := claimString(claims, a.cfg.OIDC.UsernameClaim, "preferred_username", "nickname", "email"); v != "" {
			u.Username = v
		} else if u.Username == "" {
			u.Username = sub
		}
		if v := claimString(claims, "email"); v != "" {
			u.Email = v
		}
		if v := claimString(claims, "given_name"); v != "" {
			u.GivenName = v
		}
		if v := claimString(claims, "family_name"); v != "" {
			u.FamilyName = v
		}
		// display_name first: it is what Pocket ID also pushes as the SCIM
		// displayName, so both sources agree on the name.
		if v := claimString(claims, "display_name", "name"); v != "" {
			u.Name = v
		} else if u.Name == "" {
			u.Name = strings.TrimSpace(u.GivenName + " " + u.FamilyName)
			if u.Name == "" {
				u.Name = u.Username
			}
		}
		// Only a present claim says anything about memberships. Whether it
		// (or SCIM) decides the effective groups is the store's call.
		if groups, ok := claimGroups(claims[a.cfg.OIDC.GroupsClaim]); ok {
			u.ClaimGroups = store.NormalizeGroups(groups)
		}
		u.Claims = clean
		// The IdP just authenticated this person for bridgerr: the account
		// is alive, whatever an older push said.
		u.Active = true
		u.DeletedAt = nil
		u.Source = store.SourceOIDC
		now := time.Now().UTC()
		u.LastLoginAt = &now
		return nil
	})
	return u, err
}
