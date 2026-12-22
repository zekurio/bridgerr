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
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/store"
)

const (
	// sessionCookie holds the opaque session token. See cookieName for what
	// it is called over HTTPS.
	sessionCookie = "bridgerr_session"
	// reconcileWait bounds how long the login redirect waits for the
	// user's reconciliation; it continues in the background afterwards.
	reconcileWait = 8 * time.Second
)

// Codes for the login_error parameter of the page a refused sign-in ends on.
// The web UI has the words; it must not show anything else from the URL,
// which anybody can write. docs/api.md lists them.
const (
	loginUnavailable     = "provider_unavailable"
	loginNotCompleted    = "not_completed"
	loginExpired         = "expired"
	loginNotVerified     = "not_verified"
	loginDeactivated     = "deactivated"
	loginUsernameTaken   = "username_taken"
	loginUsernameInvalid = "username_invalid"
	loginInternal        = "internal"
)

// CSRFHeader must be present on state-changing requests. Browsers do not
// let other origins send custom headers without a CORS preflight, which
// bridgerr never grants.
const (
	CSRFHeader = "X-Requested-With"
	CSRFValue  = "bridgerr"
)

// Auth implements the /auth routes and session lookup.
type Auth struct {
	cfg    *config.Config
	store  *store.Store
	engine *engine.Engine
	log    *slog.Logger

	sealer    *sealer
	discovery discovery

	// HTTPClient is used for discovery, token exchange and userinfo.
	HTTPClient *http.Client
}

// New creates the authenticator. Discovery happens lazily on first login so
// that bridgerr starts even while the identity provider is down.
func New(cfg *config.Config, st *store.Store, eng *engine.Engine, log *slog.Logger) (*Auth, error) {
	if log == nil {
		log = slog.Default()
	}
	sealer, err := newSealer()
	if err != nil {
		return nil, err
	}
	return &Auth{
		cfg: cfg, store: st, engine: eng, log: log, sealer: sealer,
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func (a *Auth) clientCtx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, a.HTTPClient)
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
	if len(p) > maxReturnTo || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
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

// cookieName adds the prefix that keeps other hosts under the same domain, and
// plain HTTP, from planting a cookie. Browsers accept it only over HTTPS and
// for the path "/".
func (a *Auth) cookieName(name string) string {
	if a.cfg.Secure() {
		return "__Host-" + name
	}
	return name
}

// setCookie sets a cookie, or removes it when value is empty.
func (a *Auth) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	c := &http.Cookie{
		Name: a.cookieName(name), Value: value, Path: "/",
		HttpOnly: true, Secure: a.cfg.Secure(), SameSite: http.SameSiteLaxMode,
		MaxAge: int(maxAge.Seconds()),
	}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func (a *Auth) readCookie(r *http.Request, name string) string {
	c, err := r.Cookie(a.cookieName(name))
	if err != nil {
		return ""
	}
	return c.Value
}

func (a *Auth) fail(w http.ResponseWriter, r *http.Request, code string, err error) {
	a.log.Warn("login failed", "reason", code, "error", err)
	http.Redirect(w, r, "/?login_error="+code, http.StatusSeeOther)
}

// Login starts the authorization code flow.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	idp, err := a.discover(r.Context())
	if err != nil {
		a.fail(w, r, loginUnavailable, err)
		return
	}
	state, err1 := randomToken(32)
	nonce, err2 := randomToken(32)
	if err := errors.Join(err1, err2); err != nil {
		a.fail(w, r, loginInternal, err)
		return
	}
	verifier := oauth2.GenerateVerifier()
	a.keepLogin(w, r, loginState{
		state: state, nonce: nonce, verifier: verifier, began: a.store.Now(),
		returnTo: safeReturnTo(r.URL.Query().Get("return_to")),
	})
	http.Redirect(w, r, idp.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

// Callback completes the flow, upserts the user, creates the session and
// reconciles the user's services.
func (a *Auth) Callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var refused error
	if e := q.Get("error"); e != "" {
		refused = fmt.Errorf("idp error %s: %s", e, q.Get("error_description"))
	}
	// Anybody can send a browser here. Without the state of a sign-in that it
	// started, nothing else in the URL counts.
	p, err := a.resume(w, r)
	if err != nil {
		a.fail(w, r, loginExpired, errors.Join(err, refused))
		return
	}
	if refused != nil {
		a.fail(w, r, loginNotCompleted, refused)
		return
	}

	idp, err := a.discover(r.Context())
	if err != nil {
		a.fail(w, r, loginUnavailable, err)
		return
	}
	ctx := a.clientCtx(r.Context())
	token, err := idp.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(p.verifier))
	if err != nil {
		code := loginUnavailable
		if refused := (*oauth2.RetrieveError)(nil); errors.As(err, &refused) && refused.Response.StatusCode < 500 {
			code = loginNotVerified
		}
		a.fail(w, r, code, fmt.Errorf("code exchange: %w", err))
		return
	}
	rawID, _ := token.Extra("id_token").(string)
	if rawID == "" {
		a.fail(w, r, loginNotVerified, errors.New("token response has no id_token"))
		return
	}
	idToken, err := idp.verifier.Verify(ctx, rawID)
	if err != nil {
		a.fail(w, r, loginNotVerified, fmt.Errorf("id_token: %w", err))
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(p.nonce)) != 1 {
		a.fail(w, r, loginNotVerified, errors.New("nonce mismatch"))
		return
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		a.fail(w, r, loginNotVerified, fmt.Errorf("claims: %w", err))
		return
	}
	// Userinfo may carry claims the ID token omits (groups, profile). Going on
	// without it would look like the IdP had taken them away.
	if idp.provider.UserInfoEndpoint() != "" {
		extra, err := userinfo(ctx, idp.provider, token, idToken.Subject)
		if err != nil {
			a.fail(w, r, loginUnavailable, fmt.Errorf("userinfo: %w", err))
			return
		}
		for k, v := range extra {
			if _, exists := claims[k]; !exists {
				claims[k] = v
			}
		}
	}

	u, err := a.upsertUser(r.Context(), idToken.Subject, claims, p.began)
	if code, note := refusal(err); code != "" {
		// Little or nothing is stored about this person, so the audit log is
		// where an admin can see why they were refused.
		name := a.username(claims).name
		if name == "" {
			name = idToken.Subject
		}
		a.engine.Audit(r.Context(), engine.Actor{Type: engine.ActorUser, ID: name}, idToken.Subject, "", "login", "error", joinNote(err, note), 0, nil)
		a.fail(w, r, code, err)
		return
	}
	if err != nil {
		a.fail(w, r, loginInternal, err)
		return
	}

	sessionToken, err := randomToken(32)
	if err != nil {
		a.fail(w, r, loginInternal, err)
		return
	}
	ttl := a.cfg.Server.SessionTTL.Std()
	err = a.store.CreateSession(r.Context(), hashToken(sessionToken), u.Sub, a.store.Now().Add(ttl))
	if errors.Is(err, store.ErrNotFound) {
		a.fail(w, r, loginDeactivated, errors.New("deactivated or deleted a moment ago"))
		return
	}
	if err != nil {
		a.fail(w, r, loginInternal, err)
		return
	}
	a.setCookie(w, sessionCookie, sessionToken, ttl)

	actor := engine.Actor{Type: engine.ActorUser, ID: u.Username}
	a.engine.Audit(r.Context(), actor, u.Sub, "", "login", "ok", "", 0, nil)

	// Reconcile with the fresh claims. Hooks may be slow, so the redirect
	// only waits a little; the work finishes in the background.
	done := make(chan struct{})
	a.engine.Go(func() {
		defer close(done)
		bg, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
		defer cancel()
		if err := a.engine.ReconcileUser(bg, actor, u.Sub, engine.Mode{Login: true}); err != nil {
			a.log.Error("login reconciliation failed", "user", u.Sub, "error", err)
		}
	})
	select {
	case <-done:
	case <-time.After(reconcileWait):
	}
	http.Redirect(w, r, p.returnTo, http.StatusSeeOther)
}

// CrossSite says why a state-changing request must not run, or "" when it may.
func (a *Auth) CrossSite(r *http.Request) string {
	if r.Header.Get(CSRFHeader) != CSRFValue {
		return "Missing " + CSRFHeader + " header."
	}
	// A cross-site form cannot set the header above; checking the declared
	// origin as well costs nothing.
	if o := r.Header.Get("Origin"); o != "" && !a.sameOrigin(o, r) {
		return "Cross-origin request refused."
	}
	return ""
}

func (a *Auth) sameOrigin(origin string, r *http.Request) bool {
	if strings.EqualFold(strings.TrimRight(origin, "/"), a.cfg.Server.BaseURL) {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

// Logout ends the session.
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if why := a.CrossSite(r); why != "" {
		http.Error(w, why, http.StatusForbidden)
		return
	}
	if token := a.readCookie(r, sessionCookie); token != "" {
		_ = a.store.DeleteSession(r.Context(), hashToken(token))
	}
	a.setCookie(w, sessionCookie, "", 0)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// User returns the signed-in user of a request, or nil.
func (a *Auth) User(r *http.Request) *store.User {
	token := a.readCookie(r, sessionCookie)
	if token == "" {
		return nil
	}
	h := hashToken(token)
	sub, err := a.store.SessionUser(r.Context(), h)
	if err != nil {
		return nil
	}
	u, err := a.store.GetUser(r.Context(), sub)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// Storage trouble says nothing about the session, so it stays.
		a.log.Error("cannot load the signed-in user", "user", sub, "error", err)
		return nil
	}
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
func claimGroups(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			switch g := e.(type) {
			case string:
				out = append(out, g)
			case map[string]any:
				out = append(out, claimString(g, "name", "displayName", "display_name"))
			}
		}
		return out
	case []string:
		return x
	case string:
		return strings.Split(x, ",")
	}
	return nil
}

// userinfo asks the IdP for the claims of the person who just signed in.
func userinfo(ctx context.Context, provider *oidc.Provider, token *oauth2.Token, sub string) (map[string]any, error) {
	ui, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		return nil, err
	}
	if ui.Subject != sub {
		return nil, fmt.Errorf("the answer is about %q, not %q", ui.Subject, sub)
	}
	claims := map[string]any{}
	return claims, ui.Claims(&claims)
}

type username struct {
	name string
	// guessed is set when the configured claim is missing.
	guessed bool
}

// username picks the claim that names the person. An email address that the
// IdP has not verified may belong to somebody else, so it is never a name.
func (a *Auth) username(claims map[string]any) username {
	for i, k := range []string{a.cfg.OIDC.UsernameClaim, "preferred_username", "nickname", "email"} {
		if verified, _ := store.VerifiedClaim(claims); k == "email" && !verified {
			continue
		}
		if v := claimString(claims, k); v != "" {
			return username{name: v, guessed: i > 0}
		}
	}
	return username{}
}

// Why a sign-in must not bring somebody back, whatever the IdP says about
// them: it may have issued the code before it took their access away.
var (
	errInactive = errors.New("SCIM says that this person is deactivated")
	errDeleted  = errors.New("the identity provider deleted this person after the sign-in began")
)

// refusal returns the code for a sign-in that upsertUser turned down, and what
// an admin can do about it.
func refusal(err error) (code, note string) {
	taken := (*store.UsernameTakenError)(nil)
	switch {
	case errors.As(err, &taken):
		return loginUsernameTaken, "If that record is out of date, delete or unlink its accounts and lift its holds. The next sign-in with exactly the same spelling then goes through"
	case errors.Is(err, store.ErrUsernameInvalid):
		return loginUsernameInvalid, "Change it at the identity provider"
	case errors.Is(err, errInactive):
		return loginDeactivated, "They can sign in again once the identity provider has pushed them as active"
	case errors.Is(err, errDeleted):
		return loginDeactivated, ""
	}
	return "", ""
}

func joinNote(err error, note string) string {
	if note == "" {
		return err.Error()
	}
	return err.Error() + ". " + note
}

// upsertUser mirrors the claims of a successful login into the store. Some
// errors mean that this person must not come in, see refusal.
func (a *Auth) upsertUser(ctx context.Context, sub string, claims map[string]any, began time.Time) (*store.User, error) {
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
		if u.Deleted() && !began.After(*u.DeletedAt) {
			return errDeleted
		}
		// What an old push said counts for as long as a new one can correct it.
		if a.cfg.SCIM.Enabled && u.SCIM != nil && !u.SCIM.Active {
			return errInactive
		}
		if v := a.username(claims); v.name != "" {
			u.Username, u.GuessedName = v.name, v.guessed
		} else if u.Username == "" {
			u.Username = sub
		}
		if v := claimString(claims, "email"); v != "" {
			u.EmailVerified, u.Email = u.VerifiedByClaims(v, claims), v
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
		// No claim means no groups: some IdPs leave out an empty list. Whether
		// this or SCIM decides the effective groups is the store's call.
		u.ClaimGroups = store.NormalizeGroups(claimGroups(claims[a.cfg.OIDC.GroupsClaim]))
		u.Claims = clean
		u.Active = true
		u.DeletedAt = nil
		u.Source = store.SourceOIDC
		now := a.store.Now()
		u.LastLoginAt = &now
		return nil
	})
	return u, err
}
