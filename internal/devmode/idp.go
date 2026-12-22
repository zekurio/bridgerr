package devmode

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	idpPath   = "/dev/idp"
	loginPath = "/dev/login/"
	// personaCookie carries the choice of /dev/login/<persona> to the next
	// authorization request, which then skips the page.
	personaCookie = "bridgerr_dev_persona"
	codeTTL       = time.Minute
	tokenTTL      = time.Hour
)

// Persona is somebody the sign-in page offers.
type Persona struct {
	Sub        string
	Username   string
	Email      string
	Name       string
	GivenName  string
	FamilyName string
	Groups     []string
	// Note tells the person testing what this persona is good for.
	Note string
}

func (p Persona) claims() map[string]any {
	groups := p.Groups
	if groups == nil {
		groups = []string{}
	}
	return map[string]any{
		"sub": p.Sub, "preferred_username": p.Username, "email": p.Email, "email_verified": true,
		"name": p.Name, "display_name": p.Name, "given_name": p.GivenName, "family_name": p.FamilyName,
		"groups": groups,
	}
}

// idp is a small OpenID provider without passwords: whoever reaches its
// sign-in page may be anybody. It speaks the authorization code flow with
// PKCE, so bridgerr's own login code runs unchanged against it.
type idp struct {
	issuer       string
	clientID     string
	clientSecret string
	redirectURI  string
	// base is the origin the browser finds bridgerr at.
	base string
	// login is bridgerr's /auth/login, where /dev/login sends the browser.
	login    string
	personas []Persona
	// groups are suggested for a made-up person.
	groups []string
	key    *ecdsa.PrivateKey

	mu     sync.Mutex
	codes  map[string]grant
	tokens map[string]grant
	// picks are the choices of /dev/login by the value of personaCookie. A
	// cookie that says a name could come from any program on this machine:
	// cookies do not know about ports.
	picks map[string]pick
}

type pick struct {
	persona string
	expires time.Time
}

type grant struct {
	claims    map[string]any
	nonce     string
	challenge string
	expires   time.Time
}

func newIDP(origin, baseURL string, personas []Persona, groups []string) (*idp, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &idp{
		issuer: origin + idpPath, clientID: "bridgerr-dev", clientSecret: randomString(),
		redirectURI: baseURL + "/auth/callback", base: baseURL, login: baseURL + "/auth/login",
		personas: personas, groups: groups, key: key,
		codes: map[string]grant{}, tokens: map[string]grant{}, picks: map[string]pick{},
	}, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randomString() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // never fails, see crypto/rand
	return b64(b)
}

func (p *idp) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+idpPath+"/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET "+idpPath+"/jwks", p.jwks)
	mux.HandleFunc("GET "+idpPath+"/authorize", p.authorize)
	mux.HandleFunc("POST "+idpPath+"/token", p.token)
	mux.HandleFunc("GET "+idpPath+"/userinfo", p.userinfo)
	mux.HandleFunc("GET "+loginPath+"{persona}", p.loginAs)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *idp) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.issuer,
		"authorization_endpoint":                p.issuer + "/authorize",
		"token_endpoint":                        p.issuer + "/token",
		"jwks_uri":                              p.issuer + "/jwks",
		"userinfo_endpoint":                     p.issuer + "/userinfo",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (p *idp) jwks(w http.ResponseWriter, _ *http.Request) {
	pub, err := p.key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]any{{
		"kty": "EC", "crv": "P-256", "kid": "dev", "alg": "ES256", "use": "sig",
		"x": b64(pub[1:33]), "y": b64(pub[33:65]),
	}}})
}

func (p *idp) sign(claims map[string]any) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "dev", "typ": "JWT"})
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, p.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + b64(sig), nil
}

// fromElsewhere refuses a request that another page caused. A link or an
// image there could otherwise sign the developer in, and with that run hooks.
// "same-site" is no better: every program that serves pages on this machine
// is that. Only bridgerr's own page at --base-url may ask from outside.
func (p *idp) fromElsewhere(w http.ResponseWriter, r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "none", "same-origin": // no browser, typed in, or a page of this server
		return false
	}
	if u, err := url.Parse(r.Referer()); err == nil && u.Scheme+"://"+u.Host == p.base {
		return false // a page cannot claim another origin than its own
	}
	http.Error(w, "Another website or local page sent you here, and bridgerr dev lets neither sign you in. To go on, open the address yourself: copy it, or press Enter in the address bar.", http.StatusForbidden)
	return true
}

func (p *idp) persona(username string) (Persona, bool) {
	for _, x := range p.personas {
		if x.Username == username {
			return x, true
		}
	}
	return Persona{}, false
}

// loginAs signs a persona in with one URL, for scripts and bookmarks. It
// only preselects the persona: the browser still walks the whole login.
func (p *idp) loginAs(w http.ResponseWriter, r *http.Request) {
	if p.fromElsewhere(w, r) {
		return
	}
	x, ok := p.persona(r.PathValue("persona"))
	if !ok {
		http.Error(w, "unknown persona", http.StatusNotFound)
		return
	}
	// The cookie has to live on the host the authorization endpoint uses.
	if u, err := url.Parse(p.issuer); err == nil && r.Host != u.Host {
		http.Redirect(w, r, u.Scheme+"://"+u.Host+r.URL.RequestURI(), http.StatusSeeOther)
		return
	}
	id := randomString()
	p.mu.Lock()
	p.gc()
	p.picks[id] = pick{persona: x.Username, expires: time.Now().Add(time.Minute)}
	p.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: personaCookie, Value: id, Path: idpPath, MaxAge: 60,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	to := p.login
	if back := r.URL.Query().Get("return_to"); back != "" {
		to += "?return_to=" + url.QueryEscape(back)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

//go:embed signin.html
var signinHTML string

var signinTmpl = template.Must(template.New("signin").Parse(signinHTML))

func (p *idp) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case q.Get("client_id") != p.clientID || q.Get("redirect_uri") != p.redirectURI:
		http.Error(w, "unknown client_id or redirect_uri", http.StatusBadRequest)
		return
	case q.Get("response_type") != "code" || q.Get("state") == "" ||
		q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		http.Error(w, "this provider needs response_type=code, a state and an S256 code challenge", http.StatusBadRequest)
		return
	}

	// Coming from bridgerr itself is cross-site too with --base-url, so only
	// a request that brings its choice along is refused.
	if (q.Has("persona") || q.Has("custom_username")) && p.fromElsewhere(w, r) {
		return
	}
	who, chosen := p.choice(w, r)
	if chosen {
		code := randomString()
		p.mu.Lock()
		p.gc()
		p.codes[code] = grant{claims: who.claims(), nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), expires: time.Now().Add(codeTTL)}
		p.mu.Unlock()
		http.Redirect(w, r, p.redirectURI+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusSeeOther)
		return
	}

	type card struct {
		Persona
		Href string
	}
	page := struct {
		Cards  []card
		Hidden map[string]string
		Groups []string
		Cancel string
	}{Hidden: map[string]string{}, Groups: p.groups}
	for k := range q {
		page.Hidden[k] = q.Get(k)
	}
	for _, x := range p.personas {
		next := url.Values{}
		for k, v := range page.Hidden {
			next.Set(k, v)
		}
		next.Set("persona", x.Username)
		page.Cards = append(page.Cards, card{Persona: x, Href: idpPath + "/authorize?" + next.Encode()})
	}
	page.Cancel = p.redirectURI + "?" + url.Values{"error": {"access_denied"}, "state": {q.Get("state")}}.Encode()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The custom form ends in a redirect to bridgerr, which form-action
	// covers too, so its origin has to be listed.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' "+strings.TrimSuffix(p.redirectURI, "/auth/callback"))
	_ = signinTmpl.Execute(w, page)
}

// choice returns who signs in, or false when the page has to ask.
func (p *idp) choice(w http.ResponseWriter, r *http.Request) (Persona, bool) {
	q := r.URL.Query()
	if c, err := r.Cookie(personaCookie); err == nil {
		http.SetCookie(w, &http.Cookie{Name: personaCookie, Path: idpPath, MaxAge: -1})
		p.mu.Lock()
		p.gc()
		choice := p.picks[c.Value]
		delete(p.picks, c.Value)
		p.mu.Unlock()
		if x, ok := p.persona(choice.persona); ok {
			return x, true
		}
	}
	if x, ok := p.persona(q.Get("persona")); ok {
		return x, true
	}
	username := strings.TrimSpace(q.Get("custom_username"))
	if username == "" {
		return Persona{}, false
	}
	x := Persona{
		Sub: strings.TrimSpace(q.Get("custom_sub")), Username: username,
		Name: strings.TrimSpace(q.Get("custom_name")), Email: strings.TrimSpace(q.Get("custom_email")),
		Groups: q["custom_group"],
	}
	if x.Sub == "" {
		x.Sub = "dev-" + username
	}
	if x.Name == "" {
		x.Name = username
	}
	if x.Email == "" {
		x.Email = username + "@bridgerr.example"
	}
	for _, g := range strings.Split(q.Get("custom_groups"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			x.Groups = append(x.Groups, g)
		}
	}
	return x, true
}

// gc drops what has expired. The caller holds mu.
func (p *idp) gc() {
	now := time.Now()
	for k, c := range p.picks {
		if c.expires.Before(now) {
			delete(p.picks, k)
		}
	}
	for _, m := range []map[string]grant{p.codes, p.tokens} {
		for k, g := range m {
			if g.expires.Before(now) {
				delete(m, k)
			}
		}
	}
}

func (p *idp) token(w http.ResponseWriter, r *http.Request) {
	fail := func(code string) { writeJSON(w, http.StatusBadRequest, map[string]string{"error": code}) }
	if err := r.ParseForm(); err != nil {
		fail("invalid_request")
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.clientID || subtle.ConstantTimeCompare([]byte(secret), []byte(p.clientSecret)) != 1 {
		fail("invalid_client")
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	p.gc()
	g, found := p.codes[code]
	delete(p.codes, code)
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !found || b64(sum[:]) != g.challenge || r.PostForm.Get("redirect_uri") != p.redirectURI {
		fail("invalid_grant")
		return
	}
	now := time.Now()
	claims := map[string]any{
		"iss": p.issuer, "aud": p.clientID, "nonce": g.nonce,
		"iat": now.Unix(), "exp": now.Add(tokenTTL).Unix(),
	}
	for k, v := range g.claims {
		claims[k] = v
	}
	idToken, err := p.sign(claims)
	if err != nil {
		http.Error(w, fmt.Sprintf("cannot sign the ID token: %v", err), http.StatusInternalServerError)
		return
	}
	access := randomString()
	p.mu.Lock()
	p.tokens[access] = grant{claims: g.claims, expires: now.Add(tokenTTL)}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": int(tokenTTL.Seconds()), "id_token": idToken,
	})
}

func (p *idp) userinfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.gc()
	g, ok := p.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	p.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, g.claims)
}
