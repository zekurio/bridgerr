package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// loginState is what a sign-in needs to remember while the browser is at the
// identity provider. The browser keeps it, sealed, so that somebody without a
// session cannot make bridgerr store anything.
type loginState struct {
	state    string
	nonce    string
	verifier string
	began    time.Time
	returnTo string
}

const (
	// loginCookie is the start of the name of the cookies with a sealed
	// loginState. The rest comes from the state, so that a sign-in in one tab
	// does not end the one in another.
	loginCookie = "bridgerr_login_"
	loginTTL    = 10 * time.Minute
	// maxReturnTo keeps a sealed state below maxLoginBytes.
	maxReturnTo = 2 << 10
	// maxLogins and maxLoginBytes bound the sign-ins one browser remembers.
	// Browsers allow 4096 bytes for a cookie, and many reverse proxies 8 KiB
	// for all of them, on every request.
	maxLogins     = 3
	maxLoginBytes = 4096
)

func loginCookieFor(state string) string { return loginCookie + hashToken(state)[:12] }

// keepLogin hands the browser what the callback needs. This also binds the
// flow to the browser: the callback must present the same state.
func (a *Auth) keepLogin(w http.ResponseWriter, r *http.Request, l loginState) {
	type kept struct {
		cookie *http.Cookie
		began  time.Time
	}
	var older []kept
	prefix := a.cookieName(loginCookie)
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, prefix) {
			old, _ := a.sealer.open(c.Value) // without a time when it cannot be opened
			older = append(older, kept{c, old.began})
		}
	}
	slices.SortFunc(older, func(x, y kept) int { return y.began.Compare(x.began) })
	sealed := a.sealer.seal(l)
	n, size := 1, len(sealed)
	for _, k := range older {
		n, size = n+1, size+len(k.cookie.Value)
		if n > maxLogins || size > maxLoginBytes || a.store.Now().Sub(k.began) > loginTTL {
			a.setCookie(w, strings.TrimPrefix(k.cookie.Name, a.cookieName("")), "", 0)
		}
	}
	a.setCookie(w, loginCookieFor(l.state), sealed, loginTTL)
}

// resume returns the sign-in this callback belongs to and ends it: a second
// callback with the same state finds nothing. Other sign-ins stay.
func (a *Auth) resume(w http.ResponseWriter, r *http.Request) (loginState, error) {
	state := r.URL.Query().Get("state")
	sealed := a.readCookie(r, loginCookieFor(state))
	if state == "" || sealed == "" {
		return loginState{}, errors.New("this browser has no sign-in with this state")
	}
	l, err := a.sealer.open(sealed)
	if err != nil {
		return l, fmt.Errorf("login cookie: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(l.state), []byte(state)) != 1 {
		return l, errors.New("state mismatch")
	}
	a.setCookie(w, loginCookieFor(state), "", 0)
	if a.store.Now().Sub(l.began) > loginTTL {
		return l, errors.New("the sign-in took too long")
	}
	return l, nil
}

// sealer encrypts login states with a key that lives as long as the process.
// Sign-ins under way during a restart have to start again.
type sealer struct{ aead cipher.AEAD }

func newSealer() (*sealer, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return &sealer{aead}, err
}

// seal joins the fields with line breaks, which safeReturnTo refuses. JSON
// would make some paths six times as long.
func (s *sealer) seal(l loginState) string {
	plain := strings.Join([]string{l.state, l.nonce, l.verifier, strconv.FormatInt(l.began.UnixNano(), 10), l.returnTo}, "\n")
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nil, nil, []byte(plain), nil))
}

func (s *sealer) open(sealed string) (loginState, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return loginState{}, err
	}
	plain, err := s.aead.Open(nil, nil, raw, nil)
	if err != nil {
		return loginState{}, err
	}
	f := strings.SplitN(string(plain), "\n", 5)
	if len(f) != 5 {
		return loginState{}, errors.New("malformed login state")
	}
	began, err := strconv.ParseInt(f[3], 10, 64)
	return loginState{state: f[0], nonce: f[1], verifier: f[2], began: time.Unix(0, began), returnTo: f[4]}, err
}
