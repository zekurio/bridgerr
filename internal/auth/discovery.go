package auth

import (
	"context"
	"fmt"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// identityProvider is what bridgerr knows about the IdP.
type identityProvider struct {
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
}

// discovery holds the identityProvider once it is known.
type discovery struct {
	mu    sync.Mutex
	found *identityProvider
	// running is the request under way. Everybody who needs the answer waits
	// for the same one: in a queue the tenth visitor would wait ten times as
	// long for an IdP that hangs.
	running *lookup
}

type lookup struct {
	done chan struct{}
	idp  *identityProvider
	err  error
}

// discover asks the IdP for its metadata until it has answered once. A caller
// who leaves does not end the request for the others.
func (a *Auth) discover(ctx context.Context) (*identityProvider, error) {
	d := &a.discovery
	d.mu.Lock()
	if d.found != nil {
		defer d.mu.Unlock()
		return d.found, nil
	}
	l := d.running
	if l == nil {
		l = &lookup{done: make(chan struct{})}
		d.running = l
		go func() {
			l.idp, l.err = a.lookUp() // ends with the time limit of HTTPClient
			d.mu.Lock()
			d.found, d.running = l.idp, nil
			d.mu.Unlock()
			close(l.done)
		}()
	}
	d.mu.Unlock()
	select {
	case <-l.done:
		return l.idp, l.err
	case <-ctx.Done():
		return nil, fmt.Errorf("OIDC discovery: %w", ctx.Err())
	}
}

func (a *Auth) lookUp() (*identityProvider, error) {
	// The provider keeps the context for later key refreshes, so it must not
	// be tied to the request that happened to trigger discovery.
	p, err := oidc.NewProvider(a.clientCtx(context.Background()), a.cfg.OIDC.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery failed: %w", err)
	}
	secret, err := a.cfg.OIDC.ClientSecret.Resolve()
	if err != nil {
		return nil, fmt.Errorf("oidc.client_secret: %w", err)
	}
	return &identityProvider{
		provider: p,
		verifier: p.Verifier(&oidc.Config{ClientID: a.cfg.OIDC.ClientID}),
		oauth: &oauth2.Config{
			ClientID:     a.cfg.OIDC.ClientID,
			ClientSecret: secret,
			Endpoint:     p.Endpoint(),
			RedirectURL:  a.cfg.Server.BaseURL + "/auth/callback",
			Scopes:       a.cfg.OIDC.Scopes,
		},
	}, nil
}
