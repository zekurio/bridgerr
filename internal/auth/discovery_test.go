package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/config"
)

// Whoever closes the tab must not keep a request of bridgerr busy until the
// identity provider answers.
func TestLeavingAHangingDiscovery(t *testing.T) {
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hang.Close()
	defer close(release)
	cfg := &config.Config{}
	cfg.OIDC.Issuer = hang.URL
	a, err := New(cfg, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the one who starts the request, and one who joins
		ctx, cancel := context.WithCancel(t.Context())
		left := make(chan error, 1)
		go func() {
			_, err := a.discover(ctx)
			left <- err
		}()
		cancel()
		select {
		case err := <-left:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("got %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("still waiting")
		}
	}
}
