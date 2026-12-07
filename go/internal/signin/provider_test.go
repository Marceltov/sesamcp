package signin

import (
	"context"
	"testing"

	"github.com/marceltov/sesamcp/go/internal/store"
)

// A pair revoked while its credential is being made again stays revoked: the renewal doesn't write it back.
func TestARevokedTokenDoesNotComeBackFromARenewalInFlight(t *testing.T) {
	s, err := store.Open(t.TempDir(), "secret")
	if err != nil {
		t.Fatal(err)
	}
	var p *Provider
	var access, refresh string
	p = New(Options{BaseURL: "https://sesamcp.example", Store: s, TokenPrefix: "smcp_", Hooks: Hooks{
		Remint: func(ctx context.Context, grant Grant) (Grant, error) {
			// /revoke comes while the app makes the credential again
			var data tokenEntry
			if !p.Store.Get("access", access, &data) {
				t.Fatal("the access token is gone before the revocation")
			}
			p.revoke(ctx, data, access, refresh)
			return Grant{"key": "new"}, nil
		},
	}})
	pair := p.issue("client", nil, Grant{"key": "old", expiresMarker: "0"}, nil)
	access, refresh = pair["access_token"].(string), pair[grantRefreshToken].(string)

	if got := p.LoadAccess(context.Background(), access); got != nil {
		t.Fatalf("the revoked token was let in with %v", got.Grant)
	}
	var data tokenEntry
	if p.Store.Get("access", access, &data) {
		t.Fatalf("the revoked access token came back with %v", data.Grant)
	}
	if p.Store.Get("refresh", refresh, &data) {
		t.Fatalf("the revoked refresh token came back with %v", data.Grant)
	}
}

// Without a revocation the renewal is written back as before.
func TestARenewedGrantIsWrittenBack(t *testing.T) {
	s, err := store.Open(t.TempDir(), "secret")
	if err != nil {
		t.Fatal(err)
	}
	p := New(Options{BaseURL: "https://sesamcp.example", Store: s, TokenPrefix: "smcp_", Hooks: Hooks{
		Remint: func(context.Context, Grant) (Grant, error) { return Grant{"key": "new"}, nil },
	}})
	pair := p.issue("client", nil, Grant{"key": "old", expiresMarker: "0"}, nil)
	access, refresh := pair["access_token"].(string), pair[grantRefreshToken].(string)

	got := p.LoadAccess(context.Background(), access)
	if got == nil || got.Grant["key"] != "new" {
		t.Fatalf("got %v", got)
	}
	var data tokenEntry
	if !p.Store.Get("refresh", refresh, &data) || data.Grant["key"] != "new" {
		t.Fatalf("the refresh token keeps %v", data.Grant)
	}
}
