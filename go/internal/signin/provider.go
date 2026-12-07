// Package signin is the OAuth 2.1 authorization server and the sign-in a person sees (signin/provider.py, and the MCP SDK's
// handlers it stands on): discovery, dynamic client registration, /authorize, /token (PKCE), /revoke, and /login with its
// ways in (the form, a provider or the app, a code by email, a key linked once). Every code and token maps to a grant:
// what the check returned for that sign-in, for example a key minted from the submitted password.
//
// Codes and tokens are bound to the resource the client asked for (RFC 8707): one issued for another server is refused.
// The code redirect names this server in `iss` (RFC 9207).
package signin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"maps"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marceltov/sesamcp/go/internal/pages"
	"github.com/marceltov/sesamcp/go/internal/store"
	"github.com/marceltov/sesamcp/go/internal/urls"
)

// Grant is what a sign-in gave: the variables the app's requests are made of.
type Grant map[string]string

// Rejected is the service saying no; its text is shown on the sign-in page.
type Rejected struct{ Msg string }

func (e *Rejected) Error() string { return e.Msg }

// Client is the client a sign-in is for, as it registered itself. Its name is a label, not proof of identity.
type Client struct{ ID, Name, RedirectURI string }

// Hooks are what the config makes of a sign-in (login.py).
type Hooks struct {
	CheckLogin    func(ctx context.Context, values map[string]string, who Client) (Grant, error)
	CheckIdentity func(ctx context.Context, claims map[string]any, who Client) (Grant, error) // nil grant: link
	OnRevoke      func(ctx context.Context, grant Grant) error
	VerifyStatic  func(token string) Grant
	Link          bool
	Renew         func(ctx context.Context, grant Grant, answer map[string]any) (Grant, error)
	Remint        func(ctx context.Context, grant Grant) (Grant, error) // nil grant: it can't be made again
}

// EmailLogin is who may ask for a code, and what sends it.
type EmailLogin struct {
	Allowed map[string]bool
	Link    bool
	Post    func(address, code, client string) // sends in the background
}

func (e *EmailLogin) allows(address string) bool {
	return e.Allowed[address] || e.Allowed[address[strings.LastIndexByte(address, '@'):]]
}

// Options are what a provider is made of.
type Options struct {
	BaseURL     string
	Store       *store.Store
	ServiceName string
	Fields      []pages.Field
	TokenPrefix string
	Hooks       Hooks
	Remote      Remote // a provider's or the app's sign-in; nil: none
	Email       *EmailLogin
	Theme       *pages.Theme
	ProxyHops   int
	FailedDelay time.Duration
}

const (
	pendingTTL    = 600 * time.Second
	codeTTL       = 300 * time.Second
	accessTTL     = 3600 * time.Second
	refreshTTL    = 30 * 24 * time.Hour
	mailTTL       = 600 * time.Second
	maxAttempts   = 5
	staticClient  = "static"
	formGroup     = "Use an API key or password instead"
	metadataPath  = "/.well-known/oauth-authorization-server"
	expiresMarker = "@expires"
	refreshMarker = "@refresh"
	early         = 30 // seconds before its end a credential is renewed
)

// Provider is the authorization server and the sign-in.
type Provider struct {
	Options
	issuer   string // the base URL as the metadata names it, with its slash
	base     string // without
	origin   string
	https    bool
	link     bool
	limit    *Limit
	mails    *Limit
	counting sync.Mutex // a sign-in's row is read and written as one step
	renewing sync.Mutex // the app may rotate its refresh token: one renewal at a time
	warned   sync.Once
	log      *slog.Logger
}

// New makes the provider.
func New(o Options) *Provider {
	issuer, _ := urls.HTTPURL(o.BaseURL)
	s, _ := urls.Parse(issuer)
	if o.FailedDelay == 0 {
		o.FailedDelay = time.Second
	}
	if o.ProxyHops == 0 {
		o.ProxyHops = 1
	}
	return &Provider{Options: o, issuer: issuer, base: strings.TrimRight(issuer, "/"), origin: s.Scheme + "://" + s.Netloc,
		https: s.Scheme == "https", link: o.Hooks.Link || (o.Email != nil && o.Email.Link), limit: newLimit(), mails: newLimit(),
		log: slog.Default()}
}

// Issuer is the base URL as the metadata names it.
func (p *Provider) Issuer() string { return p.issuer }

// CanReissue is whether a refused credential can be made again.
func (p *Provider) CanReissue() bool { return p.Hooks.Remint != nil }

func tokenURLSafe(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func digest(value string) string {
	s := sha256.Sum256([]byte(value))
	return hex.EncodeToString(s[:])
}

// -- what the store keeps ----------------------------------------------------------------------

// ClientInfo is a registered client, in the order the SDK writes it.
type ClientInfo struct {
	ResponseTypes           []string  `json:"response_types"`
	Scope                   *string   `json:"scope,omitempty"`
	ClientName              *string   `json:"client_name,omitempty"`
	ClientURI               *string   `json:"client_uri,omitempty"`
	LogoURI                 *string   `json:"logo_uri,omitempty"`
	Contacts                *[]string `json:"contacts,omitempty"`
	TosURI                  *string   `json:"tos_uri,omitempty"`
	PolicyURI               *string   `json:"policy_uri,omitempty"`
	JwksURI                 *string   `json:"jwks_uri,omitempty"`
	Jwks                    any       `json:"jwks,omitempty"`
	SoftwareID              *string   `json:"software_id,omitempty"`
	SoftwareVersion         *string   `json:"software_version,omitempty"`
	RedirectURIs            *[]string `json:"redirect_uris,omitempty"`
	TokenEndpointAuthMethod string    `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string  `json:"grant_types"`
	ApplicationType         string    `json:"application_type,omitempty"`
	ClientID                string    `json:"client_id"`
	ClientSecret            *string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        *int64    `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt   *int64    `json:"client_secret_expires_at,omitempty"`
}

// Params is what /authorize was asked.
type Params struct {
	State         *string  `json:"state"`
	Scopes        []string `json:"scopes"`
	CodeChallenge string   `json:"codeChallenge"`
	RedirectURI   string   `json:"redirectUri"`
	Explicit      bool     `json:"redirectUriProvidedExplicitly"`
	Resource      *string  `json:"resource"`
}

type pending struct {
	ClientID string `json:"clientId,omitempty"`
	Params   Params `json:"params"`
	Attempts int    `json:"attempts"`
	Done     bool   `json:"done,omitempty"`
}

type code struct {
	Code      string   `json:"code"`
	ClientID  string   `json:"clientId"`
	Scopes    []string `json:"scopes"`
	ExpiresAt float64  `json:"expiresAt"`
	Challenge string   `json:"codeChallenge"`
	Redirect  string   `json:"redirectUri"`
	Explicit  bool     `json:"redirectUriProvidedExplicitly"`
	Resource  *string  `json:"resource"`
}

type codeEntry struct {
	Code  code  `json:"code"`
	Grant Grant `json:"grant"`
}

type tokenEntry struct {
	ClientID  string   `json:"clientId"`
	Scopes    []string `json:"scopes"`
	Grant     Grant    `json:"grant"`
	Resource  *string  `json:"resource"`
	Refresh   string   `json:"refresh,omitempty"` // of an access token
	Access    string   `json:"access,omitempty"`  // of a refresh token
	ExpiresAt int64    `json:"expiresAt"`
}

// round is a sign-in in a browser that went somewhere: to the provider (oidc), a code by mail (mailed), or the link form.
type round struct {
	PendingID string  `json:"pendingId"`
	Verifier  string  `json:"verifier,omitempty"`
	Nonce     string  `json:"nonce,omitempty"`
	Relink    bool    `json:"relink,omitempty"`
	Cookie    string  `json:"cookie"`
	Browser   string  `json:"browser"`
	Email     string  `json:"email,omitempty"`
	Attempts  int     `json:"attempts"`
	Until     float64 `json:"until,omitempty"`
	CodeHash  string  `json:"code,omitempty"`
	Key       string  `json:"key,omitempty"`
	User      string  `json:"user,omitempty"`
}

type linkEntry struct {
	Grant Grant `json:"grant"`
}

func (p *Provider) client(id string) *ClientInfo {
	if id == "" {
		return nil
	}
	var c ClientInfo
	if !p.Store.Get("clients", id, &c) {
		return nil
	}
	return &c
}

// -- tokens ---------------------------------------------------------------------------------------

// Access is a token that let a request in.
type Access struct {
	Token    string
	ClientID string
	Grant    Grant
}

// forUs is the RFC 8707 audience check: the base URL or the MCP endpoint. Clients that sent no resource pass.
func (p *Provider) forUs(resource *string) bool {
	if resource == nil || *resource == "" {
		return true
	}
	r := strings.TrimRight(*resource, "/")
	return r == p.base || r == strings.TrimRight(p.base+"/mcp", "/")
}

func due(g Grant) bool {
	v, ok := g[expiresMarker]
	if !ok {
		return false
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	return err != nil || f-early <= float64(time.Now().Unix())
}

// LoadAccess is the access token's grant; nil when it isn't one, or ended.
func (p *Provider) LoadAccess(ctx context.Context, token string) *Access {
	var data tokenEntry
	if !p.Store.Get("access", token, &data) || !p.forUs(data.Resource) {
		return nil
	}
	grant := data.Grant
	if due(grant) {
		if grant = p.renewed(ctx, token); grant == nil {
			return nil
		}
	}
	return &Access{Token: token, ClientID: data.ClientID, Grant: grant}
}

// renewed is the grant with the app's credential renewed (login.app), or made again (credential.renew); nil when it
// can't be. A refusal of the app ends the pair, so the client's refresh fails and the person signs in again; an app that
// could not be reached leaves it, and the next call tries again.
func (p *Provider) renewed(ctx context.Context, token string) Grant {
	p.renewing.Lock()
	defer p.renewing.Unlock()
	var data tokenEntry
	if !p.Store.Get("access", token, &data) {
		return nil
	}
	grant := data.Grant
	if !due(grant) {
		return grant // another call renewed it meanwhile
	}
	if p.Hooks.Remint != nil {
		next := p.reminted(ctx, grant)
		if next == nil {
			return grant // used as it is: the app decides, and a refusal makes it again
		}
		if !p.regrant(token, data, next) {
			return nil
		}
		return next
	}
	next, keep := p.appRenewed(ctx, grant)
	if !keep {
		return nil
	}
	if next == nil {
		p.drop(token, data.Refresh)
		return nil
	}
	if !p.regrant(token, data, next) {
		return nil
	}
	return next
}

// reminted is the grant with its credential made again (credential.renew); nil when it couldn't be.
func (p *Provider) reminted(ctx context.Context, grant Grant) Grant {
	next, err := p.Hooks.Remint(ctx, grant)
	if err == nil {
		return next
	}
	if r, ok := err.(*Rejected); ok {
		p.log.Warn("the credential could not be made again: " + r.Msg)
	} else {
		p.log.Error("making the credential again failed: " + errKind(err))
	}
	return nil
}

// appRenewed is the grant with the app's credential renewed with its refresh token (login.app); nil when the app refused
// it or there is nothing to renew it with. keep is false when the app could not be asked: the pair stays as it is.
func (p *Provider) appRenewed(ctx context.Context, grant Grant) (Grant, bool) {
	app, isApp := p.Remote.(*AppClient)
	if p.Hooks.Renew == nil || !isApp || grant[refreshMarker] == "" {
		return nil, true
	}
	answer, err := app.Refresh(ctx, grant[refreshMarker])
	var next Grant
	if err == nil {
		next, err = p.Hooks.Renew(ctx, grant, answer)
	}
	if err == nil {
		return next, true
	}
	switch e := err.(type) {
	case *OidcError:
		p.log.Warn("the app's credential could not be renewed: " + e.Msg)
		return nil, e.Refused
	case *Rejected:
		p.log.Warn("the app's refresh answer is no use: " + e.Msg)
		return nil, true
	}
	p.log.Error("renewing the app's credential failed: " + errKind(err))
	return nil, false
}

// Reissue is the grant of an access token with its credential made again, after the app refused the one in refused
// (login.oidc.credential.renew); nil when it can't be. Two calls refused at once make it once.
func (p *Provider) Reissue(ctx context.Context, token string, refused Grant) Grant {
	if p.Hooks.Remint == nil {
		return nil
	}
	p.renewing.Lock()
	defer p.renewing.Unlock()
	var data tokenEntry
	if !p.Store.Get("access", token, &data) {
		return nil
	}
	if !maps.Equal(data.Grant, refused) {
		return data.Grant // another call made it again meanwhile
	}
	next, err := p.Hooks.Remint(ctx, data.Grant)
	if err != nil {
		if r, ok := err.(*Rejected); ok {
			p.log.Warn("the credential could not be made again: " + r.Msg)
		} else {
			p.log.Error("making the credential again failed: " + errKind(err))
		}
		return nil
	}
	if next != nil && !p.regrant(token, data, next) {
		return nil
	}
	return next
}

// regrant: the pair of an access token keeps grant from now on; its refresh token gives it to the next pair. False when
// the pair ended while the credential was being renewed (/revoke, or the refresh token rotated): it isn't written back.
func (p *Provider) regrant(token string, data tokenEntry, grant Grant) bool {
	p.counting.Lock() // /revoke and the rotation drop the pair under it
	defer p.counting.Unlock()
	var current tokenEntry
	if !p.Store.Get("access", token, &current) || current.Refresh != data.Refresh {
		return false
	}
	now := time.Now().Unix()
	data.Grant = grant
	_ = p.Store.Put("access", token, data, time.Duration(max(1, data.ExpiresAt-now))*time.Second)
	var pair tokenEntry
	if p.Store.Get("refresh", data.Refresh, &pair) {
		pair.Grant = grant
		_ = p.Store.Put("refresh", data.Refresh, pair, time.Duration(max(1, pair.ExpiresAt-now))*time.Second)
	}
	return true
}

// VerifyToken is a token's grant: ours, or a raw one static_tokens passes on.
func (p *Provider) VerifyToken(ctx context.Context, token string) *Access {
	if strings.HasPrefix(token, p.TokenPrefix) {
		// Ours, or a stale one of ours: never handed on as the service's credential.
		return p.LoadAccess(ctx, token)
	}
	if p.Hooks.VerifyStatic == nil {
		return nil
	}
	if g := p.Hooks.VerifyStatic(token); g != nil {
		return &Access{Token: token, ClientID: staticClient, Grant: g}
	}
	return nil
}

func (p *Provider) issue(clientID string, scopes []string, grant Grant, resource *string) map[string]any {
	access := p.TokenPrefix + tokenURLSafe(32)
	refresh := p.TokenPrefix + tokenURLSafe(32)
	now := time.Now().Unix()
	if scopes == nil {
		scopes = []string{}
	}
	_ = p.Store.Put("access", access, tokenEntry{ClientID: clientID, Scopes: scopes, Grant: grant, Resource: resource,
		Refresh: refresh, ExpiresAt: now + int64(accessTTL.Seconds())}, accessTTL)
	_ = p.Store.Put("refresh", refresh, tokenEntry{ClientID: clientID, Scopes: scopes, Grant: grant, Resource: resource,
		Access: access, ExpiresAt: now + int64(refreshTTL.Seconds())}, refreshTTL)
	out := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": int(accessTTL.Seconds()),
		grantRefreshToken: refresh}
	if s := strings.Join(scopes, " "); s != "" {
		out["scope"] = s
	}
	return out
}

func (p *Provider) drop(access, refresh string) {
	p.Store.Delete("access", access)
	p.Store.Delete("refresh", refresh)
}

// revoke drops a pair, and lets the config revoke what it made for it.
func (p *Provider) revoke(ctx context.Context, data tokenEntry, access, refresh string) {
	p.counting.Lock() // a renewal in flight sees the pair gone and doesn't write it back (regrant)
	p.drop(access, refresh)
	p.counting.Unlock()
	if p.Hooks.OnRevoke != nil && data.Grant["linked"] == "" { // a linked key is the next sign-in's
		if err := p.Hooks.OnRevoke(ctx, data.Grant); err != nil {
			// the pair is gone already; a failed clean-up only leaves a stray credential
			p.log.Error("on_revoke failed: " + errKind(err))
		}
	}
}

// errKind is an error as it may be logged: what kind it is, never its text, which may hold a value.
func errKind(err error) string {
	switch e := err.(type) {
	case *Rejected:
		return "LoginRejected"
	case *OidcError:
		return "OidcError"
	case interface{ Kind() string }:
		return e.Kind()
	}
	return kindError
}
