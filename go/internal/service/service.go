// Package service is the HTTP server proxy mode is (app.py): the sign-in, the gate on /mcp, /health and /favicon.ico in front
// of an existing MCP server; every request is forwarded with the person's credential added.
package service

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/marceltov/sesamcp/go/internal/config"
	"github.com/marceltov/sesamcp/go/internal/login"
	"github.com/marceltov/sesamcp/go/internal/mail"
	"github.com/marceltov/sesamcp/go/internal/proxy"
	"github.com/marceltov/sesamcp/go/internal/signin"
	"github.com/marceltov/sesamcp/go/internal/store"
	"github.com/marceltov/sesamcp/go/internal/urls"
)

// MCPPath is where the MCP endpoint is.
const MCPPath = "/mcp"

// Service is the running service.
type Service struct {
	Handler  http.Handler
	Store    *store.Store
	Provider *signin.Provider
}

func upstreamClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableCompression = true // what the client accepts, and what the upstream sends, pass as they are
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	t.MaxIdleConnsPerHost = 32
	t.ResponseHeaderTimeout = 0 // no total timeout: event streams and long tool calls stay open as long as the upstream keeps them
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func loginClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	return &http.Client{Transport: t, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// mailer sends codes in the background, a few at a time: how long it takes, or that it failed, would tell who is allowed.
type mailer struct {
	service, sender string
	smtp            mail.Smtp
	slots           chan struct{}
	log             *slog.Logger
	wg              sync.WaitGroup
}

func (m *mailer) post(address, code, client string) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.slots <- struct{}{}
		defer func() { <-m.slots }()
		message := mail.Compose(m.service, client, code, m.sender, address)
		if err := mail.Send(m.smtp, m.sender, address, message); err != nil {
			kind := "SMTPException"
			if e, ok := err.(*mail.Error); ok {
				kind = e.Error()
			}
			m.log.Error("a sign-in mail could not be sent: " + kind) // never the address
		}
	}()
}

// New builds the service of a config; its store is under dataDir/go.
func New(c *config.Config, dataDir string, log *slog.Logger) (*Service, error) {
	s := c.Service
	st, err := store.Open(filepath.Join(dataDir, "go"), c.OAuthSecret)
	if err != nil {
		return nil, err
	}
	upstream := upstreamClient()
	sign := login.New(s, c.OAuthSecret, loginClient())
	if s.Login.FormKind() == "upstream" {
		sign.Client = upstream
	}
	opts := signin.Options{BaseURL: c.BaseURL, Store: st, ServiceName: s.ServiceName, TokenPrefix: login.TokenPrefix,
		Hooks: sign.Hooks(), Theme: s.Theme, ProxyHops: c.ProxyHops}
	signinWays(&opts, s, log)
	provider := signin.New(opts)
	forwarder := &proxy.Forwarder{Client: upstream, Upstream: s.Upstream, HeadersFor: sign.HeadersFor,
		Instructions: s.Instructions, Log: log}
	if provider.CanReissue() {
		forwarder.Reissue = provider.Reissue
	}
	mux := http.NewServeMux()
	provider.Routes(mux)
	base := strings.TrimRight(provider.Issuer(), "/")
	metadataURL := base + "/.well-known/oauth-protected-resource" + MCPPath
	mux.HandleFunc("/.well-known/oauth-protected-resource"+MCPPath, protectedResource(base+MCPPath, provider.Issuer()))
	mux.HandleFunc("/health", healthCheck(s.Health, upstream))
	mux.HandleFunc("/favicon.ico", favicon(s.Favicon))
	gate := &gate{provider: provider, forwarder: forwarder, metadataURL: metadataURL}
	mux.Handle(MCPPath, gate)
	origin := strings.ToLower(urls.Origin(c.BaseURL))
	handler := front(mux, origin)
	return &Service{Handler: handler, Store: st, Provider: provider}, nil
}

// signinWays is the ways in the config has besides the form: its fields, the provider or the app, and the code by email.
func signinWays(opts *signin.Options, s *config.Service, log *slog.Logger) {
	for _, f := range s.Fields {
		opts.Fields = append(opts.Fields, f.Field)
	}
	if o := s.Login.Oidc; o != nil {
		opts.Remote = signin.NewOidcClient(&signin.OidcLogin{Issuer: o.Issuer, ClientID: o.ClientID, ClientSecret: o.ClientSecret,
			Label: o.Name, Scopes: o.Scopes, VerifyTLS: o.VerifyTLS, PassAccess: o.UsesAccessToken()})
		if s.Login.FormKind() == "" {
			opts.Hooks.CheckLogin = nil
		}
	}
	if a := s.Login.App; a != nil {
		opts.Remote = signin.NewAppClient(&signin.AppLogin{AuthorizeURL: a.AuthorizeURL, TokenURL: a.TokenURL, ClientID: a.ClientID,
			ClientSecret: a.ClientSecret, TokenStyle: a.TokenStyle, Label: a.Name, Scopes: a.Scopes, VerifyTLS: a.VerifyTLS})
	}
	if e := s.Login.Email; e != nil {
		smtp, _ := mail.ParseSmtp(e.Smtp)
		m := &mailer{service: s.ServiceName, sender: e.Sender, smtp: smtp, slots: make(chan struct{}, 4), log: log}
		allowed := map[string]bool{}
		for _, a := range e.Allowed {
			allowed[mail.AllowedEntry(a)] = true
		}
		opts.Email = &signin.EmailLogin{Allowed: allowed, Link: e.Link, Post: m.post}
	}
}

// protectedResource answers the protected resource metadata of /mcp (RFC 9728).
func protectedResource(resource, issuer string) http.HandlerFunc {
	type prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
		BearerMethods        []string `json:"bearer_methods_supported"`
	}
	return signin.CORS(func(w http.ResponseWriter, r *http.Request) {
		signin.WriteJSON(w, 200, prm{resource, []string{issuer}, []string{}, []string{"header"}},
			"Cache-Control", "public, max-age=3600")
	}, "GET, OPTIONS")
}

// favicon sends clients that take a connector's icon from its domain's favicon to the upstream app's.
func favicon(to string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if to == "" {
			signin.Empty(w, 404)
			return
		}
		signin.Redirect(w, to, 302)
	}
}

// healthCheck answers /health: ok, and with a health URL whether the upstream answers it.
func healthCheck(healthURL string, upstream *http.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if healthURL == "" {
			signin.WriteJSON(w, 200, map[string]string{"status": "ok"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		ok := false
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil); err == nil {
			if resp, err := upstream.Do(req); err == nil {
				resp.Body.Close()
				ok = resp.StatusCode >= 200 && resp.StatusCode < 300
			}
		}
		state := "unreachable"
		if ok {
			state = "ok"
		}
		type health struct {
			Status   string `json:"status"`
			Upstream string `json:"upstream"`
		}
		signin.WriteJSON(w, 200, health{"ok", state})
	}
}

// front is in front of every route: the origin check of the MCP endpoint, a raw token made a bearer token, and
// Starlette's 404.
func front(mux *http.ServeMux, origin string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == MCPPath || strings.HasPrefix(r.URL.Path, MCPPath+"/") {
			// A page of another site can't drive the MCP endpoint, whatever token it holds. A request without an Origin
			// passes; one with another origin than ours, null included, is refused before any token is read.
			if values, ok := r.Header["Origin"]; ok && len(values) > 0 && strings.ToLower(values[0]) != origin {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32600,"message":"forbidden origin"}}`))
				return
			}
		}
		// A raw token without a scheme (as ETAPI clients send it) is a bearer token.
		if v := strings.TrimSpace(r.Header.Get("Authorization")); v != "" && !strings.Contains(v, " ") {
			r.Header.Set("Authorization", "Bearer "+v)
		}
		h, pattern := mux.Handler(r)
		if pattern == "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Length", "9")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("Not Found"))
			return
		}
		h.ServeHTTP(w, r)
	}
}

const invalidToken = "Authentication failed. The provided bearer token is invalid, expired, or no longer recognized by the server. " +
	"To resolve: clear authentication tokens in your MCP client and reconnect. Your client should automatically re-register " +
	"and obtain new tokens."

type gate struct {
	provider    *signin.Provider
	forwarder   *proxy.Forwarder
	metadataURL string
}

// ServeHTTP lets a request with a valid token through to the upstream, as the SDK's RequireAuthMiddleware does.
func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodDelete && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, POST, DELETE")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", "18")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("Method Not Allowed"))
		return
	}
	header := r.Header.Get("Authorization")
	var access *signin.Access
	bearer := len(header) >= 7 && strings.EqualFold(header[:7], "bearer ")
	if bearer {
		access = g.provider.VerifyToken(r.Context(), header[7:])
	}
	if access == nil {
		if !bearer {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+g.metadataURL+`"`)
			signin.Empty(w, 401)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="`+invalidToken+
			`", resource_metadata="`+g.metadataURL+`"`)
		body := `{"error": "invalid_token", "error_description": "` + invalidToken + `"}`
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", itoa(len(body)))
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(body))
		return
	}
	g.forwarder.Serve(w, r, access)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
