// Package service is the HTTP server (app.py): the sign-in, the gate on /mcp, /health and /favicon.ico. In proxy mode it stands in
// front of an existing MCP server, and every request is forwarded with the person's credential added; in OpenAPI mode the MCP
// server is package tools, with the tools generated from the app's spec.
package service

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/marceltov/sesamcp/go/internal/config"
	"github.com/marceltov/sesamcp/go/internal/login"
	"github.com/marceltov/sesamcp/go/internal/mail"
	"github.com/marceltov/sesamcp/go/internal/openapi"
	"github.com/marceltov/sesamcp/go/internal/proxy"
	"github.com/marceltov/sesamcp/go/internal/signin"
	"github.com/marceltov/sesamcp/go/internal/store"
	"github.com/marceltov/sesamcp/go/internal/tools"
	"github.com/marceltov/sesamcp/go/internal/uploads"
	"github.com/marceltov/sesamcp/go/internal/urls"
)

// MCPPath is where the MCP endpoint is.
const MCPPath = "/mcp"

// Version is the version the MCP server says it is (set at build time).
var Version = "dev"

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

// New builds the service of a config; its store is under dataDir/go. env is the process's environment.
func New(c *config.Config, dataDir string, env map[string]string, log *slog.Logger) (*Service, error) {
	s := c.Service
	var server *tools.Server
	if s.OpenAPI != nil {
		var err error
		if server, err = openTools(c, dataDir, env, log); err != nil {
			// Whoever connects is told why, by the error server, instead of the service dying opaquely.
			fmt.Fprintf(os.Stderr, "sesamcp: %s\n", err)
			return errorService(s, err), nil
		}
	}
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
	mux := http.NewServeMux()
	var mcpHandler func(http.ResponseWriter, *http.Request, *signin.Access)
	if server != nil {
		server.Bind(sign.HeadersFor, provider)
		mcpHandler = toolsHandler(server, env)
		uploadRoutes(mux, server, provider)
		mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { okText(w) })
	} else {
		mcpHandler = forwarder(s, upstream, sign, provider, log).Serve
		mux.HandleFunc("/health", healthCheck(s.Health, upstream))
	}
	provider.Routes(mux)
	base := strings.TrimRight(provider.Issuer(), "/")
	metadataURL := base + "/.well-known/oauth-protected-resource" + MCPPath
	mux.HandleFunc("/.well-known/oauth-protected-resource"+MCPPath, protectedResource(base+MCPPath, provider.Issuer()))
	mux.HandleFunc("/favicon.ico", favicon(s.Favicon))
	mux.Handle(MCPPath, gate(provider, metadataURL, mcpHandler))
	origin := strings.ToLower(urls.Origin(c.BaseURL))
	handler := front(mux, origin)
	return &Service{Handler: handler, Store: st, Provider: provider}, nil
}

// forwarder is proxy mode's MCP server: the upstream's, with the person's credential added.
func forwarder(s *config.Service, upstream *http.Client, sign *login.Service, provider *signin.Provider, log *slog.Logger) *proxy.Forwarder {
	f := &proxy.Forwarder{Client: upstream, Upstream: s.Upstream, HeadersFor: sign.HeadersFor, Instructions: s.Instructions, Log: log}
	if provider.CanReissue() {
		f.Reissue = provider.Reissue
	}
	return f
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

// uploadRoutes are OpenAPI mode's upload endpoints: the upload tool's (POST, with a bearer token if there is one) and the
// one a file is sent to.
func uploadRoutes(mux *http.ServeMux, server *tools.Server, provider *signin.Provider) {
	mux.HandleFunc(tools.UploadPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var access *signin.Access
		if h := r.Header.Get("Authorization"); len(h) >= 7 && strings.EqualFold(h[:7], "bearer ") {
			access = provider.VerifyToken(r.Context(), h[7:])
		}
		server.Upload(w, r, access)
	})
	if up := server.Files(); up != nil {
		mux.HandleFunc(uploads.Path+"/", up.Receive)
	}
}

// protectedResource answers the protected resource metadata of /mcp (RFC 9728).
func protectedResource(resource, issuer string) http.HandlerFunc {
	return signin.CORS(func(w http.ResponseWriter, r *http.Request) {
		metadata := &oauthex.ProtectedResourceMetadata{Resource: resource, AuthorizationServers: []string{issuer},
			ScopesSupported: []string{}, BearerMethodsSupported: []string{"header"}}
		signin.WriteJSON(w, 200, metadata, "Cache-Control", "public, max-age=3600")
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

// gate lets a request with a valid token through to the MCP server: the SDK's bearer middleware, with the provider as its
// verifier (opaque tokens, looked up in the store and checked against their connection at each call).
func gate(provider *signin.Provider, metadataURL string, serve func(http.ResponseWriter, *http.Request, *signin.Access)) http.Handler {
	verify := func(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		access := provider.VerifyToken(ctx, token)
		if access == nil {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: access.ClientID, Extra: map[string]any{"access": access}}, nil
	}
	bearer := auth.RequireBearerToken(verify, &auth.RequireBearerTokenOptions{ResourceMetadataURL: metadataURL,
		AllowMissingExpiration: true}) // the provider checks a token's age itself
	inner := bearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		access, _ := auth.TokenInfoFromContext(r.Context()).Extra["access"].(*signin.Access)
		serve(w, r, access)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodDelete && r.Method != http.MethodHead {
			methodNotAllowed(w, "GET, POST, DELETE")
			return
		}
		inner.ServeHTTP(w, r)
	})
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", "18")
	w.WriteHeader(http.StatusMethodNotAllowed)
	_, _ = w.Write([]byte("Method Not Allowed"))
}

func okText(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", "2")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func specClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	return &http.Client{Transport: t, Timeout: 30 * time.Second}
}

// appClient is the client of OpenAPI mode's calls: redirects are the app's answer, followed they could take the credential
// elsewhere.
func appClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableCompression = false
	return &http.Client{Transport: t, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// openTools loads the spec and makes the tools of OpenAPI mode.
func openTools(c *config.Config, dataDir string, env map[string]string, log *slog.Logger) (*tools.Server, error) {
	o := c.Service.OpenAPI
	opts := &tools.Options{Service: c.Service, Toolsets: env["MCP_TOOLSETS"], Version: Version,
		Log: func(m string) { log.Warn(m) }, Client: appClient(),
		Specs: &openapi.Fetcher{Client: specClient(), Sleep: time.Sleep}}
	if len(o.FetchHosts) > 0 {
		opts.Downloads = &openapi.Downloader{Hosts: o.FetchHosts, Limit: int(o.MaxUploadBytes), Private: o.FetchPrivate}
	}
	files, err := uploads.Open(filepath.Join(dataDir, "uploads"), c.BaseURL, o.MaxUploadBytes)
	if err != nil {
		return nil, err
	}
	opts.Uploads = files
	return tools.New(opts)
}

// allowedHost says whether a request's Host is one MCP_ALLOWED_HOSTS names (`host:*` for any port); nil allows every host.
func allowedHost(allowed []string, host string) bool {
	if allowed == nil {
		return true
	}
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	for _, a := range allowed {
		if a == host || (strings.HasSuffix(a, ":*") && strings.TrimSuffix(a, ":*") == name) {
			return true
		}
	}
	return false
}

func allowedHosts(env map[string]string) []string {
	var out []string
	for _, h := range strings.Split(env["MCP_ALLOWED_HOSTS"], ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// toolsHandler is OpenAPI mode's MCP endpoint: the SDK's, stateless, behind the gate, whose TokenInfo carries the caller's access
// to the tools.
func toolsHandler(server *tools.Server, env map[string]string) func(http.ResponseWriter, *http.Request, *signin.Access) {
	hosts := allowedHosts(env)
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server.MCP },
		&mcp.StreamableHTTPOptions{Stateless: true, DisableLocalhostProtection: true})
	return func(w http.ResponseWriter, r *http.Request, _ *signin.Access) {
		if !allowedHost(hosts, r.Host) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusMisdirectedRequest)
			_, _ = w.Write([]byte("Invalid Host header"))
			return
		}
		sdk.ServeHTTP(w, r)
	}
}

// errorService is the service of a config whose tools can't be made: /health, and an MCP endpoint without a sign-in whose one
// tool says why.
func errorService(s *config.Service, err error) *Service {
	name := s.ServiceName + " MCP"
	if s.OpenAPI.Name != "" {
		name = s.OpenAPI.Name
	}
	server := tools.ErrorServer(name, Version, err)
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, DisableLocalhostProtection: true})
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { okText(w) })
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, _ *http.Request) { signin.Empty(w, 404) })
	mux.Handle(MCPPath, sdk)
	return &Service{Handler: mux}
}
