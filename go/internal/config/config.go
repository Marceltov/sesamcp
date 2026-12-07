// Package config reads the service's configuration: a few environment variables, and one YAML file for everything else
// (config.py). The file says what Sesamcp stands in front of, what the sign-in page asks, how a sign-in is checked, and what
// is added to each request to the app. `${NAME}` in it is replaced from the environment when it's loaded, so secrets stay out
// of the file. See docs/configuration.md.
package config

import (
	"fmt"

	"github.com/marceltov/sesamcp/go/internal/pages"
)

// Error is a config that can't be used; its text says why, never a value that may be a secret.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func errorf(format string, a ...any) error { return &Error{fmt.Sprintf(format, a...)} }

// HTTPRequest is one request the config describes, with placeholders.
type HTTPRequest struct {
	Method  string
	URL     string
	Headers Pairs
	JSON    *Map // nil: no body
}

// dump is what the request's placeholders are read from (pydantic's model_dump).
func (r *HTTPRequest) dump() []any {
	out := []any{r.Method, r.URL, r.Headers}
	if r.JSON != nil {
		out = append(out, r.JSON)
	}
	return out
}

// Step is one request of an exchange and what its answer gives: variable -> dotted path.
type Step struct {
	Request HTTPRequest
	Take    Pairs
}

// Exchange trades the form's values for a credential in one or more requests.
type Exchange struct {
	Steps    []Step
	Fields   []string
	Optional []string
	Error    string
	Reason   []string
}

// Taken is every variable the steps take.
func (e *Exchange) Taken() map[string]bool {
	out := map[string]bool{}
	for _, s := range e.Steps {
		for _, p := range s.Take {
			out[p.Key] = true
		}
	}
	return out
}

// Verify checks a pasted credential with one request.
type Verify struct {
	Request HTTPRequest
	Fields  []string
	Error   string
	Reason  []string
}

// Credential is the request that, after the sign-in, makes the upstream's credential.
type Credential struct {
	Request  HTTPRequest
	Token    string
	Variable string
	Renew    bool
}

// Oidc is a sign-in at an OpenID Connect provider.
type Oidc struct {
	Issuer, ClientID, ClientSecret, Name string
	HasSecret                            bool
	Scopes                               []string
	UserClaim                            string
	AllowedGroups, AllowedUsers          []string
	VerifyTLS                            bool
	Credential                           *Credential
	Link                                 bool
}

// App is an app that is its own authorization server.
type App struct {
	AuthorizeURL, TokenURL, TokenStyle string
	ClientID, ClientSecret, Name       string
	HasSecret                          bool
	Scopes                             []string
	Take                               Pairs
	Groups                             string
	AllowedGroups, AllowedUsers        []string
	VerifyTLS                          bool
}

// CredentialTake is take without user: where the credential is.
func (a *App) CredentialTake() Pairs {
	var out Pairs
	for _, p := range a.Take {
		if p.Key != "user" {
			out = append(out, p)
		}
	}
	return out
}

// Email is a code by email.
type Email struct {
	Allowed []string
	Sender  string
	Smtp    string
	Link    bool
}

// FormKinds are the form's checks, in their order.
var FormKinds = []string{formUsers, formUpstream, formExchange, formVerify}

// Login is how a person signs in.
type Login struct {
	Users    *string
	Upstream *Map
	Exchange *Exchange
	Verify   *Verify
	Oidc     *Oidc
	App      *App
	Email    *Email
}

func (l *Login) has(kind string) bool {
	switch kind {
	case formUsers:
		return l.Users != nil
	case formUpstream:
		return l.Upstream != nil
	case formExchange:
		return l.Exchange != nil
	case formVerify:
		return l.Verify != nil
	case loginOIDC:
		return l.Oidc != nil
	case loginApp:
		return l.App != nil
	case loginEmail:
		return l.Email != nil
	}
	return false
}

// FormKind is how the form is checked; "" when a provider is the only way in.
func (l *Login) FormKind() string {
	for _, k := range FormKinds {
		if l.has(k) {
			return k
		}
	}
	return ""
}

// Kind is the form's check, or oidc, app or email when there is no form.
func (l *Login) Kind() string {
	if k := l.FormKind(); k != "" {
		return k
	}
	if l.Oidc != nil {
		return loginOIDC
	}
	if l.App != nil {
		return loginApp
	}
	return loginEmail
}

// Ways is every way in the config has, in the order `sesamcp check` names them.
func (l *Login) Ways() []string {
	var out []string
	for _, k := range append(append([]string{}, FormKinds...), loginOIDC, loginApp, loginEmail) {
		if l.has(k) {
			out = append(out, k)
		}
	}
	return out
}

// FormField is one field of the sign-in form.
type FormField struct {
	pages.Field
	Trim *bool
}

// Var is a derived variable: {name: {function: template}}.
type Var struct{ Name, Function, Template string }

// OpenAPI is what the config says of OpenAPI mode: the spec, where calls go, and which operations become tools.
type OpenAPI struct {
	Spec           SpecSource
	APIURL         string
	Name           string   // "": "<service_name> MCP"
	Toolsets       []string // nil: all
	HasToolsets    bool
	ToolsetPrefix  string
	NeverExposed   []string
	Guides         Pairs
	Overlays       []string // absolute
	HeaderNames    []string
	Headers        []SpecHeader
	MaxFileBytes   int64
	MaxUploadBytes int64
	FetchHosts     []string // lower-case
	FetchPrivate   bool
	ReadOnly       []string
	Destructive    []string
	NotDestructive []string
	OpenWorld      []string
	Discovery      bool
	Direct         []string
	Remove         []string
	Mask           []Mask
}

// SpecSource is where the spec comes from; files are absolute.
type SpecSource struct {
	URL, File, VersionURL, VersionField, VersionHeader, Template, Bundled string
	Wait                                                                  float64
}

// SpecHeader is a header on every call: its value, and Match when part of a spec value replaces each {spec.…}.
type SpecHeader struct {
	Name, Value, Match string
	Pattern            bool
}

// Mask is a field masked but for its first and last characters.
type Mask struct {
	Name        string
	First, Last int
}

// Icon is an icon of the MCP server.
type Icon struct {
	Src, MimeType string
	Sizes         []string
}

// Service is the config file.
type Service struct {
	ServiceName     string
	Upstream        string
	HasUpstream     bool
	OpenAPI         *OpenAPI
	Instructions    *string
	Fields          []FormField
	Theme           *pages.Theme
	Favicon         string
	Icons           []Icon
	PermissionHint  string
	Login           Login
	Messages        Pairs
	Revoke          *HTTPRequest
	StaticTokens    string
	Vars            []Var
	UpstreamHeaders Pairs
	Health          string
}

// Config is the environment and the file.
type Config struct {
	Service     *Service
	BaseURL     string
	OAuthSecret string
	Port        int
	ProxyHops   int
}
