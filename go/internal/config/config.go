// Package config reads the service's configuration: a few environment variables, and one YAML file for everything else
// (config.py). The file says what Sesamcp stands in front of, what the sign-in page asks, how a sign-in is checked, and what
// is added to each request to the app. `${NAME}` in it is replaced from the environment when it's loaded, so secrets stay out
// of the file. See docs/configuration.md.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/marceltov/sesamcp/go/internal/mail"
	"github.com/marceltov/sesamcp/go/internal/pages"
	"github.com/marceltov/sesamcp/go/internal/urls"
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

// ParseUsers reads `name:hash` entries separated by whitespace (argon2 hashes contain commas, never spaces).
func ParseUsers(raw string) (map[string]string, []string, error) {
	users := map[string]string{}
	var order []string
	for _, entry := range strings.Fields(raw) {
		name, hashed, sep := strings.Cut(entry, ":")
		if !sep || name == "" || hashed == "" {
			short := []rune(entry)
			if len(short) > 12 {
				short = short[:12]
			}
			return nil, nil, errorf("login.users: %s… is not name:hash", pages.PyRepr(string(short)))
		}
		if _, ok := users[name]; !ok {
			order = append(order, name)
		}
		users[name] = hashed
	}
	return users, order, nil
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(\}|:-)`)

// substitute replaces `${NAME}` and, as in a shell, `${NAME:-default}` (for unset or empty; the default may hold another
// reference). A value from the environment is inserted as it is, never expanded again.
func substitute(text string, env map[string]string) (string, error) {
	var out strings.Builder
	at := 0
	for {
		m := envRef.FindStringSubmatchIndex(text[at:])
		if m == nil {
			break
		}
		out.WriteString(text[at : at+m[0]])
		name := text[at+m[2] : at+m[3]]
		closing := text[at+m[4] : at+m[5]]
		at += m[1]
		if closing == "}" {
			v, ok := env[name]
			if !ok {
				return "", errorf("the config file references ${%s}, which is not set", name)
			}
			out.WriteString(v)
			continue
		}
		end, depth := at, 1
		for depth > 0 && end < len(text) {
			switch text[end] {
			case '{':
				depth++
			case '}':
				depth--
			}
			end++
		}
		if depth > 0 {
			return "", errorf("the config file's ${%s:-… has no closing brace", name)
		}
		if v := env[name]; v != "" {
			out.WriteString(v)
		} else {
			d, err := substitute(text[at:end-1], env)
			if err != nil {
				return "", err
			}
			out.WriteString(d)
		}
		at = end
	}
	out.WriteString(text[at:])
	return out.String(), nil
}

type set map[string]bool

func setOf(names ...string) set {
	s := set{}
	for _, n := range names {
		s[n] = true
	}
	return s
}

func (s set) union(o set) set {
	out := set{}
	for k := range s {
		out[k] = true
	}
	for k := range o {
		out[k] = true
	}
	return out
}

func (s set) intersect(o set) set {
	out := set{}
	for k := range s {
		if o[k] {
			out[k] = true
		}
	}
	return out
}

func (s set) sorted() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Service) fieldNames() set {
	out := set{}
	for _, f := range s.Fields {
		out[f.Name] = true
	}
	return out
}

// FormWays is the variables each way through the form gives.
func (s *Service) FormWays() []set {
	every, login := s.fieldNames(), s.Login
	var ways []set
	if login.Verify != nil {
		if len(login.Verify.Fields) > 0 {
			ways = append(ways, setOf(login.Verify.Fields...))
		} else {
			ways = append(ways, every)
		}
	}
	if login.Exchange != nil {
		w := every
		if len(login.Exchange.Fields) > 0 {
			w = setOf(login.Exchange.Fields...)
		}
		ways = append(ways, w.union(login.Exchange.Taken()))
	}
	if len(ways) == 0 {
		ways = append(ways, every)
	}
	return ways
}

// FormGrantNames is what a sign-in through the form produces (also a key linked once).
func (s *Service) FormGrantNames() set {
	if s.Login.FormKind() == formUsers {
		return setOf("user") // never the password: the upstream doesn't need it
	}
	ways := s.FormWays()
	out := ways[0]
	for _, w := range ways[1:] {
		out = out.intersect(w)
	}
	return out
}

func (s *Service) oidcGrantNames() set {
	o := s.Login.Oidc
	if o.Link {
		return s.FormGrantNames().union(setOf("user"))
	}
	if o.Credential != nil {
		return setOf("user", o.Credential.Variable)
	}
	return setOf("user")
}

// GrantNames is the variables every grant holds, before `vars` are derived: with two ways in, only what both give.
func (s *Service) GrantNames() set {
	var ways []set
	if s.Login.FormKind() != "" {
		ways = append(ways, s.FormGrantNames())
	}
	if s.StaticTokens != "" {
		ways = append(ways, setOf(s.StaticTokens))
	}
	if s.Login.Oidc != nil {
		ways = append(ways, s.oidcGrantNames())
	}
	if s.Login.App != nil {
		w := set{}
		for _, p := range s.Login.App.Take {
			w[p.Key] = true
		}
		ways = append(ways, w)
	}
	if s.Login.Email != nil {
		if s.Login.Email.Link {
			ways = append(ways, s.FormGrantNames())
		} else {
			ways = append(ways, setOf(loginEmail))
		}
	}
	out := ways[0]
	for _, w := range ways[1:] {
		out = out.intersect(w)
	}
	return out
}

func (s *Service) varsDump() []any {
	out := make([]any, 0, len(s.Vars))
	for _, v := range s.Vars {
		out = append(out, v.Template)
	}
	return out
}

// GrantVariables is what a grant keeps: only the names the upstream headers, vars and revoke use (plus the user name).
func (s *Service) GrantVariables() set {
	used := set(MustPlaceholders(s.UpstreamHeaders)).union(MustPlaceholders(s.varsDump()))
	if s.Revoke != nil {
		used = used.union(MustPlaceholders(s.Revoke.dump()))
	}
	keep := used.intersect(s.GrantNames())
	if s.Login.FormKind() != "" {
		all := set{}
		for _, w := range s.FormWays() {
			all = all.union(w)
		}
		keep = keep.union(used.intersect(all))
	}
	if s.Login.Email != nil && !s.Login.Email.Link {
		keep[loginEmail] = true
	}
	if s.Login.FormKind() == formUsers || s.Login.Oidc != nil || s.Login.App != nil {
		keep["user"] = true
	}
	return keep
}

// UsesAccessToken is whether the credential request needs the provider's access token.
func (o *Oidc) UsesAccessToken() bool {
	return o.Credential != nil && MustPlaceholders(o.Credential.Request.dump())["access_token"]
}

// RevokeNeeds is what a grant must hold to be revoked: the revoke request's placeholders but the derived ones.
func (s *Service) RevokeNeeds() set {
	needed := set(MustPlaceholders(s.Revoke.dump()))
	for _, v := range s.Vars {
		delete(needed, v.Name)
	}
	return needed
}

// LoginInputs is what every exchange may use besides the form: the connecting app's name, today, four random hex digits.
var LoginInputs = setOf("client_name", "date", "random")

// CredentialInputs is what the credential request may use.
var CredentialInputs = setOf("access_token", "user")

func known(where string, value any, have set) error {
	names, err := Placeholders(value)
	if err != nil {
		return errorf("%s: %s", where, err)
	}
	var unknown []string
	for n := range names {
		if !have[n] {
			unknown = append(unknown, "{"+n+"}")
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		k := strings.Join(have.sorted(), ", ")
		if k == "" {
			k = "none"
		}
		return errorf("%s uses %s, which is not defined here (known: %s)", where, strings.Join(unknown, ", "), k)
	}
	return nil
}

// check is what the file's shape can't say: how its parts fit together.
func check(s *Service) error {
	for _, c := range []func(*Service) error{checkWays, checkAlone, checkUsers, checkFormParts, checkHeaders, checkPlaceholders,
		checkRequests} {
		if err := c(s); err != nil {
			return err
		}
	}
	return nil
}

// checkWays is login.oidc, login.app and login.email each on its own.
func checkWays(s *Service) error {
	login := &s.Login
	if o := login.Oidc; o != nil {
		if len(o.AllowedGroups) == 0 && len(o.AllowedUsers) == 0 {
			return errorf("login.oidc needs allowed_groups or allowed_users: otherwise everyone with an " +
				"account at the provider would get in")
		}
		if o.Link && login.FormKind() == "" {
			return errorf("login.oidc.link needs a form check (verify, exchange or users): the form is how " +
				"a key is linked once")
		}
		if o.Link && o.Credential != nil {
			return errorf("login.oidc: link and credential exclude each other (the credential comes from " +
				"the provider, or is linked once)")
		}
	}
	if a := login.App; a != nil {
		if len(a.AllowedGroups) == 0 && len(a.AllowedUsers) == 0 {
			return errorf("login.app needs allowed_groups or allowed_users: otherwise everyone with an account " +
				"at the app would get in")
		}
		if len(a.AllowedGroups) > 0 && a.Groups == "" {
			return errorf("login.app.allowed_groups needs groups: where the answer names the person's groups")
		}
	}
	if e := login.Email; e != nil {
		if e.Link && login.FormKind() == "" {
			return errorf("login.email.link needs a form check (verify, exchange or users): the form is how " +
				"a key is linked once")
		}
		if !e.Link && s.fieldNames()[loginEmail] {
			return errorf("with login.email no field may be called email: what somebody typed there would reach " +
				"the app as the address they proved")
		}
	}
	return nil
}

// checkAlone is what a sign-in without a form check may not have, and what a form needs.
func checkAlone(s *Service) error {
	login := &s.Login
	if login.FormKind() == "" {
		way := login.Kind()
		if len(s.Fields) > 0 {
			return errorf("%s", map[string]string{
				loginOIDC:  "fields can't be used with login.oidc alone: the provider asks who you are",
				loginApp:   "fields can't be used with login.app alone: the app asks who you are",
				loginEmail: "fields can't be used with login.email alone: the code says who you are"}[way])
		}
		if s.StaticTokens != "" {
			who := map[string]string{loginOIDC: "someone the provider signed in", loginApp: "someone the app signed in",
				loginEmail: "someone with a code"}[way]
			return errorf("static_tokens can't be used with login.%s alone: only %s may get through", way, who)
		}
	} else if len(s.Fields) == 0 {
		return errorf("fields is empty: the login form needs at least one field")
	}
	return nil
}

// checkUsers is login.users, and the login forms that rule out an OpenAPI upstream.
func checkUsers(s *Service) error {
	login := &s.Login
	if s.OpenAPI != nil && login.FormKind() == formUpstream {
		return errorf("login.upstream checks a login with the upstream MCP server; with openapi use login.verify")
	}
	if login.Kind() == formUsers {
		if s.StaticTokens != "" {
			return errorf("static_tokens can't be used with login.users: the upstream has no login of its " +
				"own, so a raw token would let anyone in")
		}
		users, order, err := ParseUsers(*login.Users)
		if err != nil {
			return err
		}
		if len(users) == 0 {
			return errorf("login.users holds no users")
		}
		for _, name := range order {
			if !strings.HasPrefix(users[name], "$argon2id$") {
				return errorf("login.users: the hash for %s is not argon2id (make one with `sesamcp hash`)", pages.PyRepr(name))
			}
		}
	}
	return nil
}

// checkFormParts is the fields login.verify and login.exchange name: the form's own, and none in both.
func checkFormParts(s *Service) error {
	login := &s.Login
	every := s.fieldNames()
	type part struct {
		way    string
		fields []string
	}
	var parts []part
	if login.Verify != nil {
		parts = append(parts, part{formVerify, login.Verify.Fields})
	}
	if login.Exchange != nil {
		parts = append(parts, part{formExchange, login.Exchange.Fields})
	}
	for _, p := range parts {
		var unknown []string
		for n := range setOf(p.fields...) {
			if !every[n] {
				unknown = append(unknown, n)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return errorf("login.%s.fields names %s, which is no field of the form", p.way, strings.Join(unknown, ", "))
		}
	}
	if len(parts) == 2 {
		if shared := setOf(parts[0].fields...).intersect(setOf(parts[1].fields...)); len(shared) > 0 {
			return errorf("login.verify and login.exchange both use %s: which one the person meant must show in the "+
				"fields they filled", strings.Join(shared.sorted(), ", "))
		}
	}
	return nil
}

// checkHeaders is openapi.headers: none may carry the person's credential.
func checkHeaders(s *Service) error {
	if s.OpenAPI != nil {
		headers := setOf("authorization")
		for _, p := range s.UpstreamHeaders {
			headers[strings.ToLower(p.Key)] = true
		}
		clash := set{}
		for _, h := range s.OpenAPI.HeaderNames {
			if headers[strings.ToLower(h)] {
				clash[strings.ToLower(h)] = true
			}
		}
		if len(clash) > 0 {
			return errorf("openapi.headers sets %s, which carries the person's credential", strings.Join(clash.sorted(), ", "))
		}
	}
	return nil
}

// checkPlaceholders is the placeholders of vars, upstream_headers and revoke: each one known where it is used.
func checkPlaceholders(s *Service) error {
	login := &s.Login
	have := s.GrantNames()
	for _, v := range s.Vars {
		if VarFunctions[v.Function] == nil {
			return errorf(`vars.%s: one of ['base64'] expected, e.g. {base64: "{user}:{token}"}`, v.Name)
		}
		if err := known("vars."+v.Name, v.Template, have); err != nil {
			return err
		}
		have = have.union(setOf(v.Name))
	}
	if err := known("upstream_headers", s.UpstreamHeaders, have); err != nil {
		return err
	}
	if s.Revoke != nil {
		// what only an exchange gave may be used too: a sign-in without it is not revoked
		all := have
		for _, w := range s.FormWays() {
			all = all.union(w)
		}
		if err := known("revoke", s.Revoke.dump(), all); err != nil {
			return err
		}
		if login.Verify != nil {
			minted := set{}
			if login.Exchange != nil {
				first := s.FormWays()[0]
				for k := range login.Exchange.Taken() {
					if !first[k] {
						minted[k] = true
					}
				}
			}
			if len(set(MustPlaceholders(s.Revoke.dump())).intersect(minted)) == 0 {
				return errorf("revoke would also revoke a key the person pasted: use a variable only " +
					"login.exchange takes, e.g. the new key's id")
			}
		}
	}
	return nil
}

// checkRequests is the placeholders of the requests the sign-ins make.
func checkRequests(s *Service) error {
	login := &s.Login
	every := s.fieldNames()
	if o := login.Oidc; o != nil && o.Credential != nil {
		if err := known("login.oidc.credential.request", o.Credential.Request.dump(), CredentialInputs); err != nil {
			return err
		}
		if o.Credential.Renew && o.UsesAccessToken() {
			return errorf("login.oidc.credential.renew: the request uses {access_token}, and the provider's access " +
				"token is never kept, so the credential can only be made at the sign-in; renew needs a " +
				"request with only {user}, the environment and literals")
		}
	}
	if e := login.Exchange; e != nil {
		h := every
		if len(e.Fields) > 0 {
			h = setOf(e.Fields...)
		}
		h = h.union(LoginInputs)
		for n, step := range e.Steps {
			if err := known(fmt.Sprintf("login.exchange.steps.%d.request", n), step.Request.dump(), h); err != nil {
				return err
			}
			for _, p := range step.Take {
				h = h.union(setOf(p.Key))
			}
		}
	}
	if v := login.Verify; v != nil {
		h := every
		if len(v.Fields) > 0 {
			h = setOf(v.Fields...)
		}
		if err := known("login.verify.request", v.Request.dump(), h); err != nil {
			return err
		}
	}
	return nil
}

// strerror is an OS error as Python's strerror says it.
func strerror(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		s := errno.Error()
		return strings.ToUpper(s[:1]) + s[1:]
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "No such file or directory"
	}
	return "cannot be read"
}

// LoadService reads and checks the config file.
func LoadService(path string, env map[string]string) (*Service, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, errorf("can't read the config file %s (SESAMCP_CONFIG): %s", path, strerror(err))
	}
	substituted, err := substitute(string(text), env)
	if err != nil {
		return nil, err
	}
	data, err := parseYAML([]byte(substituted))
	if err != nil {
		return nil, errorf("%s %s", path, err)
	}
	if data == nil {
		data = &Map{Values: map[string]any{}}
	}
	d := &decoder{base: filepath.Dir(path)}
	s := d.service(data)
	if len(d.errs) > 0 {
		return nil, errorf("%s: %s", path, strings.Join(d.errs, "; "))
	}
	if err := check(s); err != nil {
		return nil, err
	}
	return s, nil
}

// LoadProxyHops is how many proxies stand before the service (MCP_PROXY_HOPS).
func LoadProxyHops(env map[string]string) (int, error) {
	raw := strings.TrimSpace(env["MCP_PROXY_HOPS"])
	if raw == "" {
		raw = "1"
	}
	if len(raw) != 1 || raw[0] < '1' || raw[0] > '9' {
		return 0, errorf("MCP_PROXY_HOPS must be a number from 1 to 9, got %s", pages.PyRepr(raw))
	}
	return int(raw[0] - '0'), nil
}

func required(env map[string]string, name, why string) (string, error) {
	v := strings.TrimSpace(env[name])
	if v == "" {
		return "", errorf("%s is not set: %s", name, why)
	}
	return v, nil
}

// issuerProblem is the MCP SDK's validate_issuer_url: https, but http for localhost; no query, no fragment.
func issuerProblem(base string) string {
	u, ok := urls.HTTPURL(base)
	if !ok {
		return "Input should be a valid URL"
	}
	s, _ := urls.Parse(u)
	host := s.Hostname()
	if s.Scheme != "https" && host != "localhost" && !strings.HasPrefix(host, "127.0.0.1") {
		return "Issuer URL must be HTTPS"
	}
	if s.Fragment != "" {
		return "Issuer URL must not have a fragment"
	}
	if s.Query != "" {
		return "Issuer URL must not have a query string"
	}
	return ""
}

// Load is the whole configuration.
func Load(env map[string]string) (*Config, error) {
	base, err := required(env, "MCP_BASE_URL", "the proxy's public URL, which is also the OAuth issuer, e.g. https://mcp.example.com")
	if err != nil {
		return nil, err
	}
	base = strings.TrimRight(base, "/")
	if p := issuerProblem(base); p != "" {
		return nil, errorf("MCP_BASE_URL=%s is not a valid OAuth issuer (https, no query or fragment; plain http only for localhost): %s",
			pages.PyRepr(base), p)
	}
	secret, err := required(env, "MCP_OAUTH_SECRET", "it encrypts the stored logins; generate one with `openssl rand -hex 32`")
	if err != nil {
		return nil, err
	}
	rawPort := strings.TrimSpace(env["MCP_PORT"])
	if rawPort == "" {
		rawPort = "8081"
	}
	port, ok := pyInt(rawPort)
	if !ok {
		return nil, errorf("MCP_PORT must be an integer, got %s", pages.PyRepr(rawPort))
	}
	path := strings.TrimSpace(env["SESAMCP_CONFIG"])
	if path == "" {
		path = "/config/sesamcp.yaml"
	}
	s, err := LoadService(path, env)
	if err != nil {
		return nil, err
	}
	hops, err := LoadProxyHops(env)
	if err != nil {
		return nil, err
	}
	return &Config{Service: s, BaseURL: base, OAuthSecret: secret, Port: port, ProxyHops: hops}, nil
}

// pyInt is Python's int() of a text: an optional sign, digits and single underscores between them.
func pyInt(s string) (int, bool) {
	neg := false
	if s != "" && (s[0] == '+' || s[0] == '-') {
		neg, s = s[0] == '-', s[1:]
	}
	if s == "" || s[0] == '_' || s[len(s)-1] == '_' || strings.Contains(s, "__") {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c == '_' {
			continue
		}
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
		if n > 1<<31 {
			return 0, false
		}
	}
	if neg {
		n = -n
	}
	return n, true
}

// mimeTypes are the image types a logo may have, by extension, as Python's mimetypes knows them.
var mimeTypes = map[string]string{
	".svg": "image/svg+xml", ".png": "image/png", ".jpg": mimeJPEG, ".jpeg": mimeJPEG, ".jpe": mimeJPEG,
	".gif": "image/gif", ".webp": "image/webp", ".ico": "image/vnd.microsoft.icon", ".bmp": "image/bmp",
	".avif": "image/avif", ".tif": "image/tiff", ".tiff": "image/tiff", ".heic": "image/heic", ".heif": "image/heif",
}

func readLogo(path string) (string, error) {
	kind := mimeTypes[strings.ToLower(filepath.Ext(path))]
	if kind == "" {
		return "", fmt.Errorf("logo %s is not an image file (.svg, .png, …)", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("can't read the logo %s: %s", path, strerror(err))
	}
	return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString(data), nil
}

// CheckMail is the email section's own checks, shared with the sign-in.
func CheckMail(e *Email) error {
	if len(e.Allowed) == 0 {
		return errors.New("allowed is empty: nobody could sign in")
	}
	for _, a := range e.Allowed {
		if mail.AllowedEntry(a) == "" {
			return fmt.Errorf("allowed: %s is no address and no @domain", pages.PyRepr(a))
		}
	}
	if err := mail.CheckFrom(e.Sender); err != nil {
		return err
	}
	_, err := mail.ParseSmtp(e.Smtp)
	return err
}
