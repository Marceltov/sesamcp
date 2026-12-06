package signin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/marceltov/sesamcp/go/internal/urls"
)

// WriteJSON answers with compact JSON, as Starlette's JSONResponse and pydantic write it.
func WriteJSON(w http.ResponseWriter, status int, v any, headers ...string) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	body := bytes.TrimRight(b.Bytes(), "\n")
	for i := 0; i+1 < len(headers); i += 2 {
		w.Header().Set(headers[i], headers[i+1])
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// Empty answers with a status and nothing else.
func Empty(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

// Redirect answers with a redirect, as Starlette's RedirectResponse does.
func Redirect(w http.ResponseWriter, to string, status int) {
	w.Header().Set("Location", quoteURL(to))
	Empty(w, status)
}

// quoteURL is Starlette's quote(url, safe=":/%#?=@[]!$&'()*+,;").
func quoteURL(s string) string {
	const safe = ":/%#?=@[]!$&'()*+,;" + "_.-~"
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(safe, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// CORS lets a page on another site read the answer, as the SDK's cors_middleware does.
func CORS(h http.HandlerFunc, methods string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", methods)
			w.Header().Set("Access-Control-Max-Age", "600")
			w.Header().Set("Access-Control-Allow-Headers", "Accept, Accept-Language, Content-Language, Content-Type, mcp-protocol-version")
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Length", "2")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		h(w, r)
	}
}

// Metadata is the authorization server's document (RFC 8414), with the RFC 9207 flag.
func (p *Provider) Metadata() any {
	//nolint:tagliatelle // RFC 8414 names these fields
	type metadata struct {
		Issuer                        string   `json:"issuer"`
		AuthorizationEndpoint         string   `json:"authorization_endpoint"`
		TokenEndpoint                 string   `json:"token_endpoint"`
		RegistrationEndpoint          string   `json:"registration_endpoint"`
		ResponseTypes                 []string `json:"response_types_supported"`
		GrantTypes                    []string `json:"grant_types_supported"`
		TokenAuthMethods              []string `json:"token_endpoint_auth_methods_supported"`
		RevocationEndpoint            string   `json:"revocation_endpoint"`
		RevocationAuthMethods         []string `json:"revocation_endpoint_auth_methods_supported"`
		CodeChallengeMethods          []string `json:"code_challenge_methods_supported"`
		AuthorizationResponseIssParam bool     `json:"authorization_response_iss_parameter_supported"`
	}
	methods := []string{authNone, authClientSecretPost, authClientSecretBasic}
	return metadata{p.issuer, p.base + "/authorize", p.base + "/token", p.base + "/register", []string{paramCode},
		[]string{grantAuthorizationCode, grantRefreshToken}, methods, p.base + "/revoke", methods, []string{pkceS256}, true}
}

func (p *Provider) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodOptions {
		Empty(w, http.StatusMethodNotAllowed)
		return
	}
	WriteJSON(w, 200, p.Metadata(), "Cache-Control", "public, max-age=3600")
}

// Routes are the authorization server's and the sign-in's.
func (p *Provider) Routes(mux *http.ServeMux) {
	mux.HandleFunc(metadataPath, CORS(p.metadata, "GET, OPTIONS"))
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", CORS(p.token, "POST, OPTIONS"))
	mux.HandleFunc("/register", CORS(p.register, "POST, OPTIONS"))
	mux.HandleFunc("/revoke", p.revokeRoute)
	mux.HandleFunc("/login", p.login)
	if p.Remote != nil {
		mux.HandleFunc("/login/callback", method(p.callback, http.MethodGet))
	}
	if p.Email != nil {
		mux.HandleFunc("/login/code", method(p.code, http.MethodPost))
	}
	if p.link {
		mux.HandleFunc("/login/link", method(p.linkRoute, http.MethodPost))
	}
}

func method(h http.HandlerFunc, allowed ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, m := range allowed {
			if r.Method == m || (m == http.MethodGet && r.Method == http.MethodHead) {
				h(w, r)
				return
			}
		}
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", "18")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("Method Not Allowed"))
	}
}

// -- registration ----------------------------------------------------------------------------------

const (
	loopbackHosts = "localhost 127.0.0.1 ::1"
)

var scripting = map[string]bool{"javascript": true, "data": true, "vbscript": true, "file": true, "blob": true, "about": true}

// safeRedirect is where a code may go: https, this computer, or an installed app's own scheme; never something a browser
// would run.
func safeRedirect(uri string) bool {
	u, _ := urls.Parse(uri)
	if u.Scheme == "http" {
		h := u.Hostname()
		return h != "" && strings.Contains(" "+loopbackHosts+" ", " "+h+" ")
	}
	return u.Scheme != "" && !scripting[u.Scheme]
}

func fieldErr(errs *[]string, loc, msg string) { *errs = append(*errs, loc+": "+msg) }

// readRegistration is OAuthClientMetadata.model_validate_json.
func readRegistration(body []byte) (*ClientInfo, *string, string) {
	rr := &registration{}
	d := json.NewDecoder(bytes.NewReader(body))
	if err := d.Decode(&rr.raw); err != nil || rr.raw == nil {
		return nil, nil, "Invalid JSON: the body is no JSON object"
	}
	c := &ClientInfo{ResponseTypes: []string{paramCode}, GrantTypes: []string{grantAuthorizationCode, grantRefreshToken},
		ApplicationType: "native"}
	if l, ok := rr.list("response_types"); ok && l != nil {
		c.ResponseTypes = *l
	} else if ok {
		rr.fail("response_types", "Input should be a valid list")
	}
	c.Scope, _ = rr.text("scope", true)
	c.ClientName, _ = rr.text("client_name", true)
	for name, at := range map[string]**string{"client_uri": &c.ClientURI, "logo_uri": &c.LogoURI, "tos_uri": &c.TosURI,
		"policy_uri": &c.PolicyURI, "jwks_uri": &c.JwksURI} {
		if n := rr.url(name); n != nil {
			*at = n
		}
	}
	c.Contacts, _ = rr.list("contacts")
	if m, ok := rr.raw["jwks"]; ok && !isNull(m) {
		var v any
		_ = json.Unmarshal(m, &v)
		c.Jwks = v
	}
	c.SoftwareID, _ = rr.text("software_id", true)
	c.SoftwareVersion, _ = rr.text("software_version", true)
	c.RedirectURIs = rr.redirectURIs()
	method, _ := rr.text("token_endpoint_auth_method", true)
	if method != nil {
		switch *method {
		case authNone, authClientSecretPost, authClientSecretBasic, "private_key_jwt":
			c.TokenEndpointAuthMethod = *method
		default:
			rr.fail("token_endpoint_auth_method", "Input should be 'none', 'client_secret_post', 'client_secret_basic' or 'private_key_jwt'")
		}
	}
	if l, ok := rr.list("grant_types"); ok && l != nil {
		c.GrantTypes = *l
	} else if ok {
		rr.fail("grant_types", "Input should be a valid list")
	}
	if a, ok := rr.text("application_type", false); ok && a != nil {
		if *a != "web" && *a != "native" {
			rr.fail("application_type", "Input should be 'web' or 'native'")
		}
		c.ApplicationType = *a
	}
	if len(rr.errs) > 0 {
		return nil, nil, strings.Join(rr.errs, "\n")
	}
	return c, method, ""
}

// registration is a registration's JSON being read, and what was wrong with it so far.
type registration struct {
	raw  map[string]json.RawMessage
	errs []string
}

func (rr *registration) fail(loc, msg string) { fieldErr(&rr.errs, loc, msg) }

func isNull(m json.RawMessage) bool { return string(bytes.TrimSpace(m)) == "null" }

// text is the string name; with optional a null is no value. ok is whether the key is there.
func (rr *registration) text(name string, optional bool) (*string, bool) {
	m, ok := rr.raw[name]
	if !ok || (optional && isNull(m)) {
		return nil, ok
	}
	var s string
	if json.Unmarshal(m, &s) != nil {
		rr.fail(name, "Input should be a valid string")
		return nil, true
	}
	return &s, true
}

// list is the list of strings name; a null is no value. ok is whether the key is there.
func (rr *registration) list(name string) (*[]string, bool) {
	m, ok := rr.raw[name]
	if !ok || isNull(m) {
		return nil, ok
	}
	var items []json.RawMessage
	if json.Unmarshal(m, &items) != nil {
		rr.fail(name, "Input should be a valid list")
		return nil, true
	}
	out := []string{}
	for i, it := range items {
		var s string
		if json.Unmarshal(it, &s) != nil {
			rr.fail(fmt.Sprintf("%s.%d", name, i), "Input should be a valid string")
			continue
		}
		out = append(out, s)
	}
	return &out, true
}

// url is the http(s) URL name, normalized; an empty one is none.
func (rr *registration) url(name string) *string {
	s, _ := rr.text(name, true)
	if s == nil || *s == "" {
		return nil
	}
	n, ok := urls.HTTPURL(*s)
	if !ok {
		rr.fail(name, "Input should be a valid URL")
		return nil
	}
	return &n
}

// redirectURIs is redirect_uris, required: at least one, each a URL, normalized.
func (rr *registration) redirectURIs() *[]string {
	m, ok := rr.raw["redirect_uris"]
	if !ok {
		rr.fail("redirect_uris", "Field required")
		return nil
	}
	if isNull(m) {
		return nil
	}
	l, _ := rr.list("redirect_uris")
	if l == nil {
		return nil
	}
	if len(*l) == 0 {
		rr.fail("redirect_uris", "List should have at least 1 item after validation, not 0")
	}
	norm := []string{}
	for i, u := range *l {
		n, ok := urls.AnyURL(u)
		if !ok {
			rr.fail(fmt.Sprintf("redirect_uris.%d", i), "Input should be a valid URL")
			continue
		}
		norm = append(norm, n)
	}
	return &norm
}

func (p *Provider) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		Empty(w, http.StatusMethodNotAllowed)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	fail := func(code, msg string) {
		WriteJSON(w, 400, map[string]string{paramError: code, paramErrorDescription: msg})
	}
	c, _, problem := readRegistration(body)
	if problem != "" {
		fail("invalid_client_metadata", problem)
		return
	}
	if c.TokenEndpointAuthMethod == "" {
		c.TokenEndpointAuthMethod = authClientSecretPost
	}
	if c.TokenEndpointAuthMethod == "private_key_jwt" {
		fail("invalid_client_metadata", "token_endpoint_auth_method 'private_key_jwt' is not supported")
		return
	}
	if !contains(c.GrantTypes, grantAuthorizationCode) {
		fail("invalid_client_metadata", "grant_types must include 'authorization_code'")
		return
	}
	if contains(c.GrantTypes, "urn:ietf:params:oauth:grant-type:jwt-bearer") {
		fail("invalid_client_metadata", "grant_types must not include 'urn:ietf:params:oauth:grant-type:jwt-bearer'; "+
			"the identity-assertion grant requires a pre-registered client")
		return
	}
	if !contains(c.ResponseTypes, paramCode) {
		fail("invalid_client_metadata", "response_types must include 'code' for authorization_code grant")
		return
	}
	c.ClientID = uuid4()
	now := time.Now().Unix()
	c.ClientIDIssuedAt = &now
	if c.TokenEndpointAuthMethod != authNone {
		secret := randomHex(32)
		zero := int64(0)
		c.ClientSecret, c.ClientSecretExpiresAt = &secret, &zero
	}
	// The name is shown on the sign-in page, so no control or format characters (a bidi override could disguise it). A
	// registration is a row anyone can make, so it stays small.
	if c.ClientName != nil && *c.ClientName != "" {
		name := *c.ClientName
		bad := utf8.RuneCountInString(name) > 100
		for _, ch := range name {
			bad = bad || unicode.Is(unicode.Cc, ch) || unicode.Is(unicode.Cf, ch)
		}
		if bad {
			fail("invalid_client_metadata", "client_name: at most 100 printable characters.")
			return
		}
	}
	var uris []string
	if c.RedirectURIs != nil {
		uris = *c.RedirectURIs
	}
	size, _ := json.Marshal(c)
	tooLong := false
	for _, u := range uris {
		tooLong = tooLong || len(u) > 512
	}
	if len(uris) > 5 || tooLong || len(size) > 16*1024 {
		fail("invalid_client_metadata", "This registration is too large.")
		return
	}
	for _, u := range uris {
		if !safeRedirect(u) {
			fail("invalid_redirect_uri", "A redirect URI is https, http on this computer (localhost), or an app's own scheme.")
			return
		}
	}
	if err := p.Store.Put("clients", c.ClientID, c, 0); err != nil {
		p.log.Error("a client could not be stored: " + err.Error())
		WriteJSON(w, 500, map[string]string{paramError: "server_error"})
		return
	}
	WriteJSON(w, 201, c)
}

func randomHex(n int) string {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

// uuid4 is a random UUID, as a client id.
func uuid4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// -- /authorize ------------------------------------------------------------------------------------

// lastValues is a form or a query, each name with its last value, as Starlette's multi-dicts give it.
type lastValues map[string]string

func lastOf(v url.Values) lastValues {
	out := lastValues{}
	for k, vs := range v {
		if len(vs) > 0 {
			out[k] = vs[len(vs)-1]
		}
	}
	return out
}

func (v lastValues) get(k string) (string, bool) {
	s, ok := v[k]
	return s, ok
}

// redirectWith is the SDK's construct_redirect_uri: the redirect URI with more query parameters.
func redirectWith(base string, params ...[2]string) string {
	u, _ := urls.Parse(base)
	var pairs [][2]string
	if u.Query != "" {
		parsed, _ := url.ParseQuery(u.Query)
		for _, part := range strings.Split(u.Query, "&") {
			k, _, _ := strings.Cut(part, "=")
			key, _ := url.QueryUnescape(k)
			for _, v := range parsed[key] {
				if v != "" {
					pairs = append(pairs, [2]string{key, v})
				}
			}
			delete(parsed, key)
		}
	}
	pairs = append(pairs, params...)
	out := ""
	if u.Scheme != "" {
		out = u.Scheme + ":"
	}
	if u.Netloc != "" || u.Scheme == "http" || u.Scheme == "https" {
		out += "//" + u.Netloc
	}
	out += u.Path
	if q := query(pairs...); q != "" {
		out += "?" + q
	}
	if u.Fragment != "" {
		out += "#" + u.Fragment
	}
	return out
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	params, ok := authorizeParams(w, r)
	if !ok {
		return
	}
	a := &authorizeAnswer{p: p, w: w, params: params}
	a.state, a.hasState = params.get(paramState)
	req, errs, unsupported := readAuthorizeRequest(params)
	if len(errs) > 0 {
		code := "invalid_request"
		if unsupported {
			code = "unsupported_response_type"
		}
		a.answer(code, strings.Join(errs, "\n"), true)
		return
	}
	client := p.client(req.clientID)
	a.client = client
	if client == nil {
		a.answer("invalid_request", fmt.Sprintf("Client ID '%s' not found", req.clientID), false)
		return
	}
	to, problem := validRedirect(client, req.redirectURI)
	if problem != "" {
		a.answer("invalid_request", problem, true)
		return
	}
	a.redirect = to
	var scopes []string
	if s, ok := params.get("scope"); ok {
		if bad := unregisteredScope(client, s); bad != "" {
			a.answer("invalid_scope", "Client was not registered with scope "+bad, true)
			return
		}
		scopes = strings.Split(s, " ")
	}
	var st, resource *string
	if a.hasState {
		st = &a.state
	}
	if res, ok := params.get("resource"); ok {
		resource = &res
	}
	pendingID := tokenURLSafe(32)
	if err := p.Store.Put("pending", pendingID, pending{ClientID: client.ClientID, Params: Params{State: st, Scopes: scopes,
		CodeChallenge: req.challenge, RedirectURI: to, Explicit: req.redirectURI != nil, Resource: resource}}, pendingTTL); err != nil {
		a.answer("server_error", "An unexpected error occurred", true)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	Redirect(w, p.base+"/login?id="+pendingID, 302)
}

// authorizeParams is /authorize's parameters: the query of a GET, the form of a POST.
func authorizeParams(w http.ResponseWriter, r *http.Request) (lastValues, bool) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return lastOf(r.URL.Query()), true
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		_ = r.ParseForm()
		return lastOf(r.PostForm), true
	}
	Empty(w, http.StatusMethodNotAllowed)
	return nil, false
}

// authorizeRequest is what AuthorizationRequest's checks let through.
type authorizeRequest struct {
	clientID    string
	redirectURI *string
	challenge   string
}

// readAuthorizeRequest is AuthorizationRequest's checks, in its field order; unsupported is a response type other than code.
func readAuthorizeRequest(params lastValues) (req authorizeRequest, errs []string, unsupported bool) {
	clientID, ok := params.get(paramClientID)
	if !ok {
		fieldErr(&errs, paramClientID, "Field required")
	}
	req.clientID = clientID
	if raw, ok := params.get(paramRedirectURI); ok {
		if n, good := urls.AnyURL(raw); good {
			req.redirectURI = &n
		} else {
			fieldErr(&errs, paramRedirectURI, "Input should be a valid URL")
		}
	}
	if rt, ok := params.get("response_type"); !ok {
		fieldErr(&errs, "response_type", "Field required")
	} else if rt != paramCode {
		fieldErr(&errs, "response_type", "Input should be 'code'")
		unsupported = true
	}
	challenge, ok := params.get("code_challenge")
	if !ok {
		fieldErr(&errs, "code_challenge", "Field required")
	}
	req.challenge = challenge
	if m, ok := params.get("code_challenge_method"); ok && m != pkceS256 {
		fieldErr(&errs, "code_challenge_method", "Input should be 'S256'")
	}
	return req, errs, unsupported
}

// unregisteredScope is the first of the scopes asked for the client wasn't registered with, if any.
func unregisteredScope(client *ClientInfo, asked string) string {
	allowed := []string{}
	if client.Scope != nil {
		allowed = strings.Split(*client.Scope, " ")
	}
	for _, sc := range strings.Split(asked, " ") {
		if !contains(allowed, sc) {
			return sc
		}
	}
	return ""
}

// authorizeAnswer is how /authorize refuses: to the client's redirect URI once that is known to be the client's, else
// with a page of JSON.
type authorizeAnswer struct {
	p        *Provider
	w        http.ResponseWriter
	params   lastValues
	client   *ClientInfo
	redirect string
	state    string
	hasState bool
}

func (a *authorizeAnswer) answer(code, msg string, loadClient bool) {
	if a.client == nil && loadClient {
		a.client = a.p.client(a.params[paramClientID])
	}
	if a.redirect == "" && a.client != nil {
		a.redirect = a.givenRedirect()
	}
	pairs := [][2]string{{paramError, code}, {paramErrorDescription, msg}}
	if a.hasState {
		pairs = append(pairs, [2]string{paramState, a.state})
	}
	if a.redirect != "" && a.client != nil {
		a.w.Header().Set("Cache-Control", "no-store")
		Redirect(a.w, redirectWith(a.redirect, pairs...), 302)
		return
	}
	WriteJSON(a.w, 400, orderedError(code, msg, a.state, a.hasState), "Cache-Control", "no-store")
}

// givenRedirect is the redirect URI asked for, if it is one of the client's; "" if not.
func (a *authorizeAnswer) givenRedirect() string {
	raw, given := a.params.get(paramRedirectURI)
	var uri *string
	if given {
		n, good := urls.AnyURL(raw)
		if !good {
			return ""
		}
		uri = &n
	}
	to, err := validRedirect(a.client, uri)
	if err != "" {
		return ""
	}
	return to
}

func orderedError(code, msg, state string, hasState bool) any {
	//nolint:tagliatelle // RFC 6749 (4.1.2.1) names these fields
	type withState struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
		State       string `json:"state"`
	}
	//nolint:tagliatelle // RFC 6749 (4.1.2.1) names these fields
	type without struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if hasState {
		return withState{code, msg, state}
	}
	return without{code, msg}
}

// validRedirect is the SDK's validate_redirect_uri.
func validRedirect(c *ClientInfo, uri *string) (string, string) {
	var registered []string
	if c.RedirectURIs != nil {
		registered = *c.RedirectURIs
	}
	if uri != nil {
		if !contains(registered, *uri) {
			return "", fmt.Sprintf("Redirect URI '%s' not registered for client", *uri)
		}
		return *uri, ""
	}
	if len(registered) == 1 {
		return registered[0], ""
	}
	return "", "redirect_uri must be specified unless the client has exactly one registered URI"
}

// -- /token ----------------------------------------------------------------------------------------

func tokenError(w http.ResponseWriter, status int, code, msg string) {
	WriteJSON(w, status, map[string]string{paramError: code, paramErrorDescription: msg}, "Cache-Control", "no-store",
		"Pragma", "no-cache")
}

// authenticate is the SDK's ClientAuthenticator.
func (p *Provider) authenticate(r *http.Request, form lastValues) (*ClientInfo, string) {
	clientID := form[paramClientID]
	if clientID == "" {
		return nil, "Missing client_id"
	}
	c := p.client(clientID)
	if c == nil {
		return nil, "Invalid client_id"
	}
	var secret *string
	switch c.TokenEndpointAuthMethod {
	case authClientSecretBasic:
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Basic ") {
			return nil, "Missing or invalid Basic authentication in Authorization header"
		}
		raw, err := base64.StdEncoding.DecodeString(h[6:])
		if err != nil || !utf8.Valid(raw) || !bytes.Contains(raw, []byte(":")) {
			return nil, "Invalid Basic authentication header"
		}
		id, s, _ := strings.Cut(string(raw), ":")
		id, _ = url.PathUnescape(id)
		s, _ = url.PathUnescape(s)
		if id != clientID {
			return nil, "Client ID mismatch in Basic auth"
		}
		secret = &s
	case authClientSecretPost:
		if s := form["client_secret"]; s != "" {
			secret = &s
		}
	case authNone:
	default:
		return nil, "Unsupported auth method: " + c.TokenEndpointAuthMethod
	}
	if c.ClientSecret != nil && *c.ClientSecret != "" {
		if secret == nil || *secret == "" {
			return nil, "Client secret is required"
		}
		if subtle.ConstantTimeCompare([]byte(*c.ClientSecret), []byte(*secret)) != 1 {
			return nil, "Invalid client_secret"
		}
		if c.ClientSecretExpiresAt != nil && *c.ClientSecretExpiresAt != 0 && *c.ClientSecretExpiresAt < time.Now().Unix() {
			return nil, "Client secret has expired"
		}
	}
	return c, ""
}

func pyList(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = "'" + s + "'"
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		Empty(w, http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_ = r.ParseForm()
	form := lastOf(r.PostForm)
	c, problem := p.authenticate(r, form)
	if problem != "" {
		tokenError(w, 401, errInvalidClient, problem)
		return
	}
	grantType, _ := form.get(paramGrantType)
	if errs := tokenRequestErrors(form); len(errs) > 0 {
		tokenError(w, 400, "invalid_request", strings.Join(errs, "\n"))
		return
	}
	if !contains(c.GrantTypes, grantType) {
		tokenError(w, 400, "unsupported_grant_type", fmt.Sprintf("Unsupported grant type (supported grant types are %s)", pyList(c.GrantTypes)))
		return
	}
	var out map[string]any
	var refused *tokenRefusal
	switch grantType {
	case grantAuthorizationCode:
		out, refused = p.codeGrant(c, form)
	case grantRefreshToken:
		out, refused = p.refreshGrant(c, form)
	default:
		refused = &tokenRefusal{"unsupported_grant_type", "The JWT bearer grant is not supported by this authorization server"}
	}
	if refused != nil {
		tokenError(w, 400, refused.code, refused.msg)
		return
	}
	//nolint:tagliatelle // RFC 6749 (5.1) names these fields
	type success struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		Scope        string `json:"scope,omitempty"`
		RefreshToken string `json:"refresh_token"`
	}
	scope, _ := out["scope"].(string)
	WriteJSON(w, 200, success{out["access_token"].(string), "Bearer", out["expires_in"].(int), scope, out[grantRefreshToken].(string)},
		"Cache-Control", "no-store", "Pragma", "no-cache")
}

// tokenRefusal is a token request refused with 400: its error code and description.
type tokenRefusal struct{ code, msg string }

// tokenRequestErrors is TokenRequest's checks: the fields its grant type needs.
func tokenRequestErrors(form lastValues) []string {
	var errs []string
	need := func(names ...string) {
		for _, n := range names {
			if _, ok := form.get(n); !ok {
				fieldErr(&errs, n, "Field required")
			}
		}
	}
	grantType, ok := form.get(paramGrantType)
	switch {
	case !ok:
		errs = append(errs, ": Unable to extract tag using discriminator 'grant_type'")
	case grantType == grantAuthorizationCode:
		need(paramCode, paramClientID, "code_verifier")
		if raw, ok := form.get(paramRedirectURI); ok {
			if _, good := urls.AnyURL(raw); !good {
				fieldErr(&errs, "authorization_code.redirect_uri", "Input should be a valid URL")
			}
		}
	case grantType == grantRefreshToken:
		need(grantRefreshToken, paramClientID)
	case grantType == "urn:ietf:params:oauth:grant-type:jwt-bearer":
		need("assertion", paramClientID)
	default:
		errs = append(errs, fmt.Sprintf(": Input tag '%s' found using 'grant_type' does not match any of the expected tags: "+
			"'authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:jwt-bearer'", grantType))
	}
	return errs
}

// codeGrant is the authorization_code grant: the code, once, for the client it was made for, with the right verifier.
func (p *Provider) codeGrant(c *ClientInfo, form lastValues) (map[string]any, *tokenRefusal) {
	var entry codeEntry
	if !p.Store.Get("codes", form[paramCode], &entry) || entry.Code.ClientID != c.ClientID || entry.Code.ClientID != form[paramClientID] {
		return nil, &tokenRefusal{errInvalidGrant, "authorization code does not exist"}
	}
	if entry.Code.ExpiresAt < float64(time.Now().Unix()) {
		return nil, &tokenRefusal{errInvalidGrant, "authorization code has expired"}
	}
	given, hasGiven := form.get(paramRedirectURI)
	if hasGiven {
		given, _ = urls.AnyURL(given)
	}
	if entry.Code.Explicit != hasGiven || (hasGiven && given != entry.Code.Redirect) {
		return nil, &tokenRefusal{"invalid_request", "redirect_uri did not match the one used when creating auth code"}
	}
	sum := sha256.Sum256([]byte(form["code_verifier"]))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != entry.Code.Challenge {
		return nil, &tokenRefusal{errInvalidGrant, "incorrect code_verifier"}
	}
	p.counting.Lock() // of two that come at once, one gets tokens
	var again codeEntry
	found := p.Store.Get("codes", entry.Code.Code, &again)
	if found {
		p.Store.Delete("codes", entry.Code.Code)
	}
	p.counting.Unlock()
	if !found {
		return nil, &tokenRefusal{errInvalidGrant, "Authorization code not found or already used."}
	}
	return p.issue(c.ClientID, entry.Code.Scopes, again.Grant, entry.Code.Resource), nil
}

// refreshGrant is the refresh_token grant: a new pair for the old one, which dies; the scopes at most the old ones.
func (p *Provider) refreshGrant(c *ClientInfo, form lastValues) (map[string]any, *tokenRefusal) {
	token := form[grantRefreshToken]
	var data tokenEntry
	if !p.Store.Get("refresh", token, &data) || data.ClientID != c.ClientID || data.ClientID != form[paramClientID] {
		return nil, &tokenRefusal{errInvalidGrant, "refresh token does not exist"}
	}
	if data.ExpiresAt != 0 && data.ExpiresAt < time.Now().Unix() {
		return nil, &tokenRefusal{errInvalidGrant, "refresh token has expired"}
	}
	scopes := data.Scopes
	if s := form["scope"]; s != "" {
		scopes = strings.Split(s, " ")
	}
	for _, s := range scopes {
		if !contains(data.Scopes, s) {
			return nil, &tokenRefusal{"invalid_scope", fmt.Sprintf("cannot request scope `%s` not provided by refresh token", s)}
		}
	}
	if !p.forUs(data.Resource) {
		// Bound to another server, or to our old URL (base URL changed): the client signs in again.
		return nil, &tokenRefusal{errInvalidGrant, "Refresh token was issued for another resource."}
	}
	p.counting.Lock() // of two that come at once, one gets the new pair
	var again tokenEntry
	if !p.Store.Get("refresh", token, &again) {
		p.counting.Unlock()
		return nil, &tokenRefusal{errInvalidGrant, "Refresh token not found or already used."}
	}
	p.drop(data.Access, token) // rotate: the old pair dies, the grant lives on
	p.counting.Unlock()
	if form["scope"] == "" {
		scopes = data.Scopes
	}
	return p.issue(c.ClientID, scopes, data.Grant, data.Resource), nil
}

// -- /revoke ---------------------------------------------------------------------------------------

// revokeRoute is RFC 7009 for public and confidential clients. A token that isn't the caller's is left alone, and the
// answer is 200 either way, so the endpoint reveals nothing about other clients' tokens.
func (p *Provider) revokeRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		Empty(w, http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_ = r.ParseForm()
	form := lastOf(r.PostForm)
	clientID, hasID := form.get(paramClientID)
	secret, hasSecret := form.get("client_secret")
	if basic := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(basic), "basic ") {
		raw, err := base64.StdEncoding.DecodeString(basic[6:])
		if err != nil || !utf8.Valid(raw) {
			WriteJSON(w, 401, map[string]string{paramError: errInvalidClient})
			return
		}
		clientID, secret, _ = strings.Cut(string(raw), ":")
		hasID, hasSecret = true, true
	}
	var c *ClientInfo
	if hasID && clientID != "" {
		c = p.client(clientID)
	}
	if c == nil {
		WriteJSON(w, 401, map[string]string{paramError: errInvalidClient})
		return
	}
	if c.TokenEndpointAuthMethod != authNone {
		if !hasSecret || c.ClientSecret == nil || *c.ClientSecret == "" ||
			subtle.ConstantTimeCompare([]byte(secret), []byte(*c.ClientSecret)) != 1 {
			WriteJSON(w, 401, map[string]string{paramError: errInvalidClient})
			return
		}
	}
	if token := form["token"]; token != "" {
		var data tokenEntry
		if p.Store.Get("refresh", token, &data) && data.ClientID == c.ClientID {
			p.revoke(context.WithoutCancel(r.Context()), data, data.Access, token)
		} else if p.Store.Get("access", token, &data) && data.ClientID == c.ClientID {
			p.revoke(context.WithoutCancel(r.Context()), data, token, data.Refresh)
		}
	}
	Empty(w, 200)
}
