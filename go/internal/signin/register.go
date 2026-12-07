package signin

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/marceltov/sesamcp/go/internal/urls"
)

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
	method := rr.authMethod(c)
	if l, ok := rr.list("grant_types"); ok && l != nil {
		c.GrantTypes = *l
	} else if ok {
		rr.fail("grant_types", "Input should be a valid list")
	}
	rr.applicationType(c)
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

// authMethod is token_endpoint_auth_method, if the registration names one.
func (rr *registration) authMethod(c *ClientInfo) *string {
	method, _ := rr.text("token_endpoint_auth_method", true)
	if method == nil {
		return nil
	}
	switch *method {
	case authNone, authClientSecretPost, authClientSecretBasic, "private_key_jwt":
		c.TokenEndpointAuthMethod = *method
	default:
		rr.fail("token_endpoint_auth_method", "Input should be 'none', 'client_secret_post', 'client_secret_basic' or 'private_key_jwt'")
	}
	return method
}

// applicationType is application_type: web or native.
func (rr *registration) applicationType(c *ClientInfo) {
	a, ok := rr.text("application_type", false)
	if !ok || a == nil {
		return
	}
	if *a != "web" && *a != "native" {
		rr.fail("application_type", "Input should be 'web' or 'native'")
	}
	c.ApplicationType = *a
}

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
	c, _, problem := readRegistration(body)
	code := "invalid_client_metadata"
	if problem == "" {
		code, problem = refusedRegistration(c)
	}
	if problem != "" {
		WriteJSON(w, 400, map[string]string{paramError: code, paramErrorDescription: problem})
		return
	}
	if err := p.Store.Put("clients", c.ClientID, c, 0); err != nil {
		p.log.Error("a client could not be stored: " + err.Error())
		WriteJSON(w, 500, map[string]string{paramError: "server_error"})
		return
	}
	WriteJSON(w, 201, c)
}

// refusedRegistration gives a sound registration its id and secret, and is the error code and why when the service
// can't take it.
func refusedRegistration(c *ClientInfo) (string, string) {
	if problem := unsupportedRegistration(c); problem != "" {
		return "invalid_client_metadata", problem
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
	if c.ClientName != nil && *c.ClientName != "" && !printable(*c.ClientName, 100) {
		return "invalid_client_metadata", "client_name: at most 100 printable characters."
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
		return "invalid_client_metadata", "This registration is too large."
	}
	for _, u := range uris {
		if !safeRedirect(u) {
			return "invalid_redirect_uri", "A redirect URI is https, http on this computer (localhost), or an app's own scheme."
		}
	}
	return "", ""
}

// unsupportedRegistration is why the service can't serve a client so registered: what it asks of the token endpoint.
func unsupportedRegistration(c *ClientInfo) string {
	if c.TokenEndpointAuthMethod == "" {
		c.TokenEndpointAuthMethod = authClientSecretPost
	}
	switch {
	case c.TokenEndpointAuthMethod == "private_key_jwt":
		return "token_endpoint_auth_method 'private_key_jwt' is not supported"
	case !contains(c.GrantTypes, grantAuthorizationCode):
		return "grant_types must include 'authorization_code'"
	case contains(c.GrantTypes, "urn:ietf:params:oauth:grant-type:jwt-bearer"):
		return "grant_types must not include 'urn:ietf:params:oauth:grant-type:jwt-bearer'; " +
			"the identity-assertion grant requires a pre-registered client"
	case !contains(c.ResponseTypes, paramCode):
		return "response_types must include 'code' for authorization_code grant"
	}
	return ""
}

// printable is whether name has at most most characters, none of them a control or format character.
func printable(name string, most int) bool {
	if utf8.RuneCountInString(name) > most {
		return false
	}
	for _, ch := range name {
		if unicode.Is(unicode.Cc, ch) || unicode.Is(unicode.Cf, ch) {
			return false
		}
	}
	return true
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
