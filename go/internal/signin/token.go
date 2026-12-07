package signin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/marceltov/sesamcp/go/internal/urls"
)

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
