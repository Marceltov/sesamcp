package signin

import (
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

// Sign-in through an OpenID Connect provider (oidc.py), or at an app that is its own authorization server (app.py). The
// browser goes there with the authorization code flow (PKCE, state, nonce) and comes back to /login/callback. Nothing from the
// provider is logged or stored; only the grant the check returns is kept.

const leeway = 60 // seconds of clock difference accepted on exp and iat

// OidcError is a provider that refused, or whose answer could not be trusted. Its text is safe to show.
type OidcError struct {
	Msg     string
	Refused bool // the app answered and said no (AppRefused)
}

func (e *OidcError) Error() string { return e.Msg }

func oidcErr(format string, a ...any) error { return &OidcError{Msg: fmt.Sprintf(format, a...)} }

// Remote is a provider's or app's round trip.
type Remote interface {
	Name() string
	AuthorizeURL(ctx context.Context, state, nonce, challenge, redirect string) (string, error)
	Exchange(ctx context.Context, code, verifier, redirect string) (map[string]any, error)
	Claims(ctx context.Context, tokens map[string]any, nonce string) (map[string]any, error)
	PassAccessToken() bool
}

// OidcLogin is a provider to sign in with.
type OidcLogin struct {
	Issuer, ClientID, ClientSecret, Label string
	Scopes                                []string
	VerifyTLS, PassAccess                 bool
}

func httpClient(verify bool) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	if !verify {
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // verify_tls: false in the config turns TLS verification off
	}
	t.DisableCompression = true
	return &http.Client{Transport: t, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
}

// errName is the kind of a transport error, as the Python service names it (never its text: it holds the URL).
func errName(err error) string {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return "TimeoutException"
	}
	if strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "no such host") {
		return "ConnectError"
	}
	return "HTTPError"
}

// OidcClient is discovery, the redirect, the code exchange and the ID token check for one provider: the redirect and the
// exchange with golang.org/x/oauth2, the ID token and the user info with github.com/coreos/go-oidc.
type OidcClient struct {
	login    *OidcLogin
	http     *http.Client
	mu       sync.Mutex
	meta     map[string]any
	provider *oidc.Provider
	keys     map[string]jose.JSONWebKey // the provider's signing keys by kid, read again only for a kid not among them
}

// NewOidcClient makes the client of one provider.
func NewOidcClient(l *OidcLogin) *OidcClient {
	return &OidcClient{login: l, http: httpClient(l.VerifyTLS)}
}

func (c *OidcClient) Name() string          { return c.login.Label }
func (c *OidcClient) PassAccessToken() bool { return c.login.PassAccess }

func getJSON(ctx context.Context, h *http.Client, u string, header http.Header) (any, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	r, err := h.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, r.StatusCode, err
	}
	if r.StatusCode >= 400 {
		return nil, r.StatusCode, fmt.Errorf("HTTPStatusError")
	}
	var v any
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return nil, r.StatusCode, fmt.Errorf("JSONDecodeError")
	}
	return v, r.StatusCode, nil
}

func kind(err error) string {
	switch err.Error() {
	case "HTTPStatusError", "JSONDecodeError":
		return err.Error()
	}
	return errName(err)
}

func (c *OidcClient) metadata(ctx context.Context) (map[string]any, error) {
	c.mu.Lock()
	meta := c.meta
	c.mu.Unlock()
	if meta != nil {
		return meta, nil
	}
	u := strings.TrimRight(c.login.Issuer, "/") + "/.well-known/openid-configuration"
	v, _, err := getJSON(ctx, c.http, u, nil)
	if err != nil {
		return nil, oidcErr("%s could not be reached (%s).", c.login.Label, kind(err))
	}
	data, ok := v.(map[string]any)
	if !ok {
		return nil, oidcErr("%s could not be reached (AttributeError).", c.login.Label)
	}
	for _, key := range []string{"issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"} {
		if _, ok := data[key].(string); !ok {
			return nil, oidcErr("%s's discovery document has no %s.", c.login.Label, key)
		}
	}
	info, _ := data["userinfo_endpoint"].(string)
	provider := (&oidc.ProviderConfig{IssuerURL: data["issuer"].(string), AuthURL: data["authorization_endpoint"].(string),
		TokenURL: data["token_endpoint"].(string), UserInfoURL: info, JWKSURL: data["jwks_uri"].(string)}).
		NewProvider(oidc.ClientContext(context.Background(), c.http))
	c.mu.Lock()
	c.meta, c.provider = data, provider
	c.mu.Unlock()
	return data, nil
}

// query is Python's urlencode of pairs, in their order.
func query(pairs ...[2]string) string {
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(p[0]) + "=" + url.QueryEscape(p[1]))
	}
	return b.String()
}

func withQuery(base, q string) string {
	if strings.Contains(base, "?") {
		return base + "&" + q
	}
	return base + "?" + q
}

// oauth is the provider as x/oauth2 sees it: a public client sends its id in the form, one with a secret in the header.
func (c *OidcClient) oauth(meta map[string]any, redirect string) *oauth2.Config {
	style := oauth2.AuthStyleInParams
	if c.login.ClientSecret != "" {
		style = oauth2.AuthStyleInHeader
	}
	return &oauth2.Config{ClientID: c.login.ClientID, ClientSecret: c.login.ClientSecret, RedirectURL: redirect, Scopes: c.login.Scopes,
		Endpoint: oauth2.Endpoint{AuthURL: meta["authorization_endpoint"].(string), TokenURL: meta["token_endpoint"].(string),
			AuthStyle: style}}
}

func (c *OidcClient) AuthorizeURL(ctx context.Context, state, nonce, challenge, redirect string) (string, error) {
	meta, err := c.metadata(ctx)
	if err != nil {
		return "", err
	}
	return c.oauth(meta, redirect).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256")), nil
}

func decodeObject(body []byte) (map[string]any, bool) {
	var v any
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

func (c *OidcClient) Exchange(ctx context.Context, code, verifier, redirect string) (map[string]any, error) {
	meta, err := c.metadata(ctx)
	if err != nil {
		return nil, err
	}
	token, err := c.oauth(meta, redirect).Exchange(oidc.ClientContext(ctx, c.http), code, oauth2.VerifierOption(verifier))
	var refused *oauth2.RetrieveError
	switch {
	case errors.As(err, &refused):
		why := refused.ErrorCode
		if why == "" {
			why = fmt.Sprint(refused.Response.StatusCode)
		}
		return nil, oidcErr("%s refused the sign-in (%s).", c.login.Label, why)
	case err != nil && strings.Contains(err.Error(), "server response missing access_token"):
		return nil, oidcErr("%s sent no ID token.", c.login.Label)
	case err != nil:
		return nil, oidcErr("%s could not be reached (%s).", c.login.Label, errName(err))
	}
	id, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, oidcErr("%s sent no ID token.", c.login.Label)
	}
	answer := map[string]any{"access_token": token.AccessToken, "token_type": token.TokenType, "id_token": id}
	if token.RefreshToken != "" {
		answer["refresh_token"] = token.RefreshToken
	}
	return answer, nil
}

// pyStr is Python's str() of a JSON value, near enough for a message.
func pyStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		if t {
			return "True"
		}
		return "False"
	case nil:
		return "None"
	case json.Number:
		return t.String()
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func (c *OidcClient) Claims(ctx context.Context, tokens map[string]any, nonce string) (map[string]any, error) {
	claims, err := c.verify(ctx, tokens["id_token"].(string), nonce)
	if err != nil {
		return nil, err
	}
	meta, _ := c.metadata(ctx)
	access, ok := tokens["access_token"].(string)
	if _, hasInfo := meta["userinfo_endpoint"].(string); !ok || access == "" || !hasInfo {
		return claims, nil
	}
	info, err := c.provider.UserInfo(oidc.ClientContext(ctx, c.http), oauth2.StaticTokenSource(&oauth2.Token{AccessToken: access}))
	if err != nil {
		return nil, oidcErr("%s's user info could not be read (%s).", c.login.Label, infoKind(err))
	}
	var raw json.RawMessage
	if info.Claims(&raw) != nil {
		return nil, oidcErr("%s's user info could not be read (JSONDecodeError).", c.login.Label)
	}
	fields, isObject := decodeObject(raw)
	if !isObject || !sameJSON(fields["sub"], claims["sub"]) {
		return nil, oidcErr("%s's user info is for another account.", c.login.Label)
	}
	out := map[string]any{}
	for k, v := range fields {
		out[k] = v
	}
	for k, v := range claims {
		out[k] = v
	}
	return out, nil
}

func infoKind(err error) string {
	if strings.HasPrefix(err.Error(), "oidc: failed to decode") {
		return "JSONDecodeError"
	}
	if _, isStatus := strings.CutPrefix(err.Error(), "4"); isStatus || strings.HasPrefix(err.Error(), "5") {
		return "HTTPStatusError"
	}
	return errName(err)
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

var algorithms = []string{"RS256", "ES256", "PS256"}

// key is the provider's key of that kid, as oidc.py's _key finds it: the keys are read again only for a kid not among them
// (the provider may have rotated its keys), never because a signature failed with a known one.
func (c *OidcClient) key(ctx context.Context, meta map[string]any, kid string, hasKid bool) (any, error) {
	c.mu.Lock()
	keys := c.keys
	c.mu.Unlock()
	if _, ok := keys[kid]; !ok || !hasKid {
		v, _, err := getJSON(ctx, c.http, meta["jwks_uri"].(string), nil)
		if err != nil {
			return nil, oidcErr("%s's signing keys could not be read (%s).", c.login.Label, kind(err))
		}
		raw, _ := json.Marshal(v)
		var set jose.JSONWebKeySet
		if json.Unmarshal(raw, &set) != nil {
			return nil, oidcErr("%s's signing keys could not be read (PyJWKSetError).", c.login.Label)
		}
		keys = map[string]jose.JSONWebKey{}
		for _, k := range set.Keys {
			keys[k.KeyID] = k
		}
		c.mu.Lock()
		c.keys = keys
		c.mu.Unlock()
	}
	if k, ok := keys[kid]; ok && hasKid {
		return k.Key, nil
	}
	if !hasKid && len(keys) == 1 {
		for _, k := range keys {
			return k.Key, nil
		}
	}
	return nil, oidcErr("%s signed the sign-in with an unknown key.", c.login.Label)
}

// header is the ID token's JOSE header, unverified.
func header(token string) (map[string]any, bool) {
	part, _, found := strings.Cut(token, ".")
	if !found {
		return nil, false
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(part, "="))
	if err != nil {
		return nil, false
	}
	return decodeObject(data)
}

// verify checks the ID token with go-oidc (signature, issuer, audience, expiry), then what the Python service also asks of it:
// every registered claim, an iat and nbf that aren't ahead, and the nonce of this sign-in.
func (c *OidcClient) verify(ctx context.Context, token, nonce string) (map[string]any, error) {
	meta, err := c.metadata(ctx)
	if err != nil {
		return nil, err
	}
	name := c.login.Label
	failed := func(kind string) error {
		return oidcErr("The sign-in at %s could not be verified (%s).", name, kind)
	}
	head, ok := header(token)
	if !ok {
		return nil, oidcErr("%s sent an unreadable ID token.", name)
	}
	if alg, _ := head["alg"].(string); !slices.Contains(algorithms, alg) {
		return nil, oidcErr("%s signed the sign-in with an unsupported algorithm.", name)
	}
	kid, hasKid := head["kid"].(string)
	key, err := c.key(ctx, meta, kid, hasKid)
	if err != nil {
		return nil, err
	}
	verifier := oidc.NewVerifier(meta["issuer"].(string), &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key}},
		&oidc.Config{ClientID: c.login.ClientID, SupportedSigningAlgs: algorithms,
			Now: func() time.Time { return time.Now().Add(-leeway * time.Second) }})
	id, err := verifier.Verify(oidc.ClientContext(ctx, c.http), token)
	if err != nil {
		var expired *oidc.TokenExpiredError
		text := err.Error()
		switch {
		case errors.As(err, &expired):
			return nil, failed("ExpiredSignatureError")
		case strings.Contains(text, "malformed jwt"):
			return nil, oidcErr("%s sent an unreadable ID token.", name)
		case strings.Contains(text, "unsupported algorithm") || strings.Contains(text, "signed with unexpected"):
			return nil, oidcErr("%s signed the sign-in with an unsupported algorithm.", name)
		case strings.Contains(text, "verify signature"):
			return nil, failed("InvalidSignatureError")
		case strings.Contains(text, "audience"):
			return nil, failed("InvalidAudienceError")
		case strings.Contains(text, "issued by a different provider"):
			return nil, failed("InvalidIssuerError")
		}
		return nil, failed("DecodeError")
	}
	var raw json.RawMessage
	if id.Claims(&raw) != nil {
		return nil, failed("DecodeError")
	}
	claims, isObject := decodeObject(raw)
	if !isObject {
		return nil, failed("DecodeError")
	}
	for _, need := range []string{"exp", "iat", "iss", "aud", "sub"} {
		if _, ok := claims[need]; !ok {
			return nil, failed("MissingRequiredClaimError")
		}
	}
	now := float64(time.Now().Unix())
	iat, ok := number(claims["iat"])
	if !ok {
		return nil, failed("InvalidIssuedAtError")
	}
	if iat > now+leeway {
		return nil, failed("ImmatureSignatureError")
	}
	if nbf, present := claims["nbf"]; present {
		n, ok := number(nbf)
		if !ok {
			return nil, failed("DecodeError")
		}
		if n > now+leeway {
			return nil, failed("ImmatureSignatureError")
		}
	}
	if iss, _ := claims["iss"].(string); iss != meta["issuer"] {
		return nil, failed("InvalidIssuerError")
	}
	got, ok := claims["nonce"].(string)
	if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, failed("nonce")
	}
	return claims, nil
}

func number(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}

// AppLogin is the app's authorize page and token endpoint.
type AppLogin struct {
	AuthorizeURL, TokenURL, ClientID, ClientSecret, TokenStyle, Label string
	Scopes                                                            []string
	VerifyTLS                                                         bool
}

// AppClient is the redirect, the code exchange and a refresh at one app.
type AppClient struct {
	login *AppLogin
	http  *http.Client
}

// NewAppClient makes the client of one app.
func NewAppClient(l *AppLogin) *AppClient { return &AppClient{login: l, http: httpClient(l.VerifyTLS)} }

func (c *AppClient) Name() string          { return c.login.Label }
func (c *AppClient) PassAccessToken() bool { return false }

// AuthorizeURL is the app's page; the nonce belongs to OpenID Connect and is not sent.
func (c *AppClient) AuthorizeURL(_ context.Context, state, _, challenge, redirect string) (string, error) {
	pairs := [][2]string{{"response_type", "code"}, {"client_id", c.login.ClientID}, {"redirect_uri", redirect},
		{"state", state}, {"code_challenge", challenge}, {"code_challenge_method", "S256"}}
	if len(c.login.Scopes) > 0 {
		pairs = append(pairs, [2]string{"scope", strings.Join(c.login.Scopes, " ")})
	}
	return withQuery(c.login.AuthorizeURL, query(pairs...)), nil
}

func (c *AppClient) Exchange(ctx context.Context, code, verifier, redirect string) (map[string]any, error) {
	return c.token(ctx, [][2]string{{"grant_type", "authorization_code"}, {"code", code}, {"redirect_uri", redirect},
		{"code_verifier", verifier}}, "refused the sign-in")
}

// Refresh trades the app's refresh token for a new answer.
func (c *AppClient) Refresh(ctx context.Context, refresh string) (map[string]any, error) {
	return c.token(ctx, [][2]string{{"grant_type", "refresh_token"}, {"refresh_token", refresh}}, "refused the refresh")
}

// Claims is the token answer: all the app says.
func (c *AppClient) Claims(_ context.Context, tokens map[string]any, _ string) (map[string]any, error) {
	return tokens, nil
}

func (c *AppClient) token(ctx context.Context, data [][2]string, refused string) (map[string]any, error) {
	name := c.login.Label
	data = append(data, [2]string{"client_id", c.login.ClientID})
	if c.login.ClientSecret != "" {
		data = append(data, [2]string{"client_secret", c.login.ClientSecret})
	}
	var req *http.Request
	var err error
	if c.login.TokenStyle == "json" {
		obj := orderedJSON(data)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, c.login.TokenURL, strings.NewReader(obj))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, c.login.TokenURL, strings.NewReader(query(data...)))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return nil, oidcErr("%s could not be reached (UnsupportedProtocol).", name)
	}
	req.Header.Set("Accept", "application/json")
	r, err := c.http.Do(req)
	if err != nil {
		return nil, oidcErr("%s could not be reached (%s).", name, errName(err))
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	answer, isObject := decodeObject(body)
	if r.StatusCode >= 300 {
		code := fmt.Sprint(r.StatusCode)
		if isObject {
			if e, ok := answer["error"].(string); ok {
				code = e
			}
		}
		return nil, &OidcError{Msg: fmt.Sprintf("%s %s (%s).", name, refused, code), Refused: true}
	}
	if !isObject {
		return nil, oidcErr("%s answered the sign-in with no JSON object.", name)
	}
	return answer, nil
}

func orderedJSON(pairs [][2]string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			b.WriteString(", ")
		}
		k, _ := json.Marshal(p[0])
		v, _ := json.Marshal(p[1])
		b.Write(k)
		b.WriteString(": ")
		b.Write(v)
	}
	b.WriteByte('}')
	return b.String()
}
