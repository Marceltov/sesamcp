package signin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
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

// OidcClient is discovery, the redirect, the code exchange and the ID token check for one provider.
type OidcClient struct {
	login *OidcLogin
	http  *http.Client
	mu    sync.Mutex
	meta  map[string]any
	keys  map[string]crypto.PublicKey
	algs  map[string]string
	order []string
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
	c.mu.Lock()
	c.meta = data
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

func (c *OidcClient) AuthorizeURL(ctx context.Context, state, nonce, challenge, redirect string) (string, error) {
	meta, err := c.metadata(ctx)
	if err != nil {
		return "", err
	}
	q := query([2]string{"response_type", paramCode}, [2]string{paramClientID, c.login.ClientID}, [2]string{paramRedirectURI, redirect},
		[2]string{"scope", strings.Join(c.login.Scopes, " ")}, [2]string{paramState, state}, [2]string{"nonce", nonce},
		[2]string{"code_challenge", challenge}, [2]string{"code_challenge_method", pkceS256})
	return withQuery(meta["authorization_endpoint"].(string), q), nil
}

func postForm(ctx context.Context, h *http.Client, u string, form [][2]string, user, password string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(query(form...)))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	r, err := h.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	return r, body, err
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
	user, password := "", ""
	if c.login.ClientSecret != "" {
		user, password = c.login.ClientID, c.login.ClientSecret
	}
	r, body, err := postForm(ctx, c.http, meta["token_endpoint"].(string), [][2]string{{paramGrantType, grantAuthorizationCode},
		{paramCode, code}, {paramRedirectURI, redirect}, {"code_verifier", verifier}, {paramClientID, c.login.ClientID}}, user, password)
	if err != nil {
		return nil, oidcErr("%s could not be reached (%s).", c.login.Label, errName(err))
	}
	answer, isObject := decodeObject(body)
	if r.StatusCode >= 300 {
		code := fmt.Sprint(r.StatusCode)
		if isObject {
			if e, ok := answer[paramError]; ok {
				code = pyStr(e)
			}
		}
		return nil, oidcErr("%s refused the sign-in (%s).", c.login.Label, code)
	}
	if !isObject {
		return nil, oidcErr("%s sent no ID token.", c.login.Label)
	}
	if _, ok := answer["id_token"].(string); !ok {
		return nil, oidcErr("%s sent no ID token.", c.login.Label)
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
	endpoint, hasInfo := meta["userinfo_endpoint"].(string)
	if !ok || !hasInfo {
		return claims, nil
	}
	v, _, err := getJSON(ctx, c.http, endpoint, http.Header{"Authorization": {"Bearer " + access}, "Accept": {"application/json"}})
	if err != nil {
		return nil, oidcErr("%s's user info could not be read (%s).", c.login.Label, kind(err))
	}
	info, isObject := v.(map[string]any)
	if !isObject || !sameJSON(info["sub"], claims["sub"]) {
		return nil, oidcErr("%s's user info is for another account.", c.login.Label)
	}
	out := map[string]any{}
	for k, v := range info {
		out[k] = v
	}
	for k, v := range claims {
		out[k] = v
	}
	return out, nil
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (c *OidcClient) loadKeys(ctx context.Context) error {
	meta, err := c.metadata(ctx)
	if err != nil {
		return err
	}
	v, _, err := getJSON(ctx, c.http, meta["jwks_uri"].(string), nil)
	if err != nil {
		return oidcErr("%s's signing keys could not be read (%s).", c.login.Label, kind(err))
	}
	keys, algs, order, err := parseJWKS(v)
	if err != nil {
		return oidcErr("%s's signing keys could not be read (PyJWKSetError).", c.login.Label)
	}
	c.mu.Lock()
	c.keys, c.algs, c.order = keys, algs, order
	c.mu.Unlock()
	return nil
}

func (c *OidcClient) key(ctx context.Context, kid *string) (crypto.PublicKey, error) {
	find := func() (crypto.PublicKey, bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if kid == nil {
			k, ok := c.keys["\x00none"]
			return k, ok
		}
		k, ok := c.keys[*kid]
		return k, ok
	}
	if k, ok := find(); ok {
		return k, nil
	}
	// once more for an unknown kid: the provider may have rotated its keys
	if err := c.loadKeys(ctx); err != nil {
		return nil, err
	}
	if k, ok := find(); ok {
		return k, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if kid == nil && len(c.order) == 1 {
		return c.keys[c.order[0]], nil
	}
	return nil, oidcErr("%s signed the sign-in with an unknown key.", c.login.Label)
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// parseJWKS reads the keys a JWKS holds that can check RS256, PS256 or ES256; a key without kid is filed under "\x00none".
func parseJWKS(v any) (map[string]crypto.PublicKey, map[string]string, []string, error) {
	set, ok := v.(map[string]any)
	if !ok {
		return nil, nil, nil, errors.New("no set")
	}
	list, ok := set["keys"].([]any)
	if !ok {
		return nil, nil, nil, errors.New("no keys")
	}
	keys, algs := map[string]crypto.PublicKey{}, map[string]string{}
	var order []string
	for _, x := range list {
		k, ok := x.(map[string]any)
		if !ok {
			continue
		}
		if use, ok := k["use"].(string); ok && use != "sig" {
			continue
		}
		var pub crypto.PublicKey
		switch k["kty"] {
		case "RSA":
			n, e1 := b64(str(k["n"]))
			e, e2 := b64(str(k["e"]))
			if e1 != nil || e2 != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
				continue
			}
			pub = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		case "EC":
			if k["crv"] != "P-256" {
				continue
			}
			xb, e1 := b64(str(k["x"]))
			yb, e2 := b64(str(k["y"]))
			if e1 != nil || e2 != nil || len(xb) != 32 || len(yb) != 32 {
				continue
			}
			raw := append(append([]byte{4}, xb...), yb...)
			ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
			if err != nil {
				continue
			}
			pub = ec
		default:
			continue
		}
		kid := "\x00none"
		if s, ok := k["kid"].(string); ok {
			kid = s
		}
		if _, seen := keys[kid]; !seen {
			order = append(order, kid)
		}
		keys[kid] = pub
		algs[kid], _ = k["alg"].(string)
	}
	if len(keys) == 0 {
		return nil, nil, nil, errors.New("no usable keys")
	}
	return keys, algs, order, nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// verify is the ID token's claims, after checking signature, issuer, audience, expiry and nonce.
func (c *OidcClient) verify(ctx context.Context, token, nonce string) (map[string]any, error) {
	meta, err := c.metadata(ctx)
	if err != nil {
		return nil, err
	}
	name := c.login.Label
	failed := func(kind string) error {
		return oidcErr("The sign-in at %s could not be verified (%s).", name, kind)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, oidcErr("%s sent an unreadable ID token.", name)
	}
	rawHeader, err := b64(parts[0])
	if err != nil {
		return nil, oidcErr("%s sent an unreadable ID token.", name)
	}
	var header map[string]any
	if json.Unmarshal(rawHeader, &header) != nil || header == nil {
		return nil, oidcErr("%s sent an unreadable ID token.", name)
	}
	alg, _ := header["alg"].(string)
	if alg != "RS256" && alg != "ES256" && alg != "PS256" {
		return nil, oidcErr("%s signed the sign-in with an unsupported algorithm.", name)
	}
	var kid *string
	if s, ok := header["kid"].(string); ok {
		kid = &s
	}
	key, err := c.key(ctx, kid)
	if err != nil {
		return nil, err
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, failed("DecodeError")
	}
	if !signed(key, alg, parts[0]+"."+parts[1], sig) {
		return nil, failed("InvalidSignatureError")
	}
	rawClaims, err := b64(parts[1])
	if err != nil {
		return nil, failed("DecodeError")
	}
	var claims map[string]any
	d := json.NewDecoder(strings.NewReader(string(rawClaims)))
	d.UseNumber()
	if d.Decode(&claims) != nil || claims == nil {
		return nil, failed("DecodeError")
	}
	for _, need := range []string{"exp", "iat", "iss", "aud", "sub"} {
		if _, ok := claims[need]; !ok {
			return nil, failed("MissingRequiredClaimError")
		}
	}
	if kind := timesWrong(claims); kind != "" {
		return nil, failed(kind)
	}
	if !forAudience(claims["aud"], c.login.ClientID) {
		return nil, failed("InvalidAudienceError")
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

// signed is whether sig is key's signature of the signing input, with alg.
func signed(key any, alg, input string, sig []byte) bool {
	digest := sha256.Sum256([]byte(input))
	switch k := key.(type) {
	case *rsa.PublicKey:
		switch alg {
		case "RS256":
			return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) == nil
		case "PS256":
			return rsa.VerifyPSS(k, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}) == nil
		}
	case *ecdsa.PublicKey:
		if alg == "ES256" && len(sig) == 64 {
			return ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
		}
	}
	return false
}

// timesWrong is what is wrong with the token's exp, iat and nbf, as PyJWT names it; "" if nothing.
func timesWrong(claims map[string]any) string {
	now := float64(time.Now().Unix())
	exp, ok := number(claims["exp"])
	if !ok {
		return "DecodeError"
	}
	if exp <= now-leeway {
		return "ExpiredSignatureError"
	}
	iat, ok := number(claims["iat"])
	if !ok {
		return "InvalidIssuedAtError"
	}
	if iat > now+leeway {
		return "ImmatureSignatureError"
	}
	if nbf, present := claims["nbf"]; present {
		n, ok := number(nbf)
		if !ok {
			return "DecodeError"
		}
		if n > now+leeway {
			return "ImmatureSignatureError"
		}
	}
	return ""
}

// forAudience is whether aud, a text or a list, names the client.
func forAudience(aud any, clientID string) bool {
	switch aud := aud.(type) {
	case string:
		return aud == clientID
	case []any:
		for _, a := range aud {
			if a == clientID {
				return true
			}
		}
	}
	return false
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
	pairs := [][2]string{{"response_type", paramCode}, {paramClientID, c.login.ClientID}, {paramRedirectURI, redirect},
		{paramState, state}, {"code_challenge", challenge}, {"code_challenge_method", pkceS256}}
	if len(c.login.Scopes) > 0 {
		pairs = append(pairs, [2]string{"scope", strings.Join(c.login.Scopes, " ")})
	}
	return withQuery(c.login.AuthorizeURL, query(pairs...)), nil
}

func (c *AppClient) Exchange(ctx context.Context, code, verifier, redirect string) (map[string]any, error) {
	return c.token(ctx, [][2]string{{paramGrantType, grantAuthorizationCode}, {paramCode, code}, {paramRedirectURI, redirect},
		{"code_verifier", verifier}}, "refused the sign-in")
}

// Refresh trades the app's refresh token for a new answer.
func (c *AppClient) Refresh(ctx context.Context, refresh string) (map[string]any, error) {
	return c.token(ctx, [][2]string{{paramGrantType, grantRefreshToken}, {grantRefreshToken, refresh}}, "refused the refresh")
}

// Claims is the token answer: all the app says.
func (c *AppClient) Claims(_ context.Context, tokens map[string]any, _ string) (map[string]any, error) {
	return tokens, nil
}

func (c *AppClient) token(ctx context.Context, data [][2]string, refused string) (map[string]any, error) {
	name := c.login.Label
	data = append(data, [2]string{paramClientID, c.login.ClientID})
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
			if e, ok := answer[paramError].(string); ok {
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
