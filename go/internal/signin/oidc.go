package signin

import (
	"context"
	"crypto"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

func number(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}
