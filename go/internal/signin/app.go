package signin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// The app's own OAuth sign-in (login.app): its authorize page and token endpoint.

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
