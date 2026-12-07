package signin

import (
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

// The ID token: the provider's keys, and the checks of its signature and claims.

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
		return nil, c.refused(err)
	}
	var raw json.RawMessage
	if id.Claims(&raw) != nil {
		return nil, c.failed("DecodeError")
	}
	claims, isObject := decodeObject(raw)
	if !isObject {
		return nil, c.failed("DecodeError")
	}
	if wrong := claimsWrong(claims, meta, nonce); wrong != "" {
		return nil, c.failed(wrong)
	}
	return claims, nil
}

// failed is the error of a sign-in whose ID token failed a check, named as PyJWT names it.
func (c *OidcClient) failed(kind string) error {
	return oidcErr("The sign-in at %s could not be verified (%s).", c.login.Label, kind)
}

// refused is the error of an ID token go-oidc refused.
func (c *OidcClient) refused(err error) error {
	var expired *oidc.TokenExpiredError
	text := err.Error()
	switch {
	case errors.As(err, &expired):
		return c.failed("ExpiredSignatureError")
	case strings.Contains(text, "malformed jwt"):
		return oidcErr("%s sent an unreadable ID token.", c.login.Label)
	case strings.Contains(text, "unsupported algorithm") || strings.Contains(text, "signed with unexpected"):
		return oidcErr("%s signed the sign-in with an unsupported algorithm.", c.login.Label)
	case strings.Contains(text, "verify signature"):
		return c.failed("InvalidSignatureError")
	case strings.Contains(text, "audience"):
		return c.failed("InvalidAudienceError")
	case strings.Contains(text, "issued by a different provider"):
		return c.failed("InvalidIssuerError")
	}
	return c.failed("DecodeError")
}

// claimsWrong is what is wrong with the verified claims beyond what go-oidc checks, or "": a missing registered claim, an iat
// or nbf ahead, another issuer, or another nonce.
func claimsWrong(claims, meta map[string]any, nonce string) string {
	for _, need := range []string{"exp", "iat", "iss", "aud", "sub"} {
		if _, ok := claims[need]; !ok {
			return "MissingRequiredClaimError"
		}
	}
	if wrong := timesWrong(claims); wrong != "" {
		return wrong
	}
	if iss, _ := claims["iss"].(string); iss != meta["issuer"] {
		return "InvalidIssuerError"
	}
	got, ok := claims["nonce"].(string)
	if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return "nonce"
	}
	return ""
}

// timesWrong is what is wrong with iat and nbf, or "": they must be numbers and not ahead.
func timesWrong(claims map[string]any) string {
	now := float64(time.Now().Unix())
	iat, ok := number(claims["iat"])
	if !ok {
		return "InvalidIssuedAtError"
	}
	if iat > now+leeway {
		return "ImmatureSignatureError"
	}
	nbf, present := claims["nbf"]
	if !present {
		return ""
	}
	n, ok := number(nbf)
	if !ok {
		return "DecodeError"
	}
	if n > now+leeway {
		return "ImmatureSignatureError"
	}
	return ""
}

func number(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}
