package signin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"time"
)

// The ID token: the provider's keys, and the checks of its signature and claims.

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
		pub := jwk(k)
		if pub == nil {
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

// jwk is a JWK's public key: RSA, or EC on P-256; nil for any other, or one that can't be read.
func jwk(k map[string]any) crypto.PublicKey {
	switch k["kty"] {
	case "RSA":
		n, e1 := b64(str(k["n"]))
		e, e2 := b64(str(k["e"]))
		if e1 != nil || e2 != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return nil
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	case "EC":
		return ecKey(k)
	}
	return nil
}

func ecKey(k map[string]any) crypto.PublicKey {
	if k["crv"] != "P-256" {
		return nil
	}
	xb, e1 := b64(str(k["x"]))
	yb, e2 := b64(str(k["y"]))
	if e1 != nil || e2 != nil || len(xb) != 32 || len(yb) != 32 {
		return nil
	}
	raw := append(append([]byte{4}, xb...), yb...)
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil
	}
	return ec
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
	parts, alg, kid, err := tokenHeader(token, name)
	if err != nil {
		return nil, err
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
	if kind := c.wrongClaim(claims, meta, nonce); kind != "" {
		return nil, failed(kind)
	}
	return claims, nil
}

// tokenHeader is the ID token's three parts, and its header's alg and kid.
func tokenHeader(token, name string) ([]string, string, *string, error) {
	unreadable := oidcErr("%s sent an unreadable ID token.", name)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, "", nil, unreadable
	}
	rawHeader, err := b64(parts[0])
	if err != nil {
		return nil, "", nil, unreadable
	}
	var header map[string]any
	if json.Unmarshal(rawHeader, &header) != nil || header == nil {
		return nil, "", nil, unreadable
	}
	alg, _ := header["alg"].(string)
	if alg != "RS256" && alg != "ES256" && alg != "PS256" {
		return nil, "", nil, oidcErr("%s signed the sign-in with an unsupported algorithm.", name)
	}
	var kid *string
	if s, ok := header["kid"].(string); ok {
		kid = &s
	}
	return parts, alg, kid, nil
}

// wrongClaim is what is wrong with the ID token's claims, as PyJWT names it; "" when nothing is.
func (c *OidcClient) wrongClaim(claims, meta map[string]any, nonce string) string {
	for _, need := range []string{"exp", "iat", "iss", "aud", "sub"} {
		if _, ok := claims[need]; !ok {
			return "MissingRequiredClaimError"
		}
	}
	if kind := timesWrong(claims); kind != "" {
		return kind
	}
	if !forAudience(claims["aud"], c.login.ClientID) {
		return "InvalidAudienceError"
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
