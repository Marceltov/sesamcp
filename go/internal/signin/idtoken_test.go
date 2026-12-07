package signin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestAnECKeyOnP256IsReadFromTheJWKSAndOneOnAnotherCurveIsSkipped(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := key.PublicKey.Bytes() // 0x04, x, y
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	x, y := enc(raw[1:33]), enc(raw[33:])
	jwks := map[string]any{"keys": []any{
		map[string]any{"kty": "EC", "crv": "P-384", "x": x, "y": y, "kid": "other"},
		map[string]any{"kty": "EC", "crv": "P-256", "x": x, "y": y[1:], "kid": "short"},
		map[string]any{"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": "p256", "alg": "ES256"},
	}}
	keys, algs, order, err := parseJWKS(jwks)
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 || order[0] != "p256" || algs["p256"] != "ES256" {
		t.Fatalf("%v %v", order, algs)
	}
	if got, ok := keys["p256"].(*ecdsa.PublicKey); !ok || !got.Equal(&key.PublicKey) {
		t.Fatalf("%v", keys["p256"])
	}
}
