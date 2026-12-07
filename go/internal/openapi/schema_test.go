package openapi

import (
	"testing"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

func TestANullableAnyOfGetsNullOnce(t *testing.T) {
	s := jsonv.Of("anyOf", []any{jsonv.Of("type", "string")})
	nullable(s)
	if got := string(jsonv.Marshal(s)); got != `{"anyOf":[{"type":"string"},{"type":"null"}]}` {
		t.Fatalf("%s", got)
	}
	nullable(s)
	if got := len(s.List("anyOf")); got != 2 {
		t.Fatalf("%d members", got)
	}
}
