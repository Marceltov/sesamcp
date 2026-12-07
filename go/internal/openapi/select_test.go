package openapi

import (
	"testing"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

func TestAPathPicksListItemsByTheirIndex(t *testing.T) {
	doc := jsonv.Of("servers", []any{jsonv.Of("url", "a"), jsonv.Of("url", "b")})
	if v, ok := pick(doc, "servers.1.url"); !ok || v != "b" {
		t.Fatalf("%v %v", v, ok)
	}
	for _, path := range []string{"servers.2.url", "servers.x", "servers..url", "servers.1.url.more"} {
		if v, ok := pick(doc, path); ok {
			t.Errorf("%s: %v", path, v)
		}
	}
}
