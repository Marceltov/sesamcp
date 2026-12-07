package config

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestRenderFillsPlainNames(t *testing.T) {
	got, err := Render("Bearer {token} ({{x}})", map[string]string{"token": "abc"})
	if err != nil || got != "Bearer abc ({x})" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := Render("{token!r}", map[string]string{"token": "abc"}); err == nil {
		t.Fatal("a conversion was allowed")
	}
	if _, err := Render("{missing}", nil); err == nil {
		t.Fatal("a missing value was rendered")
	}
}

func TestPickWalksKeysAndIndexes(t *testing.T) {
	data := map[string]any{"result": []any{map[string]any{"key": "k1", "id": json.Number("7")}}}
	v, ok := Pick(data, "result.0.key")
	if !ok || v != "k1" {
		t.Fatalf("%v %v", v, ok)
	}
	if _, ok := Pick(data, "result.1.key"); ok {
		t.Fatal("an index past the end was found")
	}
	n, _ := Pick(data, "result.0.id")
	if s, _ := PyStr(n); s != "7" {
		t.Fatalf("a whole number reads %q", s)
	}
}

func TestSubstituteTakesTheEnvironment(t *testing.T) {
	got, err := substitute("a: ${NAME:-${OTHER:-x}} ${SET}", map[string]string{"SET": "y"})
	if err != nil || got != "a: x y" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestAMissingValueIsNamedInTheError(t *testing.T) {
	_, err := Render("Bearer {token}", map[string]string{})
	var missing MissingError
	if !errors.As(err, &missing) || missing.Name != "token" || err.Error() != "no value for {token}" {
		t.Fatalf("%#v", err)
	}
}
