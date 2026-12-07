package urls

import "testing"

func TestUnquoteDecodesValidEscapesAndKeepsInvalidOnes(t *testing.T) {
	for in, want := range map[string]string{
		"a%2Fb":      "a/b",
		"%e2%82%AC":  "€",
		"100%":       "100%",
		"%zz and %4": "%zz and %4",
		"no escapes": "no escapes",
		"%2g%41%2":   "%2gA%2",
	} {
		if got := Unquote(in); got != want {
			t.Errorf("Unquote(%q) = %q, want %q", in, got, want)
		}
	}
}
