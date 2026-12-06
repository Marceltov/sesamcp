package jsonv

import "testing"

func TestFloatsAreSpelledAsPythonDoes(t *testing.T) {
	for f, want := range map[float64]string{10: "10.0", 0.1: "0.1", 1e16: "1e+16", 1.5e-5: "1.5e-05", -4: "-4.0"} {
		if got := PyFloat(f); got != want {
			t.Errorf("%v: got %s, want %s", f, got, want)
		}
	}
}

func TestKeysKeepTheirOrder(t *testing.T) {
	v, err := Decode([]byte(`{"b": 1, "a": [1.0, "ü", null], "c": {"z": true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(Dumps(v, Style{Spaced: true})); got != `{"b": 1, "a": [1.0, "ü", null], "c": {"z": true}}` {
		t.Errorf("spaced: %s", got)
	}
	if got := string(Dumps(v, Style{ASCII: true, Sorted: true})); got != `{"a":[1.0,"\u00fc",null],"b":1,"c":{"z":true}}` {
		t.Errorf("sorted, ascii: %q", got)
	}
}

func TestEqualIsPythons(t *testing.T) {
	a, _ := Decode([]byte(`{"x": 1, "y": [2]}`))
	b, _ := Decode([]byte(`{"y": [2.0], "x": 1.0}`))
	if !Equal(a, b) {
		t.Error("1 and 1.0 are equal in Python, and key order doesn't matter")
	}
}
