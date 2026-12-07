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

func TestWhatPythonReadsIsRead(t *testing.T) {
	cases := map[string]string{
		`{"a": NaN, "b": [Infinity, -Infinity], "c": "NaN Infinity"}`: `{"a":NaN,"b":[Infinity,-Infinity],"c":"NaN Infinity"}`,
		"\xef\xbb\xbf{\"a\": 1}":                        `{"a":1}`, // a UTF-8 byte order mark, as json.loads with bytes
		"\xff\xfe{\x00\"\x00a\x00\"\x00:\x001\x00}\x00": `{"a":1}`, // UTF-16 LE with its mark
		"\x00[\x001\x00]":                               `[1]`,     // UTF-16 BE without one
		"[0, 1.5e3, \"\\\"NaN\"]":                       `[0,1500.0,"\"NaN"]`,
	}
	for in, want := range cases {
		v, err := DecodeBytes([]byte(in))
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := string(Marshal(v)); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
}

func TestWhatPythonRefusesIsRefused(t *testing.T) {
	for _, in := range []string{`{"a":1} xyz`, `{"a":1}{}`, `[1] 2`, `[-NaN]`, `[1Infinity]`, `[NaNa]`, `[Infinity5]`, `nan`} {
		if v, err := DecodeBytes([]byte(in)); err == nil {
			t.Errorf("%q was read as %s", in, Marshal(v))
		}
	}
	if _, err := Decode([]byte("[1]  \n")); err != nil {
		t.Errorf("whitespace after the value: %v", err)
	}
}
