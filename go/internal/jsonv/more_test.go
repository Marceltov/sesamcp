package jsonv

import (
	"encoding/binary"
	"testing"
)

func utf32Of(text string, order binary.ByteOrder, bom []byte) []byte {
	out := append([]byte{}, bom...)
	for _, r := range text {
		word := make([]byte, 4)
		order.PutUint32(word, uint32(r))
		out = append(out, word...)
	}
	return out
}

func TestUTF32IsReadWithAndWithoutItsByteOrderMark(t *testing.T) {
	inputs := map[string][]byte{
		"big endian, marked":       utf32Of(`{"a":"ü"}`, binary.BigEndian, []byte{0, 0, 0xfe, 0xff}),
		"little endian, marked":    utf32Of(`{"a":"ü"}`, binary.LittleEndian, []byte{0xff, 0xfe, 0, 0}),
		"big endian, by its nulls": utf32Of(`{"a":"ü"}`, binary.BigEndian, nil),
	}
	for name, data := range inputs {
		v, err := DecodeBytes(data)
		o, _ := v.(*Object)
		if err != nil || o.Str("a") != "ü" || o.Str("missing") != "" {
			t.Errorf("%s: %v %v", name, v, err)
		}
	}
	if _, err := utf32([]byte{0, 0, 0}, binary.BigEndian); err == nil {
		t.Error("a truncated text was read")
	}
	if _, err := utf32([]byte{0, 0x11, 0, 0}, binary.BigEndian); err == nil {
		t.Error("a code point past the last was read")
	}
}

type goValue struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

func TestAGoValueIsWrittenAsEncodingJSONSeesIt(t *testing.T) {
	if got := string(Marshal(goValue{"x", 2})); got != `{"name":"x","n":2}` {
		t.Fatalf("%s", got)
	}
	if got := string(Marshal(make(chan int))); got != "null" {
		t.Fatalf("%s", got)
	}
	o, _ := FromGo(goValue{"y", 3}).(*Object)
	if o.Str("name") != "y" || FromGo(make(chan int)) != nil {
		t.Fatalf("%v", o)
	}
}

func TestAYAMLMergeKeyAddsTheKeysTheMappingLacks(t *testing.T) {
	v, err := DecodeYAML([]byte("base: &b {a: 1, b: 2}\nthing:\n  <<: *b\n  b: 3\nother:\n  <<: [1]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(Marshal(v.(*Object).Get("thing"))); got != `{"a":1,"b":3}` {
		t.Fatalf("%s", got)
	}
}
