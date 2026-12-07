package jsonv

import (
	"bytes"
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// Writing: a value as Python's json.dumps writes it.

// Style is how a value is written.
type Style struct {
	Spaced bool // ", " and ": " between items, as Python's json.dumps by default
	ASCII  bool // everything beyond ASCII as \u escapes, as Python's ensure_ascii
	Sorted bool // keys sorted, as Python's sort_keys
}

// Compact is JSON.stringify's style, and Python's with separators=(",", ":") and ensure_ascii=False.
var Compact = Style{}

// Python is Python's json.dumps with its defaults.
var Python = Style{Spaced: true, ASCII: true}

// Marshal writes a value compactly.
func Marshal(v any) []byte { return Dumps(v, Compact) }

// Dumps writes a value in a style.
func Dumps(v any, s Style) []byte {
	var b bytes.Buffer
	write(&b, v, s)
	return b.Bytes()
}

// MarshalJSON writes the object in its order.
func (o *Object) MarshalJSON() ([]byte, error) { return Marshal(o), nil }

func write(b *bytes.Buffer, v any, s Style) {
	comma, colon := ",", ":"
	if s.Spaced {
		comma, colon = ", ", ": "
	}
	switch t := v.(type) {
	case *Object:
		writeObject(b, t, s, comma, colon)
	case []any:
		writeList(b, len(t), comma, func(i int) { write(b, t[i], s) })
	case []string:
		writeList(b, len(t), comma, func(i int) { quote(b, t[i], s.ASCII) })
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		o := New()
		for _, k := range keys {
			o.Set(k, t[k])
		}
		write(b, o, s)
	default:
		if !writeScalar(b, v, s) {
			writeGo(b, v, s)
		}
	}
}

// writeScalar writes null, a bool, a string or a number, and says whether v was one.
func writeScalar(b *bytes.Buffer, v any, s Style) bool {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case string:
		quote(b, t, s.ASCII)
	case Number:
		b.WriteString(string(t))
	case int:
		b.WriteString(strconv.Itoa(t))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			b.WriteString(strconv.FormatInt(int64(t), 10))
		} else {
			b.WriteString(PyFloat(t))
		}
	default:
		return false
	}
	return true
}

// writeGo writes any other Go value as encoding/json sees it.
func writeGo(b *bytes.Buffer, v any, s Style) {
	raw, err := json.Marshal(v)
	if err != nil {
		b.WriteString("null")
		return
	}
	back, err := Decode(raw)
	if err != nil {
		b.Write(raw)
		return
	}
	write(b, back, s)
}

// writeObject writes an object, its keys in order, or sorted with s.Sorted.
func writeObject(b *bytes.Buffer, t *Object, s Style, comma, colon string) {
	keys := t.Keys
	if s.Sorted {
		keys = append([]string(nil), keys...)
		sort.Strings(keys)
	}
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteString(comma)
		}
		quote(b, k, s.ASCII)
		b.WriteString(colon)
		write(b, t.Values[k], s)
	}
	b.WriteByte('}')
}

// writeList writes n items in brackets, each with item.
func writeList(b *bytes.Buffer, n int, comma string, item func(int)) {
	b.WriteByte('[')
	for i := range n {
		if i > 0 {
			b.WriteString(comma)
		}
		item(i)
	}
	b.WriteByte(']')
}

const hex = "0123456789abcdef"

func quote(b *bytes.Buffer, s string, ascii bool) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20 || (ascii && r > 0x7f):
			if r > 0xffff {
				r1, r2 := utf16.EncodeRune(r)
				unicodeEscape(b, r1)
				unicodeEscape(b, r2)
			} else {
				unicodeEscape(b, r)
			}
		case r == utf8.RuneError && size == 1:
			b.WriteString(`�`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

func unicodeEscape(b *bytes.Buffer, r rune) {
	b.WriteString(`\u`)
	b.WriteByte(hex[r>>12&0xf])
	b.WriteByte(hex[r>>8&0xf])
	b.WriteByte(hex[r>>4&0xf])
	b.WriteByte(hex[r&0xf])
}

// FromGo turns a value encoding/json decoded (map[string]any, float64) into this package's values, keys sorted.
func FromGo(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	out, err := Decode(raw)
	if err != nil {
		return nil
	}
	return out
}
