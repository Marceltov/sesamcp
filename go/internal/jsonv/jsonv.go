// Package jsonv is JSON as Python's json module and PyYAML read it: objects keep the order of their keys, and numbers keep
// their spelling (a float is written as Python writes it, `10.0` stays `10.0`). A spec read this way gives the same tools,
// in the same order, as the Python service makes of it.
//
// A value is nil, bool, string, Number, []any or *Object.
package jsonv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Number is a JSON number as it is written; a float in Python's spelling.
type Number = json.Number

// Object is a JSON object that keeps its keys' order.
type Object struct {
	Keys   []string
	Values map[string]any
}

// New is an empty object.
func New() *Object { return &Object{Values: map[string]any{}} }

// Of is an object of key, value pairs.
func Of(pairs ...any) *Object {
	o := New()
	for i := 0; i+1 < len(pairs); i += 2 {
		o.Set(pairs[i].(string), pairs[i+1])
	}
	return o
}

// Get is the value of a key, nil when it isn't there.
func (o *Object) Get(k string) any {
	if o == nil {
		return nil
	}
	return o.Values[k]
}

// Has says whether the key is there.
func (o *Object) Has(k string) bool {
	if o == nil {
		return false
	}
	_, ok := o.Values[k]
	return ok
}

// Names is the keys in order; none for a nil object.
func (o *Object) Names() []string {
	if o == nil {
		return nil
	}
	return o.Keys
}

// Len is the number of keys.
func (o *Object) Len() int {
	if o == nil {
		return 0
	}
	return len(o.Keys)
}

// Set adds a key at the end, or replaces its value in its place.
func (o *Object) Set(k string, v any) {
	if _, ok := o.Values[k]; !ok {
		o.Keys = append(o.Keys, k)
	}
	o.Values[k] = v
}

// Delete takes a key out.
func (o *Object) Delete(k string) {
	if _, ok := o.Values[k]; !ok {
		return
	}
	delete(o.Values, k)
	for i, x := range o.Keys {
		if x == k {
			o.Keys = append(o.Keys[:i:i], o.Keys[i+1:]...)
			break
		}
	}
}

// Copy is a shallow copy.
func (o *Object) Copy() *Object {
	out := &Object{Keys: append([]string(nil), o.Keys...), Values: make(map[string]any, len(o.Values))}
	for k, v := range o.Values {
		out.Values[k] = v
	}
	return out
}

// Without is a shallow copy without the keys.
func (o *Object) Without(keys ...string) *Object {
	out := New()
	for _, k := range o.Keys {
		skip := false
		for _, x := range keys {
			skip = skip || x == k
		}
		if !skip {
			out.Set(k, o.Values[k])
		}
	}
	return out
}

// Str is the text at a key, "" when there is none.
func (o *Object) Str(k string) string {
	s, _ := o.Get(k).(string)
	return s
}

// Obj is the object at a key, nil when there is none.
func (o *Object) Obj(k string) *Object {
	v, _ := o.Get(k).(*Object)
	return v
}

// List is the list at a key, nil when there is none.
func (o *Object) List(k string) []any {
	v, _ := o.Get(k).([]any)
	return v
}

// Clone is a deep copy of a value.
func Clone(v any) any {
	switch t := v.(type) {
	case *Object:
		out := &Object{Keys: append([]string(nil), t.Keys...), Values: make(map[string]any, len(t.Values))}
		for k, x := range t.Values {
			out.Values[k] = Clone(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = Clone(x)
		}
		return out
	}
	return v
}

// Equal is Python's ==: objects whatever their order, numbers by value.
func Equal(a, b any) bool {
	switch x := a.(type) {
	case *Object:
		y, ok := b.(*Object)
		if !ok || len(x.Keys) != len(y.Keys) {
			return false
		}
		for k, v := range x.Values {
			w, ok := y.Values[k]
			if !ok || !Equal(v, w) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !Equal(x[i], y[i]) {
				return false
			}
		}
		return true
	case Number:
		switch y := b.(type) {
		case Number:
			if x == y {
				return true
			}
			f, e1 := x.Float64()
			g, e2 := y.Float64()
			return e1 == nil && e2 == nil && f == g
		case bool:
			f, _ := x.Float64()
			return (f == 1 && y) || (f == 0 && !y)
		}
		return false
	case bool:
		if y, ok := b.(Number); ok {
			return Equal(y, x)
		}
	}
	return a == b
}

// -- reading -------------------------------------------------------------------------------------------

// Decode reads one JSON document as Python's json.loads does.
func Decode(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := value(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err == nil {
		return nil, errors.New("extra data after the JSON value")
	}
	return v, nil
}

func value(d *json.Decoder, depth int) (any, error) {
	if depth > 10000 {
		return nil, errors.New("nested too deep")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := t.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := New()
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, err
				}
				v, err := value(d, depth+1)
				if err != nil {
					return nil, err
				}
				o.Set(k.(string), v)
			}
			_, err := d.Token()
			return o, err
		case '[':
			out := []any{}
			for d.More() {
				v, err := value(d, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			_, err := d.Token()
			return out, err
		}
		return nil, fmt.Errorf("unexpected %v", t)
	case json.Number:
		return PyNumber(t), nil
	}
	return t, nil
}

// PyNumber is a number as Python's json.dumps writes what json.loads read: an integer as it is, a float in repr.
func PyNumber(n Number) Number {
	s := string(n)
	if !strings.ContainsAny(s, ".eE") {
		return n
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return n
	}
	return Number(PyFloat(f))
}

// PyFloat is Python's repr of a float.
func PyFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case math.IsNaN(f):
		return "NaN"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX
	mant, exp, _ := strings.Cut(e, "e")
	x, _ := strconv.Atoi(exp)
	if x < -4 || x >= 16 {
		sign := "+"
		if x < 0 {
			sign, x = "-", -x
		}
		return fmt.Sprintf("%se%s%02d", mant, sign, x)
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// -- writing ------------------------------------------------------------------------------------------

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
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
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
		raw, err := json.Marshal(t)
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
