// Package jsonv is JSON as Python's json module and PyYAML read it: objects keep the order of their keys, and numbers keep
// their spelling (a float is written as Python writes it, `10.0` stays `10.0`). A spec read this way gives the same tools,
// in the same order, as the Python service makes of it.
//
// A value is nil, bool, string, Number, []any or *Object.
package jsonv

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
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
		return ok && objectsEqual(x, y)
	case []any:
		y, ok := b.([]any)
		return ok && listsEqual(x, y)
	case Number:
		return numberEqual(x, b)
	case bool:
		if y, ok := b.(Number); ok {
			return numberEqual(y, x)
		}
	}
	return a == b
}

func objectsEqual(x, y *Object) bool {
	if len(x.Keys) != len(y.Keys) {
		return false
	}
	for k, v := range x.Values {
		w, ok := y.Values[k]
		if !ok || !Equal(v, w) {
			return false
		}
	}
	return true
}

func listsEqual(x, y []any) bool {
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if !Equal(x[i], y[i]) {
			return false
		}
	}
	return true
}

// numberEqual compares a number with a number by value, and with a bool as Python does (1 is True, 0 is False).
func numberEqual(x Number, b any) bool {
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
}

// -- reading -------------------------------------------------------------------------------------------

// Decode reads one JSON document as Python's json.loads does with a str: NaN, Infinity and -Infinity are numbers, and
// anything after the value but whitespace is an error ("Extra data").
func Decode(data []byte) (any, error) {
	data, nonFinite := nonFinite(data)
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	r := reader{d, nonFinite}
	v, err := r.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("extra data after the JSON value")
	}
	return v, nil
}

// DecodeBytes reads one JSON document as Python's json.loads does with bytes: the encoding is found as Python finds it
// (a UTF-8 byte order mark is skipped, UTF-16 and UTF-32 are read), then as Decode.
func DecodeBytes(data []byte) (any, error) {
	text, err := pyDecodeText(data)
	if err != nil {
		return nil, err
	}
	return Decode(text)
}

// pyDecodeText is the bytes as UTF-8, in the encoding Python's json.detect_encoding names.
func pyDecodeText(b []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(b, []byte{0, 0, 0xfe, 0xff}):
		return utf32(b[4:], binary.BigEndian)
	case bytes.HasPrefix(b, []byte{0xff, 0xfe, 0, 0}):
		return utf32(b[4:], binary.LittleEndian)
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		return utf16Text(b[2:], binary.BigEndian)
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		return utf16Text(b[2:], binary.LittleEndian)
	case bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}):
		return b[3:], nil
	case len(b) >= 4 && b[0] == 0 && b[1] != 0:
		return utf16Text(b, binary.BigEndian)
	case len(b) >= 4 && b[0] == 0:
		return utf32(b, binary.BigEndian)
	case len(b) >= 4 && b[1] == 0 && (b[2] != 0 || b[3] != 0):
		return utf16Text(b, binary.LittleEndian)
	case len(b) >= 4 && b[1] == 0:
		return utf32(b, binary.LittleEndian)
	case len(b) == 2 && b[0] == 0:
		return utf16Text(b, binary.BigEndian)
	case len(b) == 2 && b[1] == 0:
		return utf16Text(b, binary.LittleEndian)
	}
	return b, nil
}

func utf16Text(b []byte, order binary.ByteOrder) ([]byte, error) {
	if len(b)%2 != 0 {
		return nil, errors.New("truncated UTF-16")
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	return []byte(string(utf16.Decode(units))), nil
}

func utf32(b []byte, order binary.ByteOrder) ([]byte, error) {
	if len(b)%4 != 0 {
		return nil, errors.New("truncated UTF-32")
	}
	var out strings.Builder
	for i := 0; i < len(b); i += 4 {
		r := order.Uint32(b[i:])
		if r > unicode.MaxRune {
			return nil, errors.New("not UTF-32")
		}
		out.WriteRune(rune(r))
	}
	return []byte(out.String()), nil
}

// nonFinite finds NaN, Infinity and -Infinity outside strings, which encoding/json refuses: each becomes 0 or -0 padded
// with spaces to its length, and the map has it by its offset, so the reader gives the number back as Python spells it.
func nonFinite(data []byte) ([]byte, map[int64]Number) {
	var found map[int64]Number
	var out []byte
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			switch c {
			case '\\':
				i++
			case '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if i > 0 && partOfLiteral(data[i-1]) {
			continue
		}
		for _, word := range []string{"NaN", "Infinity", "-Infinity"} {
			if !bytes.HasPrefix(data[i:], []byte(word)) {
				continue
			}
			if out == nil {
				out, found = bytes.Clone(data), map[int64]Number{}
			}
			zero := "0"
			if word[0] == '-' {
				zero = "-0"
			}
			copy(out[i:], zero+strings.Repeat(" ", len(word)-len(zero)))
			found[int64(i)] = Number(word)
			i += len(word) - 1
			break
		}
	}
	if out == nil {
		return data, nil
	}
	return out, found
}

func partOfLiteral(c byte) bool {
	return c == '-' || c == '+' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

type reader struct {
	d         *json.Decoder
	nonFinite map[int64]Number
}

func (r reader) value(depth int) (any, error) {
	d := r.d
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
			return r.object(depth)
		case '[':
			return r.list(depth)
		}
		return nil, fmt.Errorf("unexpected %v", t)
	case json.Number:
		if n, ok := r.nonFinite[d.InputOffset()-int64(len(t))]; ok {
			return n, nil
		}
		return PyNumber(t), nil
	}
	return t, nil
}

// object reads an object's members, the opening brace read.
func (r reader) object(depth int) (any, error) {
	d := r.d
	o := New()
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, err
		}
		v, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		o.Set(k.(string), v)
	}
	_, err := d.Token()
	return o, err
}

// list reads a list's items, the opening bracket read.
func (r reader) list(depth int) (any, error) {
	d := r.d
	out := []any{}
	for d.More() {
		v, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	_, err := d.Token()
	return out, err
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
