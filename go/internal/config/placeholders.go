package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// `{name}` placeholders in the config file's requests and headers, filled per login or per request (credentials.py).
// `{{` and `}}` are literal braces. In a JSON body, a string that renders empty drops its key, so an optional form field
// left blank is not sent at all. The text is read as Python's string.Formatter reads it.

type field struct {
	literal string
	name    *string
	spec    string
	conv    string
}

func parseFormat(s string) ([]field, error) {
	var out []field
	var lit strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '}' {
			if i+1 < len(s) && s[i+1] == '}' {
				lit.WriteByte('}')
				i++
				continue
			}
			//lint:ignore ST1005 Python's message, word for word
			return nil, errors.New("Single '}' encountered in format string")
		}
		if c != '{' {
			lit.WriteByte(c)
			continue
		}
		if i+1 < len(s) && s[i+1] == '{' {
			lit.WriteByte('{')
			i++
			continue
		}
		j, err := closingBrace(s, i)
		if err != nil {
			return nil, err
		}
		f, err := replacement(s[i+1 : j])
		if err != nil {
			return nil, err
		}
		f.literal = lit.String()
		out = append(out, f)
		lit.Reset()
		i = j
	}
	if lit.Len() > 0 || len(out) == 0 {
		out = append(out, field{literal: lit.String()})
	}
	return out, nil
}

// closingBrace is where the replacement field opened at s[i] ends: braces nest in it.
func closingBrace(s string, i int) (int, error) {
	depth := 1
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return j, nil
			}
		}
	}
	return 0, errors.New("expected '}' before end of string")
}

// replacement is a replacement field's name, conversion and format spec: `name!conv:spec`.
func replacement(inner string) (field, error) {
	name, spec, conv := inner, "", ""
	if k := strings.IndexAny(inner, "!:"); k >= 0 {
		name = inner[:k]
		rest := inner[k:]
		if rest[0] == '!' {
			if len(rest) < 2 {
				return field{}, errors.New("end of string while looking for conversion specifier")
			}
			conv = rest[1:2]
			rest = rest[2:]
			if rest != "" && rest[0] != ':' {
				return field{}, errors.New("expected ':' after conversion specifier")
			}
		}
		if rest != "" {
			spec = rest[1:]
		}
	}
	return field{name: &name, spec: spec, conv: conv}, nil
}

// Placeholders is every placeholder name in a string, or in the strings of a mapping or list, recursively.
func Placeholders(v any) (map[string]bool, error) {
	out := map[string]bool{}
	return out, placeholders(v, out)
}

// placeholders adds the placeholder names in v to out.
func placeholders(v any, out map[string]bool) error {
	var items []any
	switch t := v.(type) {
	case string:
		fs, err := parseFormat(t)
		if err != nil {
			return err
		}
		for _, f := range fs {
			if f.name != nil {
				out[*f.name] = true
			}
		}
		return nil
	case *Map:
		for _, k := range t.Keys {
			items = append(items, t.Values[k])
		}
	case []any:
		items = t
	case []string:
		for _, x := range t {
			items = append(items, x)
		}
	case Pairs:
		for _, p := range t {
			items = append(items, p.Value)
		}
	}
	for _, x := range items {
		if err := placeholders(x, out); err != nil {
			return err
		}
	}
	return nil
}

// MustPlaceholders is Placeholders for text the config check has read already.
func MustPlaceholders(v any) map[string]bool {
	out, _ := Placeholders(v)
	return out
}

// IsIdentifier is Python's str.isidentifier.
func IsIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == '_' || unicode.IsLetter(r) || unicode.Is(unicode.Nl, r) {
			continue
		}
		if i > 0 && (unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Pc, r)) {
			continue
		}
		return false
	}
	return true
}

// MissingError is a placeholder without a value.
type MissingError struct{ Name string }

func (e MissingError) Error() string { return "no value for {" + e.Name + "}" }

// Render fills the placeholders: plain {name} only, no format specs or attribute access.
func Render(s string, vars map[string]string) (string, error) {
	fs, err := parseFormat(s)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.literal)
		if f.name == nil {
			continue
		}
		if f.spec != "" || f.conv != "" || !IsIdentifier(*f.name) {
			return "", fmt.Errorf("only plain {name} placeholders are allowed, got {%s}", *f.name)
		}
		v, ok := vars[*f.name]
		if !ok {
			return "", MissingError{*f.name}
		}
		b.WriteString(v)
	}
	return b.String(), nil
}

// RenderJSON renders every string of a JSON body; a key whose value renders empty is left out.
func RenderJSON(v any, vars map[string]string) (any, error) {
	switch t := v.(type) {
	case string:
		return Render(t, vars)
	case *Map:
		out := &Map{Values: map[string]any{}}
		for _, k := range t.Keys {
			r, err := RenderJSON(t.Values[k], vars)
			if err != nil {
				return nil, err
			}
			if s, ok := r.(string); ok && s == "" {
				continue
			}
			out.Set(k, r)
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			r, err := RenderJSON(x, vars)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	}
	return v, nil
}

// Pick is the value at a dotted path, e.g. `data.0.token`: names into objects, numbers into lists. ok is false when it
// isn't there. data is JSON decoded with UseNumber, objects as *Map or map[string]any.
func Pick(data any, path string) (any, bool) {
	for _, part := range strings.Split(path, ".") {
		switch t := data.(type) {
		case *Map:
			v, ok := t.Values[part]
			if !ok {
				return nil, false
			}
			data = v
		case map[string]any:
			v, ok := t[part]
			if !ok {
				return nil, false
			}
			data = v
		case []any:
			n, err := strconv.Atoi(part)
			if err != nil || !isDecimal(part) || n >= len(t) {
				return nil, false
			}
			data = t[n]
		default:
			return nil, false
		}
	}
	return data, true
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// VarFunctions are what a `vars:` entry may use: {"name": {"<function>": "<template>"}}.
var VarFunctions = map[string]func(string) string{
	"base64": func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) },
}

// ComputeVars is the variables with the derived ones (`vars`) added, in their order.
func ComputeVars(defs []Var, vars map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(vars)+len(defs))
	for k, v := range vars {
		out[k] = v
	}
	for _, d := range defs {
		r, err := Render(d.Template, out)
		if err != nil {
			return nil, err
		}
		out[d.Name] = VarFunctions[d.Function](r)
	}
	return out, nil
}

// PyStr is Python's str() of a JSON value as the login takes it: a text, a whole number, or true/false.
func PyStr(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		s := t.String()
		if strings.ContainsAny(s, ".eE") {
			return "", false
		}
		return s, true
	case bool:
		if t {
			return "True", true
		}
		return "False", true
	}
	return "", false
}
