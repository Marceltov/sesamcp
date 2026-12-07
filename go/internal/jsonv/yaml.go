package jsonv

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// YAMLError says where a YAML document is broken, without quoting it: a value that stands there may be a secret.
type YAMLError struct{ Line, Column int }

func (e *YAMLError) Error() string {
	if e.Line == 0 {
		return "not valid YAML"
	}
	return fmt.Sprintf("line %d, column %d", e.Line, e.Column)
}

var yamlAt = regexp.MustCompile(`line (\d+)(?:, column (\d+))?`)

// PyYAML's booleans (YAML 1.1), which YAML 1.2 reads as text.
var bools = map[string]bool{"yes": true, "Yes": true, "YES": true, "on": true, "On": true, "ON": true,
	"no": false, "No": false, "NO": false, "off": false, "Off": false, "OFF": false}

// DecodeYAML reads a YAML document as PyYAML's safe_load does, with every key as Python's str() of it.
func DecodeYAML(text []byte) (any, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(text, &doc); err != nil {
		e := &YAMLError{}
		if m := yamlAt.FindStringSubmatch(err.Error()); m != nil {
			e.Line, _ = strconv.Atoi(m[1])
			e.Column, _ = strconv.Atoi(m[2])
			if e.Column == 0 {
				e.Column = 1
			}
		}
		return nil, e
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, nil
	}
	return node(doc.Content[0], 0)
}

func node(n *yaml.Node, depth int) (any, error) {
	if depth > 1000 {
		return nil, errors.New("nested too deep")
	}
	switch n.Kind {
	case yaml.AliasNode:
		return node(n.Alias, depth+1)
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return node(n.Content[0], depth+1)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := node(c, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		return mapping(n, depth)
	case yaml.ScalarNode:
		return scalar(n)
	}
	return nil, nil
}

// PyStr is Python's str() of a value.
func PyStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case Number:
		return string(t)
	case []any, *Object:
		return string(Dumps(t, Style{Spaced: true}))
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

// PyRepr is Python's repr() of a value, as str() of a dict or list shows what it holds.
func PyRepr(v any) string {
	switch t := v.(type) {
	case string:
		return pyStrRepr(t)
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case Number:
		return string(t)
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = PyRepr(x)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *Object:
		parts := make([]string, len(t.Keys))
		for i, k := range t.Keys {
			parts[i] = pyStrRepr(k) + ": " + PyRepr(t.Values[k])
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return fmt.Sprint(v)
}

func pyStrRepr(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = '"'
	}
	var b strings.Builder
	b.WriteByte(q)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == rune(q):
			b.WriteByte('\\')
			b.WriteByte(q)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(q)
	return b.String()
}

// PyStrOf is Python's str() of a decoded JSON value: a dict or list as its repr.
func PyStrOf(v any) string {
	switch v.(type) {
	case []any, *Object:
		return PyRepr(v)
	}
	return PyStr(v)
}

// mapping is a mapping node, its keys in order; a merge key (<<) adds the keys the mapping doesn't have itself.
func mapping(n *yaml.Node, depth int) (any, error) {
	out := New()
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, err := node(n.Content[i], depth+1)
		if err != nil {
			return nil, err
		}
		v, err := node(n.Content[i+1], depth+1)
		if err != nil {
			return nil, err
		}
		if k == "<<" && n.Content[i].Tag == "!!merge" {
			mergeKeys(out, v)
			continue
		}
		out.Set(PyStr(k), v)
	}
	return out, nil
}

// mergeKeys adds a merge key's mapping (`<<: *base`) to the object: the keys it doesn't have yet.
func mergeKeys(out *Object, v any) {
	m, ok := v.(*Object)
	if !ok {
		return
	}
	for _, mk := range m.Keys {
		if !out.Has(mk) {
			out.Set(mk, m.Values[mk])
		}
	}
}

// scalar is a scalar node as Python's YAML loader reads it.
func scalar(n *yaml.Node) (any, error) {
	if n.Style == 0 && n.Tag == "!!str" {
		if b, ok := bools[n.Value]; ok {
			return b, nil
		}
	}
	switch n.Tag {
	case "!!str", "!!timestamp", "!!binary":
		return n.Value, nil
	case "!!null":
		return nil, nil
	case "!!bool":
		var b bool
		if err := n.Decode(&b); err != nil {
			return nil, &YAMLError{n.Line, n.Column}
		}
		return b, nil
	case "!!int":
		var i int64
		if err := n.Decode(&i); err == nil {
			return Number(strconv.FormatInt(i, 10)), nil
		}
		var f float64
		if err := n.Decode(&f); err == nil {
			return Number(strconv.FormatFloat(f, 'f', 0, 64)), nil
		}
		return nil, &YAMLError{n.Line, n.Column}
	case "!!float":
		var f float64
		if err := n.Decode(&f); err != nil {
			return nil, &YAMLError{n.Line, n.Column}
		}
		return Number(PyFloat(f)), nil
	}
	return n.Value, nil
}
