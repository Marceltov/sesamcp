package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// Map is a mapping that keeps its order: the config's `vars` are derived in order, and a JSON body is sent as written.
type Map struct {
	Keys   []string
	Values map[string]any
}

// Set adds or replaces a key, keeping the first place of a key.
func (m *Map) Set(k string, v any) {
	if m.Values == nil {
		m.Values = map[string]any{}
	}
	if _, ok := m.Values[k]; !ok {
		m.Keys = append(m.Keys, k)
	}
	m.Values[k] = v
}

// MarshalJSON writes the keys in their order.
func (m *Map) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range m.Keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		vb, err := marshal(m.Values[k])
		if err != nil {
			return nil, err
		}
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// Pair is one entry of a mapping of texts, in its place.
type Pair struct{ Key, Value string }

// Pairs is a mapping of texts that keeps its order.
type Pairs []Pair

// Get is the value of a key.
func (p Pairs) Get(k string) (string, bool) {
	for _, x := range p {
		if x.Key == k {
			return x.Value, true
		}
	}
	return "", false
}

// yamlError says where a YAML error is, without the line itself: a value that stands there may be a secret.
var yamlLine = regexp.MustCompile(`line (\d+)`)

type yamlError struct{ where string }

func (e yamlError) Error() string { return "is not valid YAML" + e.where }

// parseYAML reads YAML into nil, bool, int64, float64, string, []any and *Map.
func parseYAML(text []byte) (any, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(text, &doc); err != nil {
		where := ""
		if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
			where = ": line " + m[1]
		}
		return nil, yamlError{where}
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, nil
	}
	return convert(doc.Content[0], 0)
}

func convert(n *yaml.Node, depth int) (any, error) {
	if depth > 200 {
		return nil, yamlError{": nested too deep"}
	}
	switch n.Kind {
	case yaml.AliasNode:
		return convert(n.Alias, depth+1)
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return convert(n.Content[0], depth+1)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := convert(c, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		return convertMap(n, depth)
	case yaml.ScalarNode:
		return convertScalar(n)
	}
	return nil, nil
}

// convertMap is a mapping, its keys in order; a key that is no text is kept as one that can't match a field.
func convertMap(n *yaml.Node, depth int) (any, error) {
	out := &Map{Values: map[string]any{}}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, err := convert(n.Content[i], depth+1)
		if err != nil {
			return nil, err
		}
		v, err := convert(n.Content[i+1], depth+1)
		if err != nil {
			return nil, err
		}
		ks, ok := k.(string)
		if !ok {
			// A key that is no text: pydantic refuses it where a text is expected, and so does the check here.
			ks = fmt.Sprintf("\x00%v", k)
		}
		out.Set(ks, v)
	}
	return out, nil
}

// convertScalar is a scalar as Python's YAML loader reads it; a timestamp stays text.
func convertScalar(n *yaml.Node) (any, error) {
	if n.Tag == "!!timestamp" {
		return n.Value, nil
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, yamlError{fmt.Sprintf(": line %d", n.Line)}
	}
	switch t := v.(type) {
	case int:
		return int64(t), nil
	case uint64:
		return float64(t), nil
	}
	return v, nil
}
