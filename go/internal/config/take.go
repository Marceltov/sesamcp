package config

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// A take path is a dotted path as Pick follows it, where a part `name[field="value"]` picks the one entry of the list
// at name whose field (a dotted path in the entry) is that text or whole number: `data[company.id="x"].token`.

var selector = regexp.MustCompile(`^([^\[\]"]*)\[([^\[\]"=]+)="([^"]+)"\]$`)

type takePart struct {
	name, field, value string
	selects            bool
}

// takeParts splits a take path at the dots outside a selector's brackets and quotes.
func takeParts(path string) ([]takePart, error) {
	var parts []string
	var part strings.Builder
	bracket, quote := false, false
	for _, c := range path {
		if c == '.' && !bracket {
			parts = append(parts, part.String())
			part.Reset()
			continue
		}
		switch {
		case bracket && c == '"':
			quote = !quote
		case c == '[' && !quote:
			bracket = true
		case c == ']' && !quote:
			bracket = false
		}
		part.WriteRune(c)
	}
	parts = append(parts, part.String())
	out := make([]takePart, 0, len(parts))
	for _, p := range parts {
		if !strings.ContainsAny(p, `[]"`) {
			out = append(out, takePart{name: p})
			continue
		}
		m := selector.FindStringSubmatch(p)
		if m == nil {
			return nil, fmt.Errorf(`%s is no path: a list entry is picked with name[field="value"]`, jsonv.PyRepr(path))
		}
		out = append(out, takePart{name: m[1], field: m[2], value: m[3], selects: true})
	}
	return out, nil
}

// CheckTake is whether a take path's selectors are written right.
func CheckTake(path string) error {
	_, err := takeParts(path)
	return err
}

// Take is the value at a take path. found is false when it isn't there or no entry matches; many is true when a
// selector matches more than one entry.
func Take(data any, path string) (v any, found, many bool) {
	parts, err := takeParts(path)
	if err != nil {
		return nil, false, false
	}
	for _, p := range parts {
		if p.name != "" || !p.selects {
			if data, found = Pick(data, p.name); !found {
				return nil, false, false
			}
		}
		if !p.selects {
			continue
		}
		hits := matching(data, p.field, p.value)
		switch len(hits) {
		case 0:
			return nil, false, false
		case 1:
			data = hits[0]
		default:
			return nil, false, true
		}
	}
	return data, true, false
}

// matching is the entries of a list whose field is the value; none when data is no list.
func matching(data any, field, value string) []any {
	list, _ := data.([]any)
	var hits []any
	for _, entry := range list {
		x, ok := Pick(entry, field)
		if !ok {
			continue
		}
		if text, ok := selectorText(x); ok && text == value {
			hits = append(hits, entry)
		}
	}
	return hits
}

// selectorText is a value as a selector compares it: a text, or a whole number.
func selectorText(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		s := t.String()
		return s, !strings.ContainsAny(s, ".eE")
	}
	return "", false
}
