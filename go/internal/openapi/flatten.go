package openapi

import (
	"slices"
	"sort"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// A body that is a union of objects, flattened to one object.

// FlattenUnion is one object schema for a body that is an allOf of objects and a oneOf of object variants: every
// variant's fields are offered, the discriminator's values are merged, and its description says which fields each value
// needs. The API validates the body itself. Anything else (a $ref, a variant that isn't an inline object) is left as it is.
func FlattenUnion(schema *jsonv.Object) *jsonv.Object {
	var parts []any
	if all := schema.List(keyAllOf); len(all) > 0 {
		parts = all
	} else if schema.Has(keyOneOf) {
		parts = []any{schema}
	}
	if len(parts) == 0 {
		return schema
	}
	for _, p := range parts {
		po, ok := p.(*jsonv.Object)
		if !ok || po.Has("$ref") {
			return schema
		}
	}
	f := &flattener{properties: jsonv.New(), required: map[string]bool{}}
	for _, p := range parts {
		part := p.(*jsonv.Object)
		variants := part.List(keyOneOf)
		if len(variants) == 0 {
			f.addPlain(part)
			continue
		}
		if !f.addVariants(variants) {
			return schema
		}
	}
	f.describeNeeds()
	return f.flat()
}

// flattener gathers the fields of a union's parts and variants into one object.
type flattener struct {
	properties *jsonv.Object
	required   map[string]bool
	needs      []need
}

// need is what a variant's tag value needs: the variant's other required fields.
type need struct {
	tag   string
	value any
	rest  []string
}

// addPlain adds a part without variants: its fields and their requiredness.
func (f *flattener) addPlain(part *jsonv.Object) {
	if props := part.Obj("properties"); props != nil {
		for _, k := range props.Names() {
			f.properties.Set(k, props.Values[k])
		}
	}
	for _, r := range strs(part.Get("required")) {
		f.required[r] = true
	}
}

// addVariants adds a oneOf's variants: a field required in all of them is required; false when a variant is no inline
// object.
func (f *flattener) addVariants(variants []any) bool {
	for _, v := range variants {
		vo, ok := v.(*jsonv.Object)
		if !ok || vo.Has("$ref") || !vo.Has("properties") {
			return false
		}
	}
	common := map[string]int{}
	for _, v := range variants {
		for _, r := range distinct(strs(v.(*jsonv.Object).Get("required")), nil) {
			common[r]++
		}
	}
	for r, n := range common {
		if n == len(variants) {
			f.required[r] = true
		}
	}
	for _, v := range variants {
		variant := v.(*jsonv.Object)
		own := variant.Obj("properties")
		for _, name := range own.Names() {
			f.mergeProperty(name, own.Values[name])
		}
		if n, ok := needOf(variant, own); ok {
			f.needs = append(f.needs, n)
		}
	}
	return true
}

// mergeProperty adds a variant's field; two enums of the same field become one with the values of both.
func (f *flattener) mergeProperty(name string, value any) {
	prop, _ := value.(*jsonv.Object)
	known, _ := f.properties.Get(name).(*jsonv.Object)
	if known == nil || prop == nil || !known.Has("enum") || !prop.Has("enum") {
		if !f.properties.Has(name) {
			f.properties.Set(name, value)
		}
		return
	}
	merged := append([]any{}, known.List("enum")...)
	for _, e := range prop.List("enum") {
		if !slices.ContainsFunc(merged, func(m any) bool { return jsonv.Equal(m, e) }) {
			merged = append(merged, e)
		}
	}
	c := known.Copy()
	c.Set("enum", merged)
	f.properties.Set(name, c)
}

// needOf is the variant's tag, its first field with a single enum value, and the other fields the variant requires.
func needOf(variant, own *jsonv.Object) (need, bool) {
	for _, name := range own.Names() {
		prop, _ := own.Values[name].(*jsonv.Object)
		if prop != nil && len(prop.List("enum")) == 1 {
			rest := distinct(strs(variant.Get("required")), map[string]bool{name: true})
			sort.Strings(rest)
			return need{name, prop.List("enum")[0], rest}, true
		}
	}
	return need{}, false
}

// distinct is the list without repeats and without the names in seen, in order.
func distinct(list []string, seen map[string]bool) []string {
	if seen == nil {
		seen = map[string]bool{}
	}
	var out []string
	for _, r := range list {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// describeNeeds says in each tag's description which value needs which fields.
func (f *flattener) describeNeeds() {
	for _, n := range f.needs {
		prop, _ := f.properties.Get(n.tag).(*jsonv.Object)
		if prop == nil {
			prop = jsonv.New()
		}
		line := "`" + jsonv.PyStr(n.value) + "`"
		if len(n.rest) > 0 {
			quoted := make([]string, len(n.rest))
			for i, r := range n.rest {
				quoted[i] = "`" + r + "`"
			}
			line += " needs " + strings.Join(quoted, ", ")
		}
		c := prop.Copy()
		if d, ok := prop.Get("description").(string); ok && d != "" {
			line = d + "; " + line
		}
		c.Set("description", line)
		f.properties.Set(n.tag, c)
	}
}

// flat is the one object, its required fields sorted.
func (f *flattener) flat() *jsonv.Object {
	flat := jsonv.Of("type", "object", "properties", f.properties)
	if len(f.required) > 0 {
		names := make([]string, 0, len(f.required))
		for r := range f.required {
			names = append(names, r)
		}
		sort.Strings(names)
		l := make([]any, len(names))
		for i, n := range names {
			l[i] = n
		}
		flat.Set("required", l)
	}
	return flat
}
