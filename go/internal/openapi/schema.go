package openapi

import (
	"slices"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// JSON Schema from OpenAPI's: a spec's schema as a tool's input describes it.

var (
	dropped = map[string]bool{"nullable": true, "discriminator": true, "readOnly": true, "writeOnly": true, "xml": true, "externalDocs": true, "deprecated": true}
	maps    = map[string]bool{"properties": true, "$defs": true, "patternProperties": true, "dependentSchemas": true}
	single  = map[string]bool{"items": true, "additionalProperties": true, "not": true, "if": true, "then": true, "else": true, "contains": true,
		"propertyNames": true, "unevaluatedProperties": true}
	lists = map[string]bool{keyAllOf: true, keyAnyOf: true, keyOneOf: true, "prefixItems": true}
)

// scopes is the schemas that describe the same value as this one: what its $ref reaches and its allOf members, each once.
func scopes(schema *jsonv.Object, defs *jsonv.Object, seen map[string]bool) []*jsonv.Object {
	if seen == nil {
		seen = map[string]bool{}
	}
	out := []*jsonv.Object{schema}
	if ref := refTo(schema.Get("$ref")); ref != "" && !seen[ref] {
		seen[ref] = true
		if target, ok := at(defs, ref); ok {
			if t, ok := target.(*jsonv.Object); ok {
				out = append(out, scopes(t, defs, seen)...)
			}
		}
	}
	for _, m := range schema.List(keyAllOf) {
		if mo, ok := m.(*jsonv.Object); ok {
			out = append(out, scopes(mo, defs, seen)...)
		}
	}
	return out
}

func readOnly(s *jsonv.Object) bool {
	v := s.Get("readOnly")
	if v == nil || v == false {
		return false
	}
	if n, ok := v.(jsonv.Number); ok {
		f, _ := n.Float64()
		return f != 0
	}
	if t, ok := v.(string); ok {
		return t != ""
	}
	return true
}

// withoutReadOnly is an object without the properties only the server sets.
func withoutReadOnly(schema, defs *jsonv.Object) *jsonv.Object {
	names := map[string]bool{}
	for _, scope := range scopes(schema, defs, nil) {
		props := scope.Obj("properties")
		for _, name := range props.Names() {
			if p, ok := props.Values[name].(*jsonv.Object); ok && slices.ContainsFunc(scopes(p, defs, nil), readOnly) {
				names[name] = true
			}
		}
	}
	if len(names) == 0 {
		return schema
	}
	return droppedNames(schema, names)
}

func droppedNames(schema *jsonv.Object, names map[string]bool) *jsonv.Object {
	out := schema.Copy()
	if props := out.Obj("properties"); props != nil {
		kept := jsonv.New()
		for _, k := range props.Names() {
			if !names[k] {
				kept.Set(k, props.Values[k])
			}
		}
		out.Set("properties", kept)
	}
	if req, ok := out.Get("required").([]any); ok {
		kept := slices.DeleteFunc(slices.Clone(req), func(r any) bool {
			s, ok := r.(string)
			return ok && names[s]
		})
		if len(kept) == 0 {
			out.Delete("required")
		} else {
			out.Set("required", kept)
		}
	}
	for _, k := range combinators {
		if members, ok := out.Get(k).([]any); ok {
			out.Set(k, membersWithout(members, names))
		}
	}
	return out
}

// combinators is the keywords whose members are schemas of the same value.
var combinators = []string{keyAllOf, keyAnyOf, keyOneOf}

// membersWithout is the members with those properties dropped from each that is a schema.
func membersWithout(members []any, names map[string]bool) []any {
	ms := make([]any, len(members))
	for i, m := range members {
		if mo, ok := m.(*jsonv.Object); ok {
			ms[i] = droppedNames(mo, names)
		} else {
			ms[i] = m
		}
	}
	return ms
}

var nullType = func() *jsonv.Object { return jsonv.Of("type", typeNull) }

func truthyJS(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case jsonv.Number:
		f, _ := t.Float64()
		return f != 0
	}
	return true
}

func contains(l []any, v any) bool {
	for _, x := range l {
		if jsonv.Equal(x, v) && (x == nil) == (v == nil) {
			return true
		}
	}
	return false
}

// nullable is OpenAPI 3.0's nullable as 3.1 says it: null among the types, the variants or the values.
func nullable(out *jsonv.Object) {
	switch t := out.Get("type").(type) {
	case string:
		out.Set("type", []any{t, typeNull})
	case []any:
		if !contains(t, typeNull) {
			out.Set("type", append(append([]any{}, t...), typeNull))
		}
	default:
		if one, ok := out.Get(keyOneOf).([]any); ok {
			out.Set(keyAnyOf, append(append([]any{}, one...), nullType()))
			out.Delete(keyOneOf)
		} else if anyOf, ok := out.Get(keyAnyOf).([]any); ok {
			if !hasNullType(anyOf) {
				out.Set(keyAnyOf, append(append([]any{}, anyOf...), nullType()))
			}
		} else if all, ok := out.Get(keyAllOf).([]any); ok {
			out.Set(keyAnyOf, []any{jsonv.Of(keyAllOf, all), nullType()})
			out.Delete(keyAllOf)
		}
	}
	if enum, ok := out.Get("enum").([]any); ok && !contains(enum, nil) {
		out.Set("enum", append(append([]any{}, enum...), nil))
	}
}

// hasNullType is whether one of the schemas is of type null.
func hasNullType(schemas []any) bool {
	for _, m := range schemas {
		if mo, ok := m.(*jsonv.Object); ok && mo.Get("type") == typeNull {
			return true
		}
	}
	return false
}

// exclusiveBounds is OpenAPI 3.0's boolean exclusive bounds with the bound each qualifies.
var exclusiveBounds = [][2]string{{"exclusiveMinimum", "minimum"}, {"exclusiveMaximum", "maximum"}}

// from30 is OpenAPI 3.0's `nullable` and boolean exclusive bounds.
func from30(schema *jsonv.Object) *jsonv.Object {
	out := schema.Without("nullable")
	if truthyJS(schema.Get("nullable")) {
		nullable(out)
	}
	for _, pair := range exclusiveBounds {
		flag, bound := pair[0], pair[1]
		on, ok := out.Get(flag).(bool)
		if !ok {
			continue
		}
		out.Delete(flag)
		if on && out.Has(bound) {
			out.Set(flag, out.Get(bound))
			out.Delete(bound)
		}
	}
	return out
}

// tagged keeps a discriminator's tag mandatory once the keyword is dropped.
func tagged(schema *jsonv.Object) *jsonv.Object {
	d := schema.Obj("discriminator")
	tag, ok := d.Get("propertyName").(string)
	if !ok {
		return schema
	}
	out := schema.Copy()
	need := func(m any) any {
		mo, ok := m.(*jsonv.Object)
		if !ok || !mo.Obj("properties").Has(tag) {
			return m
		}
		req, _ := mo.Get("required").([]any)
		if contains(req, tag) {
			return m
		}
		c := mo.Copy()
		c.Set("required", append(append([]any{}, req...), tag))
		return c
	}
	for _, k := range []string{keyAnyOf, keyOneOf} {
		if members, ok := out.Get(k).([]any); ok {
			ms := make([]any, len(members))
			for i, m := range members {
				ms[i] = need(m)
			}
			out.Set(k, ms)
		}
	}
	return out
}

func convert(input any, v30 bool, defs *jsonv.Object) any {
	in, ok := input.(*jsonv.Object)
	if !ok {
		return input
	}
	schema := withoutReadOnly(in, defs)
	if v30 {
		schema = from30(schema)
	}
	if schema.Has(keyOneOf) {
		rest := schema.Without(keyOneOf)
		rest.Set(keyAnyOf, schema.Get(keyOneOf))
		schema = rest
	}
	schema = tagged(schema)
	out := jsonv.New()
	for _, k := range schema.Names() {
		v := schema.Values[k]
		if dropped[k] {
			continue
		}
		if vo, ok := v.(*jsonv.Object); ok && maps[k] {
			m := jsonv.New()
			for _, name := range vo.Names() {
				m.Set(name, convert(vo.Values[name], v30, defs))
			}
			out.Set(k, m)
		} else if single[k] {
			out.Set(k, convert(v, v30, defs))
		} else if vl, ok := v.([]any); ok && lists[k] {
			l := make([]any, len(vl))
			for i, s := range vl {
				l[i] = convert(s, v30, defs)
			}
			out.Set(k, l)
		} else {
			out.Set(k, v)
		}
	}
	return out
}
