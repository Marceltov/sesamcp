package openapi

import (
	"regexp"
	"slices"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// A body made of several schemas: its members merged, and the variants of a discriminator.

// members is the schemas an allOf is made of, the last occurrence of each, the schema's own keywords last.
func members(schema, defs *jsonv.Object, open []string) []*jsonv.Object {
	var out []*jsonv.Object
	add := func(list []*jsonv.Object) {
		for _, m := range list {
			if i := slices.Index(out, m); i >= 0 {
				out = append(out[:i:i], out[i+1:]...)
			}
			out = append(out, m)
		}
	}
	own := schema.Without("$ref", keyAllOf)
	name := refTo(schema.Get("$ref"))
	target := refTarget(defs, name, open)
	if target != nil {
		add(members(target, defs, append(append([]string{}, open...), name)))
		beside := schema.Without("$ref")
		if beside.Len() > 0 {
			add(members(beside, defs, open))
		}
	} else if all, ok := schema.Get(keyAllOf).([]any); ok {
		for _, m := range all {
			if mo, ok := m.(*jsonv.Object); ok {
				add(members(mo, defs, open))
			}
		}
		if own.Len() > 0 {
			add([]*jsonv.Object{own})
		}
	} else {
		add([]*jsonv.Object{schema})
	}
	return out
}

// refTarget is the definition name refers to, unless it is one of open (a loop) or there is none.
func refTarget(defs *jsonv.Object, name string, open []string) *jsonv.Object {
	if name == "" {
		return nil
	}
	for _, o := range open {
		if o == name {
			return nil
		}
	}
	t, ok := at(defs, name)
	if !ok {
		return nil
	}
	target, _ := t.(*jsonv.Object)
	return target
}

var anchoredOrPath = regexp.MustCompile(`^#|/`)

// variants is a schema whose discriminator.mapping names its variants, with their fields merged in as optional ones and
// the tag's description saying which value takes which. nil when there is no such mapping.
func variants(schema, defs *jsonv.Object) *jsonv.Object {
	d := schema.Obj("discriminator")
	tagName, ok := d.Get("propertyName").(string)
	mapping := d.Obj("mapping")
	if !ok || mapping == nil {
		return nil
	}
	own := schema.Obj("properties")
	if own == nil {
		own = jsonv.New()
	}
	found := jsonv.New() // field -> []any of distinct schemas
	var values, uses []string
	for _, value := range mapping.Names() {
		target := mapping.Values[value]
		name := mappedName(target)
		subtype, _ := defs.Get(name).(*jsonv.Object)
		if name == "" || subtype == nil {
			continue
		}
		fields := variantFields(subtype, defs, own, found)
		values = append(values, "'"+value+"'")
		if len(fields) > 0 {
			uses = append(uses, "'"+value+"' uses "+strings.Join(fields, ", "))
		}
	}
	if len(values) == 0 {
		return nil
	}
	properties := own.Copy()
	for _, p := range found.Names() {
		list := found.Values[p].([]any)
		if len(list) == 1 {
			properties.Set(p, list[0])
		} else {
			properties.Set(p, jsonv.Of(keyAnyOf, list))
		}
	}
	note := "Selects the variant. Accepted values: " + strings.Join(values, ", ") + "."
	if len(uses) > 0 {
		note += " " + strings.Join(uses, "; ") + ". Send only the fields belonging to the selected variant."
	}
	properties.Set(tagName, withNote(properties.Get(tagName), note))
	return properties
}

// mappedName is the definition a discriminator.mapping value names: a $ref, or a bare name.
func mappedName(target any) string {
	s, ok := target.(string)
	if !ok {
		return ""
	}
	name := refTo(s)
	if name == "" && !anchoredOrPath.MatchString(s) {
		name = s
	}
	return name
}

// variantFields is the fields a variant has beyond the parent's own, in order; each one's distinct schemas go into found.
func variantFields(subtype, defs, own, found *jsonv.Object) []string {
	var fields []string
	seenField := map[string]bool{}
	for _, m := range members(subtype, defs, nil) {
		props := m.Obj("properties")
		for _, p := range props.Names() {
			if own.Has(p) {
				continue
			}
			if !seenField[p] {
				seenField[p] = true
				fields = append(fields, p)
			}
			seen, _ := found.Get(p).([]any)
			if s := props.Values[p]; !containsJSON(seen, s) {
				found.Set(p, append(seen, s))
			}
		}
	}
	return fields
}

// containsJSON is whether the list holds a value that is the same JSON as v.
func containsJSON(list []any, v any) bool {
	for _, o := range list {
		if string(jsonv.Marshal(o)) == string(jsonv.Marshal(v)) {
			return true
		}
	}
	return false
}

// withNote is the tag's schema (a string if it has none) with the note after its description.
func withNote(tag any, note string) *jsonv.Object {
	schema, ok := tag.(*jsonv.Object)
	if !ok {
		schema = jsonv.Of("type", "string")
	}
	text, _ := schema.Get("description").(string)
	t := schema.Copy()
	if text != "" {
		t.Set("description", text+" "+note)
	} else {
		t.Set("description", note)
	}
	return t
}

// withVariants is the same for the definitions. A variant that is made of its parent keeps the parent's own fields only
// (`…Base`).
func withVariants(defs *jsonv.Object) *jsonv.Object {
	out := defs.Copy()
	bases := map[string]string{}
	for _, name := range defs.Names() {
		schema, ok := defs.Values[name].(*jsonv.Object)
		if !ok || schema.Has(keyOneOf) || schema.Has(keyAnyOf) {
			continue
		}
		properties := variants(schema, defs)
		if properties == nil {
			continue
		}
		rest := schema.Without("discriminator")
		base := name + "Base"
		for defs.Has(base) || out.Has(base) {
			base += "_"
		}
		withProps := rest.Copy()
		withProps.Set("properties", properties)
		out.Set(name, withProps)
		out.Set(base, rest)
		bases[name] = defPrefix + strings.ReplaceAll(strings.ReplaceAll(base, "~", "~0"), "/", "~1")
	}
	if len(bases) == 0 {
		return out
	}
	for _, name := range out.Names() {
		schema, ok := out.Values[name].(*jsonv.Object)
		if !ok {
			continue
		}
		if all, ok := schema.Get(keyAllOf).([]any); ok {
			c := schema.Copy()
			c.Set(keyAllOf, onBases(all, bases))
			out.Set(name, c)
		}
	}
	return out
}

// onBases is an allOf's members with each reference to a parent turned to its base.
func onBases(all []any, bases map[string]string) []any {
	ms := make([]any, len(all))
	for i, m := range all {
		ms[i] = m
		mo, ok := m.(*jsonv.Object)
		if !ok {
			continue
		}
		if base, ok := bases[refTo(mo.Get("$ref"))]; ok {
			c := mo.Copy()
			c.Set("$ref", base)
			ms[i] = c
		}
	}
	return ms
}

// mergedAll is a schema with its allOf's members' properties and required fields as its own.
func mergedAll(schema, defs *jsonv.Object) *jsonv.Object {
	properties := jsonv.New()
	var required []any
	seen := map[string]bool{}
	for _, m := range members(schema, defs, nil) {
		props := m.Obj("properties")
		for _, k := range props.Names() {
			properties.Set(k, props.Values[k])
		}
		for _, r := range m.List("required") {
			if s, ok := r.(string); ok && !seen[s] {
				seen[s] = true
				required = append(required, s)
			}
		}
	}
	rest := schema.Without(keyAllOf)
	rest.Set("properties", properties)
	if len(required) > 0 {
		rest.Set("required", required)
	}
	return rest
}

// mergedBody is a body's schema with its allOf merged: of two definitions of a field the later counts.
func mergedBody(schema, defs *jsonv.Object) *jsonv.Object {
	out := schema
	if _, ok := schema.Get(keyAllOf).([]any); ok {
		out = mergedAll(schema, defs)
	}
	tag := variants(out, defs)
	if tag == nil {
		return out
	}
	rest := out.Without("discriminator")
	rest.Set("properties", tag)
	return rest
}
