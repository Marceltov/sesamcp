package openapi

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// One operation of the spec as a tool's input: its parameters and JSON body as one flat object, in plain JSON Schema, and
// where each argument goes in the request. The Python service generates the same inputs with FastMCP; the TypeScript one
// with typescript/src/service/operation.ts, which this follows; conformance/test_inputs.py compares them.

// Place is where an argument goes.
type Place struct {
	In      string // path, query, header, cookie, body
	Name    string
	Schema  *jsonv.Object
	Style   string
	Explode *bool
}

// Body is an operation's request body.
type Body struct {
	Type       string
	Required   bool
	Schema     *jsonv.Object
	Encoding   *jsonv.Object
	Properties bool // its schema has properties: the arguments are its fields
}

// Operation is one operation as a tool.
type Operation struct {
	Name     string
	ID       string // the operationId, as the spec writes it; "" when it has none
	HasID    bool
	Method   string // in capitals
	Path     string
	Text     string
	Input    *jsonv.Object // the tool's input schema
	Places   map[string]*Place
	PathArgs map[string]string // the path parameters: argument name by parameter name
	Body     *Body
	Schemas  *jsonv.Object // the spec's schemas, for what the request needs to know about a value
}

const (
	component = "#/components/schemas/"
	defPrefix = "#/$defs/"
)

func unescape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
}

// at is what a JSON pointer reaches.
func at(root any, pointer string) (any, bool) {
	node := root
	for _, part := range strings.Split(pointer, "/") {
		key := unescape(part)
		switch t := node.(type) {
		case []any:
			n, err := strconv.Atoi(key)
			if err != nil || n < 0 || n >= len(t) || strings.TrimLeft(key, "0123456789") != "" {
				return nil, false
			}
			node = t[n]
		case *jsonv.Object:
			if !t.Has(key) {
				return nil, false
			}
			node = t.Get(key)
		default:
			return nil, false
		}
	}
	return node, true
}

// ErrExternal is a $ref outside the document.
var ErrExternal = errors.New("external reference")

// resolved is the thing behind a node's $refs, which must be in this document.
func resolved(spec Spec, node any) (*jsonv.Object, error) {
	for hops := 0; ; hops++ {
		o, ok := node.(*jsonv.Object)
		if !ok {
			return jsonv.New(), nil
		}
		ref, ok := o.Get("$ref").(string)
		if !ok {
			return o, nil
		}
		if !strings.HasPrefix(ref, "#/") {
			return nil, errors.New("External or non-local reference not supported: " + ref + ".")
		}
		if hops >= 32 {
			return jsonv.New(), nil
		}
		node, _ = at(spec, ref[2:])
	}
}

// refTo is the definition a reference leads to, by the whole pointer behind it; "" for any other reference.
func refTo(ref any) string {
	s, ok := ref.(string)
	if !ok {
		return ""
	}
	if strings.HasPrefix(s, defPrefix) {
		return s[len(defPrefix):]
	}
	if strings.HasPrefix(s, component) {
		return s[len(component):]
	}
	return ""
}

// toDefs turns references into the components into references into $defs.
func toDefs(node any) any {
	switch t := node.(type) {
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = toDefs(x)
		}
		return out
	case *jsonv.Object:
		out := jsonv.New()
		for _, k := range t.Names() {
			v := t.Values[k]
			if s, ok := v.(string); k == "$ref" && ok && strings.HasPrefix(s, component) {
				out.Set(k, defPrefix+s[len(component):])
			} else {
				out.Set(k, toDefs(v))
			}
		}
		return out
	}
	return node
}

// -- JSON Schema from OpenAPI's --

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
			p, ok := props.Values[name].(*jsonv.Object)
			if !ok {
				continue
			}
			for _, s := range scopes(p, defs, nil) {
				if readOnly(s) {
					names[name] = true
					break
				}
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
		var kept []any
		for _, r := range req {
			if s, ok := r.(string); !ok || !names[s] {
				kept = append(kept, r)
			}
		}
		if len(kept) == 0 {
			out.Delete("required")
		} else {
			out.Set("required", kept)
		}
	}
	for _, k := range []string{keyAllOf, keyAnyOf, keyOneOf} {
		if members, ok := out.Get(k).([]any); ok {
			ms := make([]any, len(members))
			for i, m := range members {
				if mo, ok := m.(*jsonv.Object); ok {
					ms[i] = droppedNames(mo, names)
				} else {
					ms[i] = m
				}
			}
			out.Set(k, ms)
		}
	}
	return out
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

// from30 is OpenAPI 3.0's `nullable` and boolean exclusive bounds.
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

func from30(schema *jsonv.Object) *jsonv.Object {
	out := schema.Without("nullable")
	if truthyJS(schema.Get("nullable")) {
		nullable(out)
	}
	for _, pair := range [][2]string{{"exclusiveMinimum", "minimum"}, {"exclusiveMaximum", "maximum"}} {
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

// -- references into the schema itself --

const (
	maxNodes = 100_000
	maxDepth = 128
	maxText  = 5_000_000
)

var errCannotInline = errors.New("cannot inline")

// inlined is the schema with every reference replaced by what it names; some clients follow none. nil where that never
// ends, or gets too big.
func inlined(root *jsonv.Object) *jsonv.Object {
	defs := root.Obj("$defs")
	if defs == nil {
		defs = jsonv.New()
	}
	in := &inliner{defs: defs}
	out, err := in.walk(root, nil, 0, true)
	if err != nil {
		return nil
	}
	if len(jsonv.Marshal(out)) > maxText {
		return nil
	}
	return out.(*jsonv.Object)
}

// inliner puts each $ref's definition in its place, and gives up on a loop or on a schema too big.
type inliner struct {
	defs  *jsonv.Object
	nodes int
}

func (in *inliner) walk(node any, open []string, depth int, top bool) (any, error) {
	in.nodes++
	if in.nodes > maxNodes || depth > maxDepth {
		return nil, errCannotInline
	}
	switch t := node.(type) {
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			v, err := in.walk(x, open, depth+1, false)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case *jsonv.Object:
		if ref := refTo(t.Get("$ref")); ref != "" {
			return in.ref(t, ref, open, depth)
		}
		out := jsonv.New()
		for _, k := range t.Names() {
			if top && k == "$defs" {
				continue
			}
			v, err := in.walk(t.Values[k], open, depth+1, false)
			if err != nil {
				return nil, err
			}
			out.Set(k, v)
		}
		return out, nil
	}
	return node, nil
}

// ref is the definition t refers to, with what stands beside the $ref in t over it.
func (in *inliner) ref(t *jsonv.Object, ref string, open []string, depth int) (any, error) {
	target, found := at(in.defs, ref)
	for _, o := range open {
		if o == ref {
			found = false
		}
	}
	if !found {
		return nil, errCannotInline
	}
	base, err := in.walk(target, append(append([]string{}, open...), ref), depth+1, false)
	if err != nil {
		return nil, err
	}
	beside, err := in.walk(t.Without("$ref"), open, depth+1, false)
	if err != nil {
		return nil, err
	}
	if bo, ok := base.(*jsonv.Object); ok {
		merged := bo.Copy()
		bs := beside.(*jsonv.Object)
		for _, k := range bs.Names() {
			merged.Set(k, bs.Values[k])
		}
		return merged, nil
	}
	return base, nil
}

// reached is the definitions these schemas reach, directly or through each other.
func reached(from any, defs *jsonv.Object) *jsonv.Object {
	names := map[string]bool{}
	var look func(node any)
	look = func(node any) {
		switch t := node.(type) {
		case []any:
			for _, x := range t {
				look(x)
			}
		case *jsonv.Object:
			name, _, _ := strings.Cut(refTo(t.Get("$ref")), "/")
			key := unescape(name)
			if name != "" && !names[key] && defs.Has(key) {
				names[key] = true
				look(defs.Get(key))
			}
			for _, k := range t.Names() {
				look(t.Values[k])
			}
		}
	}
	look(from)
	out := jsonv.New()
	for _, k := range defs.Names() {
		if names[k] {
			out.Set(k, defs.Values[k])
		}
	}
	return out
}

// -- a body made of several schemas --

// members is the schemas an allOf is made of, the last occurrence of each, the schema's own keywords last.
func members(schema, defs *jsonv.Object, open []string) []*jsonv.Object {
	var out []*jsonv.Object
	add := func(list []*jsonv.Object) {
		for _, m := range list {
			for i, x := range out {
				if x == m {
					out = append(out[:i:i], out[i+1:]...)
					break
				}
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
		all, ok := schema.Get(keyAllOf).([]any)
		if !ok {
			continue
		}
		ms := make([]any, len(all))
		for i, m := range all {
			ms[i] = m
			if mo, ok := m.(*jsonv.Object); ok {
				if base, ok := bases[refTo(mo.Get("$ref"))]; ok {
					c := mo.Copy()
					c.Set("$ref", base)
					ms[i] = c
				}
			}
		}
		c := schema.Copy()
		c.Set(keyAllOf, ms)
		out.Set(name, c)
	}
	return out
}

// mergedBody is a body's schema with its allOf merged: of two definitions of a field the later counts.
func mergedBody(schema, defs *jsonv.Object) *jsonv.Object {
	out := schema
	if _, ok := schema.Get(keyAllOf).([]any); ok {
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
		out = rest
	}
	tag := variants(out, defs)
	if tag == nil {
		return out
	}
	rest := out.Without("discriminator")
	rest.Set("properties", tag)
	return rest
}

// -- the operation --

type param struct {
	Place
	required    bool
	description string
}

func parameters(spec Spec, op, item *jsonv.Object) ([]param, error) {
	var out []param
	seen := map[string]bool{}
	raw := append(append([]any{}, op.List("parameters")...), item.List("parameters")...)
	for _, r := range raw {
		p, err := resolved(spec, r)
		if err != nil {
			return nil, err
		}
		name, ok := p.Get("name").(string)
		key := jsonv.PyStr(p.Get("in")) + " " + jsonv.PyStr(p.Get("name"))
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		var src any = p.Get("schema")
		if src == nil {
			src = jsonv.New()
			if content := p.Obj("content"); content != nil && content.Len() > 0 {
				if first, ok := content.Values[content.Keys[0]].(*jsonv.Object); ok {
					src = first.Get("schema")
				}
			}
		}
		res, err := resolved(spec, src)
		if err != nil {
			return nil, err
		}
		schema := toDefs(res).(*jsonv.Object).Copy()
		if ex := p.Get("example"); ex != nil {
			schema.Delete("examples")
			schema.Set("example", ex)
		}
		where, _ := p.Get("in").(string)
		switch where {
		case InPath, InQuery, InHeader, InCookie:
		default:
			where = InQuery
		}
		place := Place{In: where, Name: name, Schema: schema}
		if s, ok := p.Get("style").(string); ok {
			place.Style = s
		}
		if e, ok := p.Get("explode").(bool); ok {
			place.Explode = &e
		}
		desc, _ := p.Get("description").(string)
		out = append(out, param{Place: place, required: p.Get("required") == true, description: desc})
	}
	return out, nil
}

// bodyOf is the first body an operation declares that has a schema.
func bodyOf(spec Spec, op *jsonv.Object) (*Body, string, error) {
	body, err := resolved(spec, op.Get("requestBody"))
	if err != nil {
		return nil, "", err
	}
	content := body.Obj("content")
	if content == nil {
		return nil, "", nil
	}
	for _, t := range content.Names() {
		media, ok := content.Values[t].(*jsonv.Object)
		if !ok {
			continue
		}
		schema, ok := media.Get("schema").(*jsonv.Object)
		if !ok || schema.Len() == 0 {
			continue
		}
		res, err := resolved(spec, schema)
		if err != nil {
			return nil, "", err
		}
		enc := media.Obj("encoding")
		if enc == nil {
			enc = jsonv.New()
		}
		desc, _ := body.Get("description").(string)
		return &Body{Type: t, Required: body.Get("required") == true, Schema: toDefs(res).(*jsonv.Object), Encoding: enc}, desc, nil
	}
	return nil, "", nil
}

func described(schema *jsonv.Object, text string) *jsonv.Object {
	if text != "" && !truthyJS(schema.Get("description")) {
		c := schema.Copy()
		c.Set("description", text)
		return c
	}
	return schema
}

var notIdent = regexp.MustCompile(`[^a-z0-9_]`)

// lastDefs is the spec's schemas with their references into $defs, made once for all of a spec's operations: each operation
// keeps a shallow copy, and they share the schemas themselves (InvoiceNinja's spec: 380 copies were 380 MB).
var lastDefs struct {
	sync.Mutex
	of, defs *jsonv.Object
}

func defsOf(components *jsonv.Object) *jsonv.Object {
	lastDefs.Lock()
	defer lastDefs.Unlock()
	if lastDefs.of != components {
		lastDefs.of, lastDefs.defs = components, toDefs(components).(*jsonv.Object)
	}
	return lastDefs.defs
}

// NewOperation is one operation as a tool.
func NewOperation(spec Spec, name, method, path string, op, item *jsonv.Object) (*Operation, error) {
	components := spec.Obj("components").Obj("schemas")
	if components == nil {
		components = jsonv.New()
	}
	schemas := defsOf(components)
	params, err := parameters(spec, op, item)
	if err != nil {
		return nil, err
	}
	body, bodyText, err := bodyOf(spec, op)
	if err != nil {
		return nil, err
	}
	own := schemas
	fields := jsonv.New()
	if body != nil {
		own = withBodyDefs(schemas, body)
		body.Schema = mergedBody(described(body.Schema, bodyText), own)
		if p := body.Schema.Obj("properties"); p != nil {
			fields = p
		}
		body.Properties = fields.Len() > 0
	}
	whole := wholeName(body)
	a := argsOf(params, fields, whole)
	a.addBody(body, fields, whole)
	v30 := strings.HasPrefix(jsonv.PyStr(spec.Get("openapi")), "3.0")
	if !spec.Has("openapi") {
		v30 = false
	}
	defs := reached(a.properties, withVariants(own))
	input := toolInput(a, fields, own, v30, defs)
	if in := inlined(input); in != nil {
		input = in
	}
	o := &Operation{Name: name, Method: method, Path: path, Text: operationText(op, method, path), Input: input, Places: a.places,
		PathArgs: a.pathArgs, Body: body, Schemas: own}
	if id, ok := op.Get("operationId").(string); ok {
		o.ID, o.HasID = id, true
	}
	return o, nil
}

// withBodyDefs is the spec's schemas with the body schema's own $defs.
func withBodyDefs(schemas *jsonv.Object, body *Body) *jsonv.Object {
	d := body.Schema.Obj("$defs")
	if d == nil {
		return schemas
	}
	own := schemas.Copy()
	for _, k := range d.Names() {
		own.Set(k, d.Values[k])
	}
	return own
}

// wholeName is the argument a body without fields is sent in, named after its title; "" if the body has fields.
func wholeName(body *Body) string {
	if body == nil || body.Properties {
		return ""
	}
	title, ok := body.Schema.Get("title").(string)
	if !ok {
		title = InBody
	}
	whole := notIdent.ReplaceAllString(strings.ToLower(title), "_")
	if whole == "" || (whole[0] >= '0' && whole[0] <= '9') {
		whole = "body_data"
	}
	return whole
}

// args is a tool's arguments: their schemas, where each one goes, the required ones, and the path parameters' names.
type args struct {
	properties *jsonv.Object
	places     map[string]*Place
	required   []string
	pathArgs   map[string]string
}

// argsOf is the parameters as arguments; one whose name a field, the whole body or another parameter has too is called
// name__in.
func argsOf(params []param, fields *jsonv.Object, whole string) *args {
	taken := map[string]bool{}
	for _, k := range fields.Names() {
		taken[k] = true
	}
	if whole != "" {
		taken[whole] = true
	}
	count := map[string]int{}
	for _, p := range params {
		count[p.Name]++
	}
	a := &args{properties: jsonv.New(), places: map[string]*Place{}, pathArgs: map[string]string{}}
	for _, p := range params {
		arg := p.Name
		schema := described(p.Schema, p.description)
		if taken[p.Name] || count[p.Name] > 1 {
			arg = p.Name + "__" + p.In
			schema = withWhere(schema, p.In)
		}
		a.properties.Set(arg, schema)
		place := p.Place
		a.places[arg] = &place
		if p.required {
			a.required = append(a.required, arg)
		}
		if p.In == InPath {
			a.pathArgs[p.Name] = arg
		}
	}
	return a
}

// withWhere is a renamed parameter's schema, its description saying where it goes.
func withWhere(schema *jsonv.Object, in string) *jsonv.Object {
	where := "(" + strings.ToUpper(in[:1]) + in[1:] + " parameter)"
	c := schema.Copy()
	if d, ok := schema.Get("description").(string); ok {
		c.Set("description", d+" "+where)
	} else {
		c.Set("description", where)
	}
	return c
}

// addBody adds the body's fields, or the whole body, to the arguments.
func (a *args) addBody(body *Body, fields *jsonv.Object, whole string) {
	for _, f := range fields.Names() {
		s, _ := fields.Values[f].(*jsonv.Object)
		a.properties.Set(f, fields.Values[f])
		a.places[f] = &Place{In: InBody, Name: f, Schema: s}
	}
	if whole != "" {
		a.properties.Set(whole, body.Schema)
		a.places[whole] = &Place{In: InBody, Name: whole, Schema: body.Schema}
	}
	if body != nil && body.Required {
		if whole != "" {
			a.required = append(a.required, whole)
		} else {
			a.required = append(a.required, strs(body.Schema.Get("required"))...)
		}
	}
}

// toolInput is the tool's input schema: every argument but the fields only the server sets, in the JSON Schema of the
// spec's version.
func toolInput(a *args, fields, own *jsonv.Object, v30 bool, defs *jsonv.Object) *jsonv.Object {
	left, inReq := sentFields(a.required, fields, own)
	inputProps := jsonv.New()
	input := jsonv.Of("type", "object", "properties", inputProps, "required", inReq)
	for _, arg := range a.properties.Names() {
		if fields.Has(arg) && !left.Has(arg) {
			continue
		}
		inputProps.Set(arg, convert(a.properties.Values[arg], v30, defs))
	}
	if defs.Len() > 0 {
		kept := jsonv.New()
		for _, k := range defs.Names() {
			kept.Set(k, convert(defs.Values[k], v30, defs))
		}
		input.Set("$defs", kept)
	}
	return input
}

// sentFields is the body's fields the client may send (not the read-only ones), and which arguments are required then.
// Only a body's fields are properties of an object, so only they can be the server's to set.
func sentFields(required []string, fields, own *jsonv.Object) (*jsonv.Object, []any) {
	var fieldReq []any
	for _, r := range required {
		if fields.Has(r) {
			fieldReq = append(fieldReq, r)
		}
	}
	sentSchema := jsonv.Of("properties", fields)
	if fieldReq != nil {
		sentSchema.Set("required", fieldReq)
	} else {
		sentSchema.Set("required", []any{})
	}
	sent := withoutReadOnly(sentSchema, own)
	left := sent.Obj("properties")
	if left == nil {
		left = jsonv.New()
	}
	sentReq := strs(sent.Get("required"))
	inReq := []any{}
	for _, r := range required {
		if !fields.Has(r) || slices.Contains(sentReq, r) {
			inReq = append(inReq, r)
		}
	}
	return left, inReq
}

// operationText is the tool's description: the operation's, its summary, or what it does.
func operationText(op *jsonv.Object, method, path string) string {
	for _, k := range []string{"description", "summary"} {
		if s, ok := op.Get(k).(string); ok && s != "" {
			return s
		}
	}
	return "Executes " + method + " " + path
}

// Namer makes the tools' names: the operationId (up to `__`), or the summary, or the endpoint; a name taken gets a number.
func Namer() func(method, path string, op *jsonv.Object) string {
	used := map[string]int{}
	return func(method, path string, op *jsonv.Object) string {
		id, _ := op.Get("operationId").(string)
		id, _, _ = strings.Cut(id, "__")
		endpoint := method + "_" + path
		text := id
		if text == "" {
			text, _ = op.Get("summary").(string)
		}
		if text == "" {
			text = endpoint
		}
		name := Slug(text)
		if name == "" {
			name = Slug(endpoint)
		}
		name = clip(name, 56)
		n := used[name] + 1
		unique := name
		if n > 1 {
			unique = name + "_" + strconv.Itoa(n)
		}
		for n > 1 {
			if _, ok := used[unique]; !ok {
				break
			}
			n++
			unique = name + "_" + strconv.Itoa(n)
		}
		used[name] = n
		if unique != name {
			used[unique] = 1
		}
		return unique
	}
}
