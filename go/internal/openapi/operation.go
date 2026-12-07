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
		schema, err := paramSchema(spec, p)
		if err != nil {
			return nil, err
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

// paramSchema is a parameter's schema: its own, or its first content's, with its example.
func paramSchema(spec Spec, p *jsonv.Object) (*jsonv.Object, error) {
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
	return schema, nil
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
