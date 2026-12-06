package openapi

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// Methods are the operations of a path item, in the order tools are made of them.
var Methods = []string{"get", methodPut, "post", "delete", "options", "head", "patch", "trace"}

// ToolsetOf is an operation's toolset: `/pets/{petId}` is in `pets`; with prefix `/api/`, `/api/documents/1/` in `documents`.
func ToolsetOf(path, prefix string) string {
	if prefix != "" && strings.HasPrefix(path, prefix) {
		path = path[len(prefix):]
	}
	first, _, _ := strings.Cut(strings.Trim(path, "/"), "/")
	return strings.ToLower(first)
}

// ResolveToolsets is the enabled toolsets from MCP_TOOLSETS; nil means every operation. Empty means the config's (or
// everything when it names none); `all` means everything; `default` stands for the config's, so `default,feeds` adds to them.
func ResolveToolsets(configured []string, env string) map[string]bool {
	def := map[string]bool{}
	for _, d := range configured {
		def[strings.ToLower(d)] = true
	}
	orDefault := func() map[string]bool {
		if len(def) == 0 {
			return nil
		}
		return def
	}
	raw := strings.ToLower(strings.TrimSpace(env))
	if raw == "" {
		return orDefault()
	}
	names := map[string]bool{}
	for _, n := range strings.Split(raw, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names[n] = true
		}
	}
	if len(names) == 0 {
		return orDefault()
	}
	if names["all"] {
		return nil
	}
	if names["default"] {
		delete(names, "default")
		for d := range def {
			names[d] = true
		}
	}
	return names
}

func strs(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		} else {
			out = append(out, jsonv.PyStr(x))
		}
	}
	return out
}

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

// jsonBody is the operation with only its JSON body where it offers JSON among others, and its unions flattened.
func jsonBody(op *jsonv.Object) *jsonv.Object {
	body := op.Obj("requestBody")
	content := body.Obj("content")
	if content == nil || !content.Has(mimeJSON) {
		return op
	}
	json, _ := content.Get(mimeJSON).(*jsonv.Object)
	newContent := content
	if content.Len() > 1 {
		newContent = jsonv.Of(mimeJSON, content.Get(mimeJSON))
	}
	if json != nil {
		if schema := json.Obj("schema"); schema != nil {
			if flat := FlattenUnion(schema); flat != schema {
				j := json.Copy()
				j.Set("schema", flat)
				if newContent == content {
					newContent = content.Copy()
				}
				newContent.Set(mimeJSON, j)
			}
		}
	}
	if newContent == content {
		return op
	}
	b := body.Copy()
	b.Set("content", newContent)
	out := op.Copy()
	out.Set("requestBody", b)
	return out
}

func isOperation(v any) bool {
	o, ok := v.(*jsonv.Object)
	return ok && o.Has("operationId")
}

// Selected is an operation that becomes a tool.
type Selected struct {
	Path, Method string // the method in capitals
	Op, Item     *jsonv.Object
}

// Select is the operations that become tools. Dropped: paths under neverExposed, toolsets not enabled (nil: all), and PUT
// wherever the same path has PATCH (a full replace needs every field re-sent; the partial update does the same job without
// accidental resets).
func Select(spec Spec, toolsets map[string]bool, neverExposed []string, prefix string) []Selected {
	var out []Selected
	paths := spec.Obj("paths")
	for _, path := range paths.Names() {
		item, ok := paths.Values[path].(*jsonv.Object)
		if !ok {
			continue
		}
		skip := false
		for _, p := range neverExposed {
			skip = skip || strings.HasPrefix(path, p)
		}
		if skip || (toolsets != nil && !toolsets[ToolsetOf(path, prefix)]) {
			continue
		}
		hasOperation := false
		for _, k := range item.Names() {
			if k == methodPut && item.Has("patch") {
				continue
			}
			hasOperation = hasOperation || isOperation(item.Values[k])
		}
		if !hasOperation {
			continue
		}
		for _, m := range Methods {
			op, ok := item.Get(m).(*jsonv.Object)
			if !ok || (m == methodPut && item.Has("patch")) {
				continue
			}
			if isOperation(op) {
				op = jsonBody(op)
			}
			out = append(out, Selected{Path: path, Method: strings.ToUpper(m), Op: op, Item: item})
		}
	}
	return out
}

// WithoutHeaders is the spec without the header parameters named: this server sends them, so they are nothing a model
// fills in.
func WithoutHeaders(spec Spec, names []string) Spec {
	drop := map[string]bool{}
	for _, n := range names {
		drop[strings.ToLower(n)] = true
	}
	shared := spec.Obj("components").Obj("parameters")
	keep := func(p any) bool {
		param, _ := p.(*jsonv.Object)
		if ref, ok := param.Get("$ref").(string); ok {
			parts := strings.Split(ref, "/")
			if s, ok := shared.Get(parts[len(parts)-1]).(*jsonv.Object); ok {
				param = s
			}
		}
		return param.Get("in") != InHeader || !drop[strings.ToLower(jsonv.PyStr(param.Get("name")))]
	}
	trimmed := func(node any) any {
		o, ok := node.(*jsonv.Object)
		if !ok {
			return node
		}
		params, ok := o.Get("parameters").([]any)
		if !ok {
			return node
		}
		var kept []any
		for _, p := range params {
			if keep(p) {
				kept = append(kept, p)
			}
		}
		if kept == nil {
			kept = []any{}
		}
		c := o.Copy()
		c.Set("parameters", kept)
		return c
	}
	paths := spec.Obj("paths")
	newPaths := jsonv.New()
	for _, path := range paths.Names() {
		item, ok := trimmed(paths.Values[path]).(*jsonv.Object)
		if !ok {
			continue
		}
		ni := jsonv.New()
		for _, k := range item.Names() {
			ni.Set(k, trimmed(item.Values[k]))
		}
		newPaths.Set(path, ni)
	}
	out := spec.Copy()
	out.Set("paths", newPaths)
	return out
}

var specRef = regexp.MustCompile(`\{spec\.([\w.-]+)\}`)

// SpecValue fills `{spec.info.version}` from the loaded spec, or the part of it the match captures.
func SpecValue(text, pattern string, spec Spec) (string, error) {
	var re *regexp.Regexp
	if pattern != "" {
		var err error
		if re, err = regexp.Compile(pattern); err != nil {
			return "", &ConfigError{fmt.Sprintf("openapi.headers: %s is not a regular expression", pattern)}
		}
	}
	var failed error
	out := specRef.ReplaceAllStringFunc(text, func(m string) string {
		path := specRef.FindStringSubmatch(m)[1]
		found, ok := pick(spec, path)
		if !ok {
			failed = &ConfigError{fmt.Sprintf("openapi.headers: the spec holds no {spec.%s}", path)}
			return ""
		}
		value := jsonv.PyStr(found)
		if re == nil {
			return value
		}
		part := re.FindStringSubmatch(value)
		if part == nil {
			failed = &ConfigError{fmt.Sprintf("openapi.headers: %s is %s, which %s does not match", path, pyQuote(value), pattern)}
			return ""
		}
		return part[1]
	})
	return out, failed
}

func pick(v any, path string) (any, bool) {
	for _, part := range strings.Split(path, ".") {
		switch t := v.(type) {
		case *jsonv.Object:
			if !t.Has(part) {
				return nil, false
			}
			v = t.Get(part)
		case []any:
			n := 0
			if part == "" {
				return nil, false
			}
			for _, c := range part {
				if c < '0' || c > '9' {
					return nil, false
				}
				n = n*10 + int(c-'0')
			}
			if n >= len(t) {
				return nil, false
			}
			v = t[n]
		default:
			return nil, false
		}
	}
	return v, true
}

var (
	slugSep   = regexp.MustCompile(`[\s\-.]+`)
	slugOther = regexp.MustCompile(`[^a-zA-Z0-9_]`)
	slugMany  = regexp.MustCompile(`_+`)
)

// Slug is a tool's name made of text, as FastMCP makes it.
func Slug(text string) string {
	s := slugSep.ReplaceAllString(text, "_")
	s = slugOther.ReplaceAllString(s, "")
	s = slugMany.ReplaceAllString(s, "_")
	return strings.Trim(s, "_")
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// CheckNames refuses an annotation set (or direct) naming an operation the spec doesn't have where the config brings the
// spec (ours); a spec the app brings changes with its releases, so there it is only logged.
func CheckNames(spec Spec, sets [][2]any, ours bool, warn func(string)) error {
	known := map[string]bool{}
	paths := spec.Obj("paths")
	for _, p := range paths.Names() {
		item, _ := paths.Values[p].(*jsonv.Object)
		for _, k := range item.Names() {
			if isOperation(item.Values[k]) {
				known[jsonv.PyStr(item.Values[k].(*jsonv.Object).Get("operationId"))] = true
			}
		}
	}
	for _, set := range sets {
		where, names := set[0].(string), set[1].([]string)
		var unknown []string
		seen := map[string]bool{}
		for _, n := range names {
			if !known[n] && !seen[n] {
				seen[n] = true
				unknown = append(unknown, n)
			}
		}
		if len(unknown) == 0 {
			continue
		}
		sort.Strings(unknown)
		problem := fmt.Sprintf("openapi.%s names %s, which the spec does not have", where, strings.Join(unknown, ", "))
		if ours {
			return &ConfigError{problem}
		}
		warn(problem)
	}
	return nil
}

var numbered = regexp.MustCompile(`_\d+$`)

// CheckGuides is the same for guides, which may also go by a tool's name.
func CheckGuides(spec Spec, guides []string, ours bool, warn func(string)) error {
	ids, names := map[string]bool{}, map[string]bool{}
	paths := spec.Obj("paths")
	for _, path := range paths.Names() {
		item, _ := paths.Values[path].(*jsonv.Object)
		for _, method := range item.Names() {
			op, ok := item.Values[method].(*jsonv.Object)
			valid := false
			for _, m := range Methods {
				valid = valid || m == method
			}
			if !ok || !valid {
				continue
			}
			own, _ := op.Get("operationId").(string)
			ids[own] = true
			first, _, _ := strings.Cut(own, "__")
			text := first
			if text == "" {
				text, _ = op.Get("summary").(string)
			}
			if text == "" {
				text = method + "_" + path
			}
			name := Slug(text)
			if name == "" {
				name = Slug(method + "_" + path)
			}
			names[clip(name, 56)] = true
		}
	}
	var unknown []string
	for _, g := range guides {
		if !ids[g] && !names[g] && !names[numbered.ReplaceAllString(g, "")] {
			unknown = append(unknown, g)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	problem := fmt.Sprintf("openapi.guides names %s, which the spec does not have", strings.Join(unknown, ", "))
	if ours {
		return &ConfigError{problem}
	}
	warn(problem)
	return nil
}
