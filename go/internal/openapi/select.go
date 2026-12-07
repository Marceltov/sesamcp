package openapi

import (
	"fmt"
	"regexp"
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
	if j := flatJSON(json); j != nil {
		if newContent == content {
			newContent = content.Copy()
		}
		newContent.Set(mimeJSON, j)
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

// flatJSON is the JSON content with its union schema flattened, or nil when there is nothing to flatten.
func flatJSON(json *jsonv.Object) *jsonv.Object {
	if json == nil {
		return nil
	}
	schema := json.Obj("schema")
	if schema == nil {
		return nil
	}
	flat := FlattenUnion(schema)
	if flat == schema {
		return nil
	}
	j := json.Copy()
	j.Set("schema", flat)
	return j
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
	h := &headerDrop{drop: map[string]bool{}, shared: spec.Obj("components").Obj("parameters")}
	for _, n := range names {
		h.drop[strings.ToLower(n)] = true
	}
	paths := spec.Obj("paths")
	newPaths := jsonv.New()
	for _, path := range paths.Names() {
		item, ok := h.trimmed(paths.Values[path]).(*jsonv.Object)
		if !ok {
			continue
		}
		ni := jsonv.New()
		for _, k := range item.Names() {
			ni.Set(k, h.trimmed(item.Values[k]))
		}
		newPaths.Set(path, ni)
	}
	out := spec.Copy()
	out.Set("paths", newPaths)
	return out
}

// headerDrop is the header parameters WithoutHeaders drops, and the spec's shared parameters a $ref may name.
type headerDrop struct {
	drop   map[string]bool
	shared *jsonv.Object
}

// keep says whether a parameter stays: any but a dropped header.
func (h *headerDrop) keep(p any) bool {
	param, _ := p.(*jsonv.Object)
	if ref, ok := param.Get("$ref").(string); ok {
		parts := strings.Split(ref, "/")
		if s, ok := h.shared.Get(parts[len(parts)-1]).(*jsonv.Object); ok {
			param = s
		}
	}
	return param.Get("in") != InHeader || !h.drop[strings.ToLower(jsonv.PyStr(param.Get("name")))]
}

// trimmed is a path item or operation without the dropped headers among its parameters.
func (h *headerDrop) trimmed(node any) any {
	o, ok := node.(*jsonv.Object)
	if !ok {
		return node
	}
	params, ok := o.Get("parameters").([]any)
	if !ok {
		return node
	}
	kept := []any{}
	for _, p := range params {
		if h.keep(p) {
			kept = append(kept, p)
		}
	}
	c := o.Copy()
	c.Set("parameters", kept)
	return c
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
			n, ok := listIndex(part)
			if !ok || n >= len(t) {
				return nil, false
			}
			v = t[n]
		default:
			return nil, false
		}
	}
	return v, true
}

// listIndex is a path part as a list index: digits only.
func listIndex(part string) (int, bool) {
	if part == "" {
		return 0, false
	}
	n := 0
	for _, c := range part {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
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
