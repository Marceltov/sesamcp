package openapi

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// The request an operation's arguments make: each where the spec puts it, in the style the spec gives it
// (typescript/src/service/request.ts).

// ToolError is an error the model gets to read.
type ToolError struct{ Msg string }

func (e *ToolError) Error() string { return e.Msg }

func toolErr(format string, a ...any) error { return &ToolError{fmt.Sprintf(format, a...)} }

// Outgoing is a request to the app.
type Outgoing struct {
	URL, Method string
	Header      map[string]string // lower-case names
	HeaderOrder []string
	Body        []byte
	HasBody     bool
}

func (o *Outgoing) setHeader(k, v string) {
	k = strings.ToLower(k)
	if _, ok := o.Header[k]; !ok {
		o.HeaderOrder = append(o.HeaderOrder, k)
	}
	o.Header[k] = v
}

// scalar is a value as text in a URL or a header.
func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return "None"
	case bool:
		if t {
			return textTrue
		}
		return textFalse
	case jsonv.Number:
		return string(t)
	case *jsonv.Object, []any:
		return string(jsonv.Marshal(t))
	}
	return fmt.Sprint(v)
}

// escaped is unreserved characters only; a dot too is escaped, so no value can be a dot segment.
func escaped(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

var dotEscapes = strings.NewReplacer("%2e", ".", "%2E", ".", "%2f", "/", "%2F", "/", "%5c", `\`, "%5C", `\`, "%25", "%")

func refuseDots(name, value string) error {
	text := value
	for i := 0; i < 32; i++ {
		for _, s := range strings.FieldsFunc(text, func(r rune) bool { return r == '/' || r == '\\' }) {
			if s == "." || s == ".." {
				return toolErr("Path parameter '%s' cannot contain dot segments", name)
			}
		}
		if strings.HasPrefix(text, ".") && (text == "." || text == "..") {
			return toolErr("Path parameter '%s' cannot contain dot segments", name)
		}
		next, err := url.PathUnescape(text)
		if err != nil {
			next = dotEscapes.Replace(text)
		}
		if next == text {
			return nil
		}
		text = next
	}
	return toolErr("Path parameter '%s' cannot contain dot segments", name)
}

// empty says whether a value would address another resource: DELETE /pets/{id} would become DELETE /pets/.
func empty(v any) bool {
	switch t := v.(type) {
	case []any:
		if len(t) == 0 {
			return true
		}
		for _, x := range t {
			if empty(x) {
				return true
			}
		}
		return false
	case *jsonv.Object:
		for _, k := range t.Names() {
			if !empty(t.Values[k]) {
				return false
			}
		}
		return true
	}
	return v == ""
}

func pathValue(p *Place, value any) (string, error) {
	explode := p.Explode != nil && *p.Explode
	var failed error
	enc := func(v any) string {
		s := scalar(v)
		if err := refuseDots(p.Name, s); err != nil && failed == nil {
			failed = err
		}
		return escaped(s)
	}
	if p.Style == "matrix" {
		out := matrixValue(escaped(p.Name), value, explode, enc)
		return out, failed
	}
	label := p.Style == "label"
	sep := ","
	if label && explode {
		sep = "."
	}
	out := simpleValue(value, explode, sep, enc)
	if label {
		out = "." + out
	}
	return out, failed
}

// matrixValue is a path parameter in matrix style (;name=value), n its escaped name.
func matrixValue(n string, value any, explode bool, enc func(any) string) string {
	var out string
	switch t := value.(type) {
	case []any:
		parts := make([]string, 0, len(t))
		for _, v := range t {
			parts = append(parts, enc(v))
		}
		if !explode {
			return ";" + n + "=" + strings.Join(parts, ",")
		}
		for _, x := range parts {
			out += ";" + n + "=" + x
		}
	case *jsonv.Object:
		if !explode {
			flat := make([]string, 0, 2*len(t.Names()))
			for _, k := range t.Names() {
				flat = append(flat, enc(k), enc(t.Values[k]))
			}
			return ";" + n + "=" + strings.Join(flat, ",")
		}
		for _, k := range t.Names() {
			out += ";" + enc(k) + "=" + enc(t.Values[k])
		}
	default:
		out = ";" + n + "=" + enc(value)
	}
	return out
}

// simpleValue is a path parameter in simple or label style, its items joined with sep.
func simpleValue(value any, explode bool, sep string, enc func(any) string) string {
	switch t := value.(type) {
	case []any:
		parts := make([]string, 0, len(t))
		for _, v := range t {
			parts = append(parts, enc(v))
		}
		return strings.Join(parts, sep)
	case *jsonv.Object:
		var parts []string
		for _, k := range t.Names() {
			if explode {
				parts = append(parts, enc(k)+"="+enc(t.Values[k]))
			} else {
				parts = append(parts, enc(k), enc(t.Values[k]))
			}
		}
		return strings.Join(parts, sep)
	}
	return enc(value)
}

func simple(value any, explode bool) string {
	switch t := value.(type) {
	case []any:
		parts := make([]string, len(t))
		for i, v := range t {
			parts[i] = scalar(v)
		}
		return strings.Join(parts, ",")
	case *jsonv.Object:
		var parts []string
		for _, k := range t.Names() {
			if explode {
				parts = append(parts, k+"="+scalar(t.Values[k]))
			} else {
				parts = append(parts, k, scalar(t.Values[k]))
			}
		}
		return strings.Join(parts, ",")
	}
	return scalar(value)
}

var delimiters = map[string]string{"spaceDelimited": " ", "pipeDelimited": "|"}

func query(p *Place, value any) [][2]string {
	style := p.Style
	if style == "" {
		style = "form"
	}
	_, delimited := delimiters[style]
	_, isList := value.([]any)
	explode := !(isList && delimited)
	if p.Explode != nil {
		explode = *p.Explode
	}
	sep := ","
	if d, ok := delimiters[style]; ok {
		sep = d
	}
	var out [][2]string
	switch t := value.(type) {
	case *jsonv.Object:
		if t.Len() == 0 {
			return nil
		}
		if explode || style == "deepObject" {
			for _, k := range t.Names() {
				name := k
				if style == "deepObject" {
					name = p.Name + "[" + k + "]"
				}
				out = append(out, [2]string{name, scalar(t.Values[k])})
			}
		} else {
			var flat []string
			for _, k := range t.Names() {
				flat = append(flat, k, scalar(t.Values[k]))
			}
			out = append(out, [2]string{p.Name, strings.Join(flat, sep)})
		}
	case []any:
		if explode {
			for _, v := range t {
				out = append(out, [2]string{p.Name, scalar(v)})
			}
		} else if len(t) > 0 {
			parts := make([]string, len(t))
			for i, v := range t {
				parts[i] = scalar(v)
			}
			out = append(out, [2]string{p.Name, strings.Join(parts, sep)})
		}
	default:
		out = append(out, [2]string{p.Name, scalar(value)})
	}
	return out
}

// encodeURIComponent is JavaScript's.
func encodeURIComponent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

var cookieKept = regexp.MustCompile(`%(?:2[134]|2[6B]|3[ACDEF]|40|5[BDE]|60|7[BCD])`)

// cookieText is RFC 6265 cookie octets; everything else is percent-encoded.
func cookieText(v any) string {
	return cookieKept.ReplaceAllStringFunc(encodeURIComponent(scalar(v)), func(m string) string {
		s, _ := url.PathUnescape(m)
		return s
	})
}

func cookies(p *Place, value any) []string {
	explode := true
	if p.Explode != nil {
		explode = *p.Explode
	}
	item := func(v any) string {
		return strings.ReplaceAll(strings.ReplaceAll(cookieText(v), ",", "%2C"), "=", "%3D")
	}
	switch t := value.(type) {
	case []any:
		if len(t) == 0 {
			return nil
		}
		if explode {
			out := make([]string, 0, len(t))
			for _, v := range t {
				out = append(out, p.Name+"="+cookieText(v))
			}
			return out
		}
		parts := make([]string, len(t))
		for i, v := range t {
			parts[i] = item(v)
		}
		return []string{p.Name + "=" + strings.Join(parts, ",")}
	case *jsonv.Object:
		if explode {
			var out []string
			for _, k := range t.Names() {
				out = append(out, k+"="+cookieText(t.Values[k]))
			}
			return out
		}
		if t.Len() == 0 {
			return nil
		}
		var parts []string
		for _, k := range t.Names() {
			parts = append(parts, item(k), item(t.Values[k]))
		}
		return []string{p.Name + "=" + strings.Join(parts, ",")}
	}
	return []string{p.Name + "=" + cookieText(value)}
}

// -- bodies --

// MediaType is a content type without its parameters, in lower case.
func MediaType(t string) string {
	m, _, _ := strings.Cut(t, ";")
	return strings.ToLower(strings.TrimSpace(m))
}

func isJSON(t string) bool {
	m := MediaType(t)
	return m == mimeJSON || strings.HasSuffix(m, "+json")
}

func follow(schema any, schemas *jsonv.Object, open []string) (*jsonv.Object, []string) {
	for {
		o, ok := schema.(*jsonv.Object)
		if !ok {
			return jsonv.New(), open
		}
		ref, ok := o.Get("$ref").(string)
		if !ok {
			return o, open
		}
		for _, x := range open {
			if x == ref {
				return jsonv.New(), open
			}
		}
		open = append(append([]string{}, open...), ref)
		parts := strings.Split(ref, "/")
		schema = schemas.Get(parts[len(parts)-1])
	}
}

// anySchema says whether one of the schemas a value may follow satisfies a test.
func anySchema(schema any, schemas *jsonv.Object, test func(*jsonv.Object) bool, every bool, open []string) bool {
	s, seen := follow(schema, schemas, open)
	if test(s) {
		return true
	}
	within := func(list any) []bool {
		l, _ := list.([]any)
		out := make([]bool, len(l))
		for i, m := range l {
			out[i] = anySchema(m, schemas, test, every, seen)
		}
		return out
	}
	all := within(s.Get(keyAllOf))
	allOK := false
	if every {
		allOK = len(all) > 0
		for _, x := range all {
			allOK = allOK && x
		}
	} else {
		for _, x := range all {
			allOK = allOK || x
		}
	}
	if allOK {
		return true
	}
	for _, x := range within(s.Get(keyAnyOf)) {
		if x {
			return true
		}
	}
	for _, x := range within(s.Get(keyOneOf)) {
		if x {
			return true
		}
	}
	return false
}

func typeIs(s *jsonv.Object, t string) bool {
	if s.Get("type") == t {
		return true
	}
	l, ok := s.Get("type").([]any)
	return ok && contains(l, t)
}

func isFree(s *jsonv.Object) bool {
	for _, k := range []string{"type", "$ref", keyAnyOf, keyOneOf, keyAllOf, "enum", "const", "not", "if"} {
		if s.Has(k) {
			return false
		}
	}
	return true
}

func takesNull(schema any, schemas *jsonv.Object) bool {
	return anySchema(schema, schemas, func(s *jsonv.Object) bool {
		if s.Get("nullable") == true || typeIs(s, typeNull) || (s.Has("const") && s.Get("const") == nil) {
			return true
		}
		if enum, ok := s.Get("enum").([]any); ok && !s.Has("type") && contains(enum, nil) {
			return true
		}
		return isFree(s)
	}, true, nil)
}

func isObjectSchema(schema any, schemas *jsonv.Object) bool {
	return anySchema(schema, schemas, func(s *jsonv.Object) bool {
		return typeIs(s, "object") || s.Has("properties") || s.Has("additionalProperties")
	}, false, nil)
}

// FormText is the text of a form's field: an object, or a list of them, is JSON.
func FormText(v any) string {
	switch v.(type) {
	case *jsonv.Object, []any:
		return string(jsonv.Marshal(v))
	}
	return scalar(v)
}

// formEscape is URLSearchParams' serialization, with %20 for a space.
func formEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("*-._", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func encodedPairs(pairs [][2]string) string {
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = formEscape(p[0]) + "=" + formEscape(p[1])
	}
	return strings.Join(parts, "&")
}

func urlencoded(op *Operation, body *jsonv.Object) string {
	out := make([][2]string, 0, len(body.Names()))
	props := op.Body.Schema.Obj("properties")
	for _, name := range body.Names() {
		value := body.Values[name]
		json := sentAsJSON(op, op.Body.Encoding.Obj(name), props.Get(name), value)
		out = append(out, formPairs(name, value, json)...)
	}
	return encodedPairs(out)
}

// sentAsJSON is whether a form field goes as JSON: its encoding says so, or it is an object, or a list of objects.
func sentAsJSON(op *Operation, enc *jsonv.Object, schema, value any) bool {
	if t, ok := enc.Get("contentType").(string); ok {
		return isJSON(t)
	}
	switch v := value.(type) {
	case *jsonv.Object, nil:
		return isObjectSchema(schema, op.Schemas)
	case []any:
		for _, x := range v {
			if _, ok := x.(*jsonv.Object); ok {
				return true
			}
		}
		return len(v) == 0 && anySchema(schema, op.Schemas, func(s *jsonv.Object) bool {
			return isObjectSchema(s.Get("items"), op.Schemas)
		}, false, nil)
	}
	return false
}

// formPairs is one form field's name=value pairs: as JSON, or a list as one pair per item.
func formPairs(name string, value any, json bool) [][2]string {
	switch v := value.(type) {
	case nil:
		if json {
			return [][2]string{{name, textNull}}
		}
		return [][2]string{{name, ""}}
	case []any:
		if json {
			return [][2]string{{name, string(jsonv.Marshal(v))}}
		}
		out := make([][2]string, 0, len(v))
		for _, x := range v {
			if x == nil {
				out = append(out, [2]string{name, ""})
			} else {
				out = append(out, [2]string{name, scalar(x)})
			}
		}
		return out
	}
	if json {
		return [][2]string{{name, string(jsonv.Marshal(value))}}
	}
	return [][2]string{{name, FormText(value)}}
}

func (o *Outgoing) encode(op *Operation, body any) {
	t := op.Body.Type
	media := MediaType(t)
	if bo, ok := body.(*jsonv.Object); ok && media == "multipart/form-data" {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for _, k := range bo.Names() {
			v := bo.Values[k]
			if l, ok := v.([]any); ok && len(l) > 0 && allStrings(l) {
				for _, item := range l {
					formField(w, k, item.(string))
				}
			} else {
				formField(w, k, FormText(v))
			}
		}
		w.Close()
		o.setHeader("content-type", "multipart/form-data; boundary="+w.Boundary())
		o.Body, o.HasBody = buf.Bytes(), true
		return
	}
	if bo, ok := body.(*jsonv.Object); ok && media == "application/x-www-form-urlencoded" {
		o.setHeader("content-type", media)
		o.Body, o.HasBody = []byte(urlencoded(op, bo)), true
		return
	}
	_, isObj := body.(*jsonv.Object)
	_, isList := body.([]any)
	if isJSON(t) || isObj || isList || body == nil {
		if strings.Contains(media, "json") {
			o.setHeader("content-type", t)
		} else {
			o.setHeader("content-type", mimeJSON)
		}
		o.Body, o.HasBody = jsonv.Marshal(body), true
		return
	}
	o.setHeader("content-type", t)
	o.Body, o.HasBody = []byte(scalar(body)), true
}

func allStrings(l []any) bool {
	for _, x := range l {
		if _, ok := x.(string); !ok {
			return false
		}
	}
	return true
}

func formField(w *multipart.Writer, name, value string) {
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="`+quoteField(name)+`"`)
	part, _ := w.CreatePart(h)
	_, _ = part.Write([]byte(value))
}

var fieldEscaper = strings.NewReplacer("\n", "%0A", "\r", "%0D", `"`, "%22")

func quoteField(s string) string { return fieldEscaper.Replace(s) }

// TakesMore says whether the operation's body is a JSON object, the only place an undeclared argument can go.
func TakesMore(op *Operation) bool {
	if op.Body == nil || MediaType(op.Body.Type) != mimeJSON {
		return false
	}
	return op.Body.Schema.Get("type") == "object" || op.Body.Schema.Has("properties")
}

var pathTemplate = regexp.MustCompile(`\{([^{}]+)\}`)

// Build is the request for these arguments; extra are the ones the spec doesn't declare, for the JSON body.
func Build(op *Operation, base string, args, extra *jsonv.Object) (*Outgoing, error) {
	var missing []string
	for _, name := range pathParamOrder(op) {
		arg := op.PathArgs[name]
		if v := args.Get(arg); v == nil {
			missing = append(missing, arg)
		}
	}
	if len(missing) > 0 {
		return nil, toolErr("Missing required arguments: %s", strings.Join(missing, ", "))
	}
	out := &Outgoing{Method: op.Method, Header: map[string]string{}}
	pl := &placed{path: map[string]string{}, fields: jsonv.New()}
	for _, arg := range args.Names() {
		if p := op.Places[arg]; p != nil {
			if err := pl.add(op, out, p, arg, args.Values[arg]); err != nil {
				return nil, err
			}
		}
	}
	if len(pl.jar) > 0 {
		all := pl.jar
		if c := out.Header[InCookie]; c != "" {
			all = append([]string{c}, pl.jar...)
		}
		out.setHeader(InCookie, strings.Join(all, "; "))
	}
	u := base + pathTemplate.ReplaceAllStringFunc(op.Path, func(m string) string {
		if v, ok := pl.path[m[1:len(m)-1]]; ok {
			return v
		}
		return m
	})
	if len(pl.search) > 0 {
		u += "?" + encodedPairs(pl.search)
	}
	out.URL = u
	if op.Body != nil {
		out.encodeBody(op, pl, extra)
	}
	return out, nil
}

// placed is the arguments sorted to where they go: the path, the query, the cookies and the body.
type placed struct {
	path     map[string]string
	search   [][2]string
	jar      []string
	fields   *jsonv.Object
	whole    any
	hasWhole bool
}

// add puts one argument where it goes; a header goes onto out straight away.
func (pl *placed) add(op *Operation, out *Outgoing, p *Place, arg string, value any) error {
	if p.In == InBody {
		// null says "clear this field", where the API has that; elsewhere it is an argument left out
		if value == nil && !(isJSON(op.Body.Type) && takesNull(p.Schema, op.Schemas)) {
			return nil
		}
		if op.Body.Properties {
			pl.fields.Set(p.Name, value)
		} else {
			pl.whole, pl.hasWhole = value, true
		}
		return nil
	}
	if value == nil {
		return nil
	}
	switch p.In {
	case InPath:
		if empty(value) {
			return toolErr("Path parameter '%s' cannot be empty", arg)
		}
		v, err := pathValue(p, value)
		if err != nil {
			return err
		}
		pl.path[p.Name] = v
	case InQuery:
		pl.search = append(pl.search, query(p, value)...)
	case InHeader:
		out.setHeader(p.Name, simple(value, p.Explode != nil && *p.Explode))
	default:
		pl.jar = append(pl.jar, cookies(p, value)...)
	}
	return nil
}

// encodeBody encodes the body: the fields, with the whole body's and extra's keys over them when there is extra.
func (o *Outgoing) encodeBody(op *Operation, pl *placed, extra *jsonv.Object) {
	json := isJSON(op.Body.Type)
	fields := pl.fields
	if extra.Len() > 0 {
		merged := fields.Copy()
		if wo, ok := pl.whole.(*jsonv.Object); ok {
			for _, k := range wo.Names() {
				merged.Set(k, wo.Values[k])
			}
		}
		for _, k := range extra.Names() {
			merged.Set(k, extra.Values[k])
		}
		fields = merged
	}
	if fields.Len() > 0 || (op.Body.Properties && op.Body.Required && json) {
		o.encode(op, fields)
	} else if pl.hasWhole {
		o.encode(op, pl.whole)
	}
}

func pathParamOrder(op *Operation) []string {
	var names []string
	for _, k := range op.Input.Obj("properties").Names() {
		if p := op.Places[k]; p != nil && p.In == InPath {
			names = append(names, p.Name)
		}
	}
	for name := range op.PathArgs {
		found := false
		for _, n := range names {
			found = found || n == name
		}
		if !found {
			names = append(names, name)
		}
	}
	return names
}
