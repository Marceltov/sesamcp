package openapi

import (
	"fmt"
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
	switch t := value.(type) {
	case *jsonv.Object:
		return objectQuery(p.Name, t, explode, style, sep)
	case []any:
		return listQuery(p.Name, t, explode, sep)
	}
	return [][2]string{{p.Name, scalar(value)}}
}

// objectQuery is an object in the query: a pair per field (name[field] for deepObject), or one pair of them all.
func objectQuery(name string, t *jsonv.Object, explode bool, style, sep string) [][2]string {
	if t.Len() == 0 {
		return nil
	}
	var out [][2]string
	if !explode && style != "deepObject" {
		var flat []string
		for _, k := range t.Names() {
			flat = append(flat, k, scalar(t.Values[k]))
		}
		return append(out, [2]string{name, strings.Join(flat, sep)})
	}
	for _, k := range t.Names() {
		key := k
		if style == "deepObject" {
			key = name + "[" + k + "]"
		}
		out = append(out, [2]string{key, scalar(t.Values[k])})
	}
	return out
}

// listQuery is a list in the query: a pair per item, or one pair of them all (none for an empty list).
func listQuery(name string, t []any, explode bool, sep string) [][2]string {
	var out [][2]string
	if explode {
		for _, v := range t {
			out = append(out, [2]string{name, scalar(v)})
		}
		return out
	}
	if len(t) == 0 {
		return nil
	}
	parts := make([]string, len(t))
	for i, v := range t {
		parts[i] = scalar(v)
	}
	return append(out, [2]string{name, strings.Join(parts, sep)})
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
