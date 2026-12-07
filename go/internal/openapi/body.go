package openapi

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// Bodies: their media types, what their schemas take, and how a body is encoded.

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
		var contentType string
		contentType, o.Body = multipartBody(bo)
		o.setHeader("content-type", contentType)
		o.HasBody = true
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

// multipartBody is a multipart form of the fields, a part per item of a list of strings, and its content type.
func multipartBody(bo *jsonv.Object) (string, []byte) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, k := range bo.Names() {
		v := bo.Values[k]
		l, ok := v.([]any)
		if !ok || len(l) == 0 || !allStrings(l) {
			formField(w, k, FormText(v))
			continue
		}
		for _, item := range l {
			formField(w, k, item.(string))
		}
	}
	w.Close()
	return "multipart/form-data; boundary=" + w.Boundary(), buf.Bytes()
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
