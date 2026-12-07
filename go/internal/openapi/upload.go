package openapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// Files into the app, as tools/upload.py takes them: an operation with one binary form field becomes a tool that takes filename with
// content_base64 or a url, and POST /upload/<tool> takes a file too big to pass through a model.

// Inputs are the arguments an upload tool takes for its file, in this order.
var Inputs = []string{"filename", "content_base64", "url"}

func inputSchema(name string) *jsonv.Object {
	switch name {
	case "filename":
		return jsonv.Of("type", "string", "description", "The file's name, with its extension.")
	case "content_base64":
		return jsonv.Of("type", "string", "description", "The file's content, base64-encoded.")
	}
	return jsonv.Of("type", "string", "description", "Where this server downloads the file from instead (https).")
}

func uploadIDSchema() *jsonv.Object {
	return jsonv.Of("type", "string", "description",
		"The upload_id from create_upload, once its file was sent: instead of content_base64 or url.")
}

// File is a file a call brings: its name and bytes.
type File struct {
	Name string
	Data []byte
}

// Form is a multipart operation's form: its one file field, and the fields that always have one value.
type Form struct {
	Field     string
	Many      bool
	Constants *jsonv.Object
}

func isBinary(s any) bool {
	o, ok := s.(*jsonv.Object)
	if !ok || o.Get("type") != "string" {
		return false
	}
	return o.Get("format") == "binary" || (o.Has("contentMediaType") && !o.Has("contentEncoding"))
}

// FormOf is the operation's form; nil unless its multipart body has exactly one binary field.
func FormOf(op *Operation) *Form {
	if op.Body == nil || MediaType(op.Body.Type) != "multipart/form-data" {
		return nil
	}
	props := op.Body.Schema.Obj("properties")
	var single, many []string
	constants := jsonv.New()
	if props != nil {
		for _, name := range props.Names() {
			field := props.Values[name]
			fo, _ := field.(*jsonv.Object)
			switch {
			case isBinary(field):
				single = append(single, name)
			case fo != nil && fo.Get("type") == "array" && isBinary(fo.Get("items")):
				many = append(many, name)
			case fo != nil && fo.Has("const"):
				constants.Set(name, fo.Get("const"))
			case fo != nil && len(fo.List("enum")) == 1:
				constants.Set(name, fo.List("enum")[0])
			}
		}
	}
	files := append(single, many...)
	if len(files) != 1 {
		return nil
	}
	return &Form{Field: files[0], Many: len(many) > 0, Constants: constants}
}

func (f *Form) hides(p *Place) bool {
	return p != nil && p.In == InBody && (p.Name == f.Field || f.Constants.Has(p.Name))
}

// UploadTool is the operation as an upload tool, or the names of its own arguments that are in the way. withID adds upload_id,
// unless the operation has one of its own; ownID says it has.
func UploadTool(op *Operation, form *Form, withURL, withID bool) (up *Operation, ownID bool, inTheWay []string) {
	props := op.Input.Obj("properties")
	kept := jsonv.New()
	for _, k := range props.Names() {
		if !form.hides(op.Places[k]) {
			kept.Set(k, props.Values[k])
		}
	}
	for _, k := range Inputs {
		if kept.Has(k) {
			inTheWay = append(inTheWay, k)
		}
	}
	if len(inTheWay) > 0 {
		sort.Strings(inTheWay)
		return nil, false, inTheWay
	}
	ownID = kept.Has("upload_id")
	for _, k := range Inputs {
		if k != "url" || withURL {
			kept.Set(k, inputSchema(k))
		}
	}
	if withID && !ownID {
		kept.Set("upload_id", uploadIDSchema())
	}
	places := map[string]*Place{}
	for k, p := range op.Places {
		if !form.hides(p) {
			places[k] = p
		}
	}
	var required []any
	for _, r := range op.Input.List("required") {
		if s, _ := r.(string); !form.hides(op.Places[s]) {
			required = append(required, r)
		}
	}
	input := op.Input.Copy()
	input.Set("properties", kept)
	if input.Has("required") {
		if required == nil {
			required = []any{}
		}
		input.Set("required", required)
	}
	out := *op
	out.Places, out.Input = places, input
	return &out, ownID, nil
}

// pyFormText is a form field's text as tools/upload.py writes it.
func pyFormText(v any) string {
	switch t := v.(type) {
	case bool:
		if t {
			return textTrue
		}
		return textFalse
	case *jsonv.Object, []any:
		return string(jsonv.Dumps(t, jsonv.Style{Spaced: true, ASCII: true}))
	case nil:
		return "None"
	}
	return jsonv.PyStrOf(v)
}

// BuildUpload is the request with the files: path and query as ever, the body as the form.
func BuildUpload(op *Operation, form *Form, base string, args *jsonv.Object, files []File) (*Outgoing, error) {
	elsewhere := jsonv.New()
	for _, k := range args.Names() {
		if p := op.Places[k]; p == nil || p.In != InBody {
			elsewhere.Set(k, args.Values[k])
		}
	}
	bare := *op
	bare.Body = nil
	out, err := Build(&bare, base, elsewhere, jsonv.New())
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, f := range files {
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", `form-data; name="`+quoteField(form.Field)+`"; filename="`+quoteField(f.Name)+`"`)
		h.Set("Content-Type", TypeOf(f.Name))
		part, _ := w.CreatePart(h)
		_, _ = part.Write(f.Data)
	}
	for _, k := range form.Constants.Names() {
		formField(w, k, pyFormText(form.Constants.Values[k]))
	}
	for _, k := range args.Names() {
		p := op.Places[k]
		v := args.Values[k]
		if p == nil || p.In != InBody || v == nil {
			continue
		}
		values := []any{v}
		if l, ok := v.([]any); ok {
			values = l
		}
		for _, one := range values {
			formField(w, p.Name, pyFormText(one))
		}
	}
	w.Close()
	out.setHeader("content-type", "multipart/form-data; boundary="+w.Boundary())
	out.Body, out.HasBody = buf.Bytes(), true
	return out, nil
}

var base64Text = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)

// FileOf is the file a tool call brings, from content_base64 or a url; its inputs are taken out of the arguments.
func FileOf(ctx context.Context, args *jsonv.Object, limit int, d *Downloader) (File, error) {
	name, _ := args.Get("filename").(string)
	content, url := args.Get("content_base64"), args.Get("url")
	for _, k := range Inputs {
		args.Delete(k)
	}
	if (url == nil) == (content == nil) || (url != nil && d == nil) {
		if d != nil {
			return File{}, &ToolError{"Give either content_base64 or url."}
		}
		return File{}, &ToolError{"Give content_base64."}
	}
	if url != nil {
		found, data, err := d.Get(ctx, jsonv.PyStrOf(url))
		if err != nil {
			return File{}, err
		}
		if name == "" {
			name = found
		}
		return File{name, data}, nil
	}
	if name == "" {
		return File{}, &ToolError{"content_base64 needs a filename."}
	}
	over := &ToolError{fmt.Sprintf("The file is over this server's limit of %d bytes.", limit)}
	text, _ := content.(string)
	text = strings.Join(strings.Fields(text), "")
	if len(text)*3/4-2 > limit {
		return File{}, over
	}
	if _, isText := content.(string); !isText || len(text)%4 != 0 || !base64Text.MatchString(text) {
		return File{}, &ToolError{"content_base64 is not valid base64."}
	}
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return File{}, &ToolError{"content_base64 is not valid base64."}
	}
	if len(data) > limit {
		return File{}, over
	}
	return File{name, data}, nil
}

// UnknownUploadArgs are the arguments an upload tool doesn't take, sorted.
func UnknownUploadArgs(op *Operation, args *jsonv.Object, more ...string) []string {
	var unknown []string
	for _, k := range args.Names() {
		if op.Places[k] == nil && !slices.Contains(Inputs, k) && !slices.Contains(more, k) {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	return unknown
}
