package openapi

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"testing"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

func TestAMultipartFormHasAPartPerItemOfAListOfStrings(t *testing.T) {
	contentType, body := multipartBody(jsonv.Of("tags", []any{"a", "b"}, "n", jsonv.Number("1"), "mixed", []any{"x", jsonv.Number("2")}))
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		t.Fatal(err)
	}
	r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	var got []string
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		v, _ := io.ReadAll(p)
		got = append(got, p.FormName()+"="+string(v))
	}
	if want := `["tags=a" "tags=b" "n=1" "mixed=[\"x\",2]"]`; jsonList(quoteAll(got)) != want {
		t.Fatalf("%s", jsonList(quoteAll(got)))
	}
}

func quoteAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = string(jsonv.Marshal(s))
	}
	return out
}

func TestWhatASchemaTakesIsReadFromItsTypes(t *testing.T) {
	schemas := jsonv.Of("Thing", jsonv.Of("type", []any{"object", "null"}))
	ref := jsonv.Of("$ref", "#/components/schemas/Thing")
	if !isObjectSchema(ref, schemas) || !takesNull(ref, schemas) {
		t.Fatal("a reference to an object or null")
	}
	if !takesNull(jsonv.New(), nil) || takesNull(jsonv.Of("enum", []any{"a"}), nil) {
		t.Fatal("a free schema takes null, an enum without null doesn't")
	}
	if isObjectSchema(jsonv.Of("type", "string"), nil) || !isObjectSchema(jsonv.Of("additionalProperties", true), nil) {
		t.Fatal("a string is no object, additionalProperties make one")
	}
}
