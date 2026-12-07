package openapi

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// An answer Python's json.loads reads is redacted in Go too: NaN, Infinity and a byte order mark don't let it through.
func TestAnAnswerPythonReadsIsRedacted(t *testing.T) {
	redact := &Redaction{Remove: map[string]bool{"api_key": true}, Mask: map[string][2]int{"token": {2, 2}}}
	for body, want := range map[string]string{
		`{"api_key":"sk-secret","score":NaN}`:                      `{"score":NaN}`,
		`[{"api_key":"sk-secret","max":Infinity,"min":-Infinity}]`: `[{"max":Infinity,"min":-Infinity}]`,
		"\xef\xbb\xbf{\"token\":\"abcdefgh\"}":                     `{"token":"ab****gh"}`,
	} {
		resp := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader(body)),
			Header: http.Header{"Content-Type": {"application/json"}}}
		r, err := ReadAnswer(resp, 1<<20, redact, false)
		if err != nil {
			t.Fatal(err)
		}
		if string(r.Body) != want {
			t.Errorf("%q: got %s, want %s", body, r.Body, want)
		}
	}
}
