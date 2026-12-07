package service

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAMethodNotAllowedNamesTheAllowedOnes(t *testing.T) {
	w := httptest.NewRecorder()
	methodNotAllowed(w, "POST")
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" || w.Body.String() != "Method Not Allowed" {
		t.Fatalf("%d %v %q", w.Code, w.Header(), w.Body.String())
	}
}
