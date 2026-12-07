package proxy

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marceltov/sesamcp/go/internal/signin"
)

const initialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`

// forward sends initialize with the client's Accept-Encoding through a Forwarder with instructions to upstream.
func forward(t *testing.T, upstream http.HandlerFunc, acceptEncoding string) *http.Response {
	t.Helper()
	app := httptest.NewServer(upstream)
	t.Cleanup(app.Close)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true // as the service's upstream client
	rules := "House rules."
	f := &Forwarder{Client: &http.Client{Transport: transport}, Upstream: app.URL,
		HeadersFor:   func(signin.Grant) ([][2]string, error) { return nil, nil },
		Instructions: &rules, Log: slog.New(slog.DiscardHandler)}
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(initialize))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept-Encoding", acceptEncoding)
	w := httptest.NewRecorder()
	f.Serve(w, r, &signin.Access{Token: "t", Grant: signin.Grant{}})
	return w.Result()
}

const answer = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`

func TestInitializeAsksTheUpstreamForGzipAtMost(t *testing.T) {
	var asked string
	resp := forward(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer)
	}, "br, zstd, deflate, gzip")
	if asked != "gzip" {
		t.Fatalf("the upstream was asked for %q", asked)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), `"instructions": "House rules."`) || resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("got %s with Content-Encoding %q", body, resp.Header.Get("Content-Encoding"))
	}
}

func TestAnAnswerInAnEncodingNotAskedForPassesAsItCame(t *testing.T) {
	compressed := "\x1b\x00\xf8brotli bytes"
	resp := forward(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, compressed)
	}, "br")
	body, _ := io.ReadAll(resp.Body)
	if string(body) != compressed || resp.Header.Get("Content-Encoding") != "br" {
		t.Fatalf("got %q with Content-Encoding %q", body, resp.Header.Get("Content-Encoding"))
	}
}

func TestAGrantWhoseHeadersCanNotBeMadeIsNotForwarded(t *testing.T) {
	f := &Forwarder{Upstream: "http://127.0.0.1:1/mcp", HeadersFor: func(signin.Grant) ([][2]string, error) {
		return nil, errors.New("no value for {token}")
	}}
	_, err := f.send(httptest.NewRequest(http.MethodPost, "/mcp", nil), nil, signin.Grant{}, false)
	if err == nil || err.Error() != "the grant's headers could not be made" {
		t.Fatalf("%v", err)
	}
}
