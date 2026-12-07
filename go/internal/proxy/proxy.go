// Package proxy forwards /mcp to the upstream MCP server, streaming (proxy/forward.py, inject.py). Only the Authorization header
// changes: the client's (the service's own token) is always dropped, and the headers the config's upstream_headers render
// from the grant are added. Bodies, methods, the query string and the other headers pass through, and answers stream back as
// they arrive. One answer is read whole first: with instructions configured, the one to initialize, so the instructions can
// be added to it.
package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
	"github.com/marceltov/sesamcp/go/internal/signin"
)

// RFC 9110 hop-by-hop headers, plus what the client sets itself or the service replaces.
var hopByHop = map[string]bool{"connection": true, "keep-alive": true, "transfer-encoding": true, "te": true, "trailer": true,
	"upgrade": true, "proxy-authorization": true, "proxy-authenticate": true, "proxy-connection": true}

// MaxBody is the largest request: a file in base64 fits, and memory doesn't run out.
const MaxBody = 64 << 20

// Forwarder is the handler of /mcp once the gate let the request in.
type Forwarder struct {
	Client       *http.Client
	Upstream     string // the upstream's URL, without query
	HeadersFor   func(signin.Grant) ([][2]string, error)
	Instructions *string
	Reissue      func(ctx context.Context, token string, refused signin.Grant) signin.Grant // nil: none
	Log          *slog.Logger
}

func connectionListed(h http.Header) map[string]bool {
	out := map[string]bool{}
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if n := strings.ToLower(strings.TrimSpace(name)); n != "" {
				out[n] = true
			}
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// isInitialize says whether the body is one initialize request, as the MCP SDK reads JSON-RPC (not a batch, not invalid).
func isInitialize(body []byte) bool {
	message, err := jsonrpc.DecodeMessage(body)
	request, ok := message.(*jsonrpc.Request)
	return err == nil && ok && request.Method == "initialize"
}

// Serve forwards one request with the grant's headers.
func (f *Forwarder) Serve(w http.ResponseWriter, r *http.Request, access *signin.Access) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return // the client went away
	}
	if len(body) > MaxBody {
		writeJSON(w, 413, `{"error": "too large"}`)
		return
	}
	rewrite := f.Instructions != nil && *f.Instructions != "" && isInitialize(body)
	resp, err := f.send(r, body, access.Grant, rewrite)
	if err == nil && resp.StatusCode == http.StatusUnauthorized && f.Reissue != nil {
		// The app refused the credential: made again where the config allows it, and the request sent once more.
		if next := f.Reissue(r.Context(), access.Token, access.Grant); next != nil {
			resp.Body.Close()
			resp, err = f.send(r, body, next, rewrite)
		}
	}
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		f.Log.Warn("the upstream is unreachable: " + kind(err))
		writeJSON(w, 502, `{"error": "upstream unreachable"}`)
		return
	}
	defer resp.Body.Close()
	if rewrite {
		f.rewritten(w, resp)
		return
	}
	f.stream(w, resp)
}

func kind(err error) string {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return "ReadTimeout"
	}
	if strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "no such host") {
		return "ConnectError"
	}
	return "HTTPError"
}

type headerError struct{}

func (headerError) Error() string { return "the grant's headers could not be made" }

// send forwards the request with the grant's headers. With rewrite (the answer to initialize gets the instructions), the
// upstream is asked for an answer the service can read: gzip at most, whatever the client accepts.
func (f *Forwarder) send(r *http.Request, body []byte, grant signin.Grant, rewrite bool) (*http.Response, error) {
	added, err := f.HeadersFor(grant)
	if err != nil {
		return nil, headerError{}
	}
	drop := connectionListed(r.Header)
	for k := range hopByHop {
		drop[k] = true
	}
	drop["host"], drop["authorization"], drop["content-length"] = true, true, true
	for _, a := range added {
		drop[strings.ToLower(a[0])] = true
	}
	target := f.Upstream
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, vs := range r.Header {
		if !drop[strings.ToLower(k)] {
			req.Header[k] = vs
		}
	}
	for _, a := range added {
		req.Header[http.CanonicalHeaderKey(a[0])] = []string{a[1]}
	}
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header["User-Agent"] = nil // none of Go's own
	}
	if _, ok := req.Header["Accept-Encoding"]; ok && rewrite {
		req.Header["Accept-Encoding"] = []string{"gzip"}
	}
	if len(body) == 0 && (r.Method == http.MethodGet || r.Method == http.MethodDelete || r.Method == http.MethodHead) {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	return f.Client.Do(req)
}

func copyHeaders(w http.ResponseWriter, resp *http.Response, more map[string]bool) {
	drop := connectionListed(resp.Header)
	for k := range hopByHop {
		drop[k] = true
	}
	for k := range more {
		drop[k] = true
	}
	for k, vs := range resp.Header {
		if !drop[strings.ToLower(k)] {
			w.Header()[k] = vs
		}
	}
}

func (f *Forwarder) rewritten(w http.ResponseWriter, resp *http.Response) {
	var reader io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "", "identity":
	case "gzip":
		// decoded, so content-encoding goes and content-length is ours
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			writeJSON(w, 502, `{"error": "upstream unreachable"}`)
			return
		}
		reader = gz
	default:
		// an encoding the service can't read, though it asked for gzip at most: passed on as it came, without the instructions
		f.stream(w, resp)
		return
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		writeJSON(w, 502, `{"error": "upstream unreachable"}`)
		return
	}
	body := Inject(raw, resp.Header.Get("Content-Type"), *f.Instructions)
	copyHeaders(w, resp, map[string]bool{"content-length": true, "content-encoding": true})
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

// stream passes the answer on chunk by chunk; a client that goes away ends the upstream request too (its context).
func (f *Forwarder) stream(w http.ResponseWriter, resp *http.Response) {
	copyHeaders(w, resp, nil)
	if resp.ContentLength < 0 {
		w.Header().Del("Content-Length")
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	buf := make([]byte, 32*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// Inject adds the house rules to the result of initialize, in a JSON answer or an event stream. Anything that doesn't
// parse as expected is returned unchanged.
func Inject(body []byte, contentType, instructions string) []byte {
	ct, _, _ := strings.Cut(contentType, ";")
	if strings.ToLower(strings.TrimSpace(ct)) == "text/event-stream" {
		lines := splitLines(body)
		for i, line := range lines {
			if !bytes.HasPrefix(line, []byte("data:")) {
				continue
			}
			payload := line[5:]
			trimmed := bytes.TrimRight(payload, "\r\n")
			ending := payload[len(trimmed):]
			if changed, ok := withInstructions(trimmed, instructions); ok {
				lines[i] = append(append([]byte("data: "), changed...), ending...)
			}
		}
		return bytes.Join(lines, nil)
	}
	if changed, ok := withInstructions(body, instructions); ok {
		return changed
	}
	return body
}

// splitLines is Python's splitlines(keepends=True) for \n, \r\n and \r.
func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\n':
			out = append(out, b[start:i+1])
			start = i + 1
		case '\r':
			if i+1 < len(b) && b[i+1] == '\n' {
				i++
			}
			out = append(out, b[start:i+1])
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

// withInstructions is the JSON-RPC message with instructions added; ok false when it isn't an initialize result, as the MCP SDK
// reads one. The change itself is made in the message as it came, so its keys keep their order and nothing else of it changes:
// a transparent proxy must not drop what it doesn't know (ADR 0011).
func withInstructions(raw []byte, instructions string) ([]byte, bool) {
	message, err := jsonrpc.DecodeMessage(raw)
	response, ok := message.(*jsonrpc.Response)
	if err != nil || !ok || response.Error != nil {
		return nil, false
	}
	var result mcp.InitializeResult
	if json.Unmarshal(response.Result, &result) != nil || result.ProtocolVersion == "" {
		return nil, false
	}
	whole, err := jsonv.Decode(raw)
	if err != nil {
		return nil, false
	}
	m, ok := whole.(*jsonv.Object)
	if !ok || m.Obj("result") == nil {
		return nil, false
	}
	merged := instructions
	if strings.TrimSpace(result.Instructions) != "" {
		merged = result.Instructions + "\n\n" + instructions
	}
	m.Obj("result").Set("instructions", merged)
	return jsonv.Dumps(m, jsonv.Style{Spaced: true}), true
}
