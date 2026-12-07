package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/config"
	"github.com/marceltov/sesamcp/go/internal/signin"
)

// The requests the config describes, and what the app answers.

// header is a value as bytes the app can be sent; what no header can hold is no key the app could know.
func header(value string) (string, error) {
	var b strings.Builder
	for _, r := range value {
		if r == '\t' || (r >= 0x20 && r <= 0x7e) || (r >= 0x80 && r <= 0xff) {
			b.WriteByte(byte(r))
			continue
		}
		return "", &signin.Rejected{Msg: "This login holds characters that cannot be sent."}
	}
	return b.String(), nil
}

// Kind is a transport error's kind, as the Python service names it.
type transportError struct{ kind string }

func (e *transportError) Error() string { return e.kind }
func (e *transportError) Kind() string  { return e.kind }

func kindOf(err error) string {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return "ReadTimeout"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"), strings.Contains(s, "no such host"), strings.Contains(s, "connect:"):
		return "ConnectError"
	case strings.Contains(s, "unsupported protocol"):
		return "UnsupportedProtocol"
	}
	return "HTTPError"
}

type answer struct {
	status int
	body   []byte
}

func (a *answer) ok() bool { return a.status >= 200 && a.status < 300 }

// data is the answer's JSON, objects as *config.Map; ok false when it is none.
func (a *answer) data() (any, bool) {
	d := json.NewDecoder(bytes.NewReader(a.body))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, false
	}
	if d.More() {
		return nil, false
	}
	return v, true
}

func (s *Service) send(ctx context.Context, req *config.HTTPRequest, vars map[string]string) (*answer, error) {
	u, err := config.Render(req.URL, vars)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	var rendered any
	if req.JSON != nil {
		rendered, err = config.RenderJSON(req.JSON, vars)
		if err != nil {
			return nil, err
		}
		b, _ := marshal(rendered)
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, req.Method, u, body)
	if err != nil {
		return nil, &transportError{"UnsupportedProtocol"}
	}
	if req.JSON != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, h := range req.Headers {
		v, err := config.Render(h.Value, vars)
		if err != nil {
			return nil, err
		}
		if v, err = header(v); err != nil {
			return nil, err
		}
		r.Header[http.CanonicalHeaderKey(h.Key)] = []string{v}
	}
	resp, err := s.Client.Do(r)
	if err != nil {
		return nil, &transportError{kindOf(err)}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, &transportError{"ReadError"}
	}
	return &answer{resp.StatusCode, b}, nil
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n"), err
}

// -- the service's sign-in ------------------------------------------------------------------------
