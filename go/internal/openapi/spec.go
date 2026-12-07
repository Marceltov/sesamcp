// Package openapi is what OpenAPI mode makes of the app's spec (python/src/sesamcp/tools/): where the spec comes from, the
// overlays that patch it, which operations become tools, each operation as a tool's input, the request a call makes and
// its answer as a tool's result. The MCP side is in package tools.
package openapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// SpecError is why the spec could not be had; its text may be shown to whoever connects.
type SpecError struct{ Msg string }

func (e *SpecError) Error() string { return e.Msg }

func specErr(format string, a ...any) error { return &SpecError{fmt.Sprintf(format, a...)} }

var plainURL = regexp.MustCompile(`(?is)^(https?://)(?:[^/?#]*@)?([A-Za-z0-9_.-]+(?::[0-9]+)?|\[[0-9a-f:.]+\](?::[0-9]+)?)(?:[/?#][^@]*)?$`)

// HostOf is a URL as it may be logged and shown: its scheme, host and port; anything else may be a credential. A URL that
// isn't plainly one is not told at all.
func HostOf(url string) string {
	if m := plainURL.FindStringSubmatch(url); m != nil {
		return m[1] + m[2]
	}
	return "the configured URL"
}

// Source is where the spec comes from (config `openapi.spec`).
type Source struct {
	URL, File, VersionURL, VersionField, VersionHeader, Template, Bundled string
	Wait                                                                  float64
}

// Spec is a loaded spec: a JSON object with `paths`.
type Spec = *jsonv.Object

// ParseSpec reads an OpenAPI document, JSON or YAML.
func ParseSpec(text []byte, origin string) (Spec, error) {
	if strings.TrimSpace(string(text)) == "" {
		return nil, specErr("OpenAPI spec from %s is empty.", origin)
	}
	v, err := jsonv.Decode(text)
	if err != nil {
		v, err = jsonv.DecodeYAML(text)
		if err != nil {
			where := ""
			var y *jsonv.YAMLError
			if errors.As(err, &y) && y.Line > 0 {
				where = ": " + y.Error()
			}
			return nil, specErr("OpenAPI spec from %s is neither JSON nor YAML%s.", origin, where)
		}
	}
	spec, ok := v.(*jsonv.Object)
	if !ok || spec.Obj("paths") == nil {
		return nil, specErr("OpenAPI spec from %s is not a valid OpenAPI document.", origin)
	}
	return spec, nil
}

func loadSpec(path, origin string) (Spec, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, specErr("OpenAPI spec not found at %s.", path)
	}
	return ParseSpec(text, origin)
}

// Fetcher gets a spec over HTTP; Sleep is time.Sleep but in tests.
type Fetcher struct {
	Client *http.Client
	Sleep  func(time.Duration)
}

func pyG(f float64) string {
	s := strconv.FormatFloat(f, 'g', 6, 64)
	if strings.Contains(s, "e") {
		mant, exp, _ := strings.Cut(s, "e")
		sign := exp[0]
		n, _ := strconv.Atoi(exp[1:])
		return fmt.Sprintf("%se%c%02d", mant, sign, n)
	}
	return s
}

func transportKind(err error) string {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return "ConnectTimeout"
	}
	text := err.Error()
	switch {
	case strings.Contains(text, "unsupported protocol scheme"), strings.Contains(text, "no Host in request URL"),
		strings.Contains(text, "invalid URL"), strings.Contains(text, "invalid character"), strings.Contains(text, "missing protocol scheme"):
		return "UnsupportedProtocol"
	case strings.Contains(text, "stopped after 10 redirects"):
		return "TooManyRedirects"
	}
	return "ConnectError"
}

// get GETs url, retrying connection errors and 5xx answers for up to wait seconds (the app and this server start
// together); any other error answer won't fix itself and fails at once.
func (f *Fetcher) get(url string, wait float64, refusalOK bool) (*http.Response, []byte, error) {
	deadline := time.Now().Add(time.Duration(wait * float64(time.Second)))
	for {
		resp, body, problem, err := f.attempt(url, refusalOK)
		if problem == "" {
			return resp, body, err
		}
		if !time.Now().Before(deadline) {
			return nil, nil, specErr("%s not reachable after %ss (%s).", HostOf(url), pyG(wait), problem)
		}
		f.Sleep(2 * time.Second)
	}
}

// attempt GETs url once: the answer, or the problem worth another try ("" when there is none).
func (f *Fetcher) attempt(url string, refusalOK bool) (*http.Response, []byte, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, "InvalidURL", nil // its text may quote the URL
	}
	req.Header["User-Agent"] = nil
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, nil, transportKind(err), nil
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	resp.Body.Close()
	switch {
	case rerr != nil:
		return nil, nil, "ReadError", nil
	case resp.StatusCode >= 500:
		return nil, nil, fmt.Sprintf("HTTP %d", resp.StatusCode), nil
	case resp.StatusCode >= 400 && !refusalOK:
		return nil, nil, "", specErr("%s answered HTTP %d.", HostOf(url), resp.StatusCode)
	}
	return resp, body, "", nil
}

func (f *Fetcher) releaseURL(s Source) (string, error) {
	if s.VersionHeader != "" {
		resp, _, err := f.get(s.VersionURL, s.Wait, true)
		if err != nil {
			return "", err
		}
		version := resp.Header.Get(s.VersionHeader)
		if version == "" {
			return "", specErr("%s sent no %s header.", HostOf(s.VersionURL), s.VersionHeader)
		}
		return strings.ReplaceAll(s.Template, "{version}", strings.TrimPrefix(version, "v")), nil
	}
	_, body, err := f.get(s.VersionURL, s.Wait, false)
	if err != nil {
		return "", err
	}
	field := s.VersionField
	if field == "" {
		field = "version"
	}
	v, derr := jsonv.Decode(body)
	o, _ := v.(*jsonv.Object)
	if derr != nil || o == nil || !o.Has(field) {
		return "", specErr("%s did not name a %s.", HostOf(s.VersionURL), pyQuote(field))
	}
	return strings.ReplaceAll(s.Template, "{version}", strings.TrimPrefix(jsonv.PyStr(o.Get(field)), "v")), nil
}

func pyQuote(s string) string {
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}

// fetch is the spec from its URL, or from the release's URL the version names.
func (f *Fetcher) fetch(s Source) (Spec, string, error) {
	url, wait := s.URL, s.Wait
	if url == "" {
		var err error
		if url, err = f.releaseURL(s); err != nil {
			return nil, "", err
		}
		wait = 0
	}
	_, body, err := f.get(url, wait, false)
	if err != nil {
		return nil, "", err
	}
	spec, err := ParseSpec(body, HostOf(url))
	return spec, HostOf(url), err
}

// Resolve is the spec and where it came from. warn is told about a fallback to the bundled file.
func (f *Fetcher) Resolve(s Source, warn func(string)) (Spec, string, error) {
	if s.File != "" {
		spec, err := loadSpec(s.File, s.File)
		return spec, s.File, err
	}
	if s.URL != "" || (s.VersionURL != "" && s.Template != "") {
		spec, origin, err := f.fetch(s)
		if err == nil {
			return spec, origin, nil
		}
		var se *SpecError
		if !errors.As(err, &se) || s.Bundled == "" {
			return nil, "", err
		}
		warn(fmt.Sprintf("Could not download the OpenAPI spec: %s Falling back to the bundled %s, which may not match the running version.",
			err, filepath.Base(s.Bundled)))
	}
	if s.Bundled != "" {
		name := filepath.Base(s.Bundled) + " (bundled)"
		spec, err := loadSpec(s.Bundled, name)
		return spec, name, err
	}
	return nil, "", specErr("no OpenAPI spec source: set url, file, version_url with template, or bundled")
}
