package openapi

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// What the app answered, as Python's response hooks read it (tools/files.py, redact.py, refusal.py) and FastMCP turns it
// into a tool's result: JSON as structured content, text as text, a file as an image or an embedded resource. The app's
// 401 and 403 become errors that say what to do.

// Images are what clients show.
var Images = map[string]bool{"image/png": true, mimeJPEG: true, "image/gif": true, "image/webp": true}

var textTypes = map[string]bool{mimeJSON: true, "application/xml": true, "application/javascript": true, "application/yaml": true,
	"application/x-yaml": true, "application/x-ndjson": true, "application/x-www-form-urlencoded": true}

// IsText says whether a media type is text.
func IsText(mime string) bool {
	return mime == "" || strings.HasPrefix(mime, "text/") || textTypes[mime] || strings.HasSuffix(mime, "+json") || strings.HasSuffix(mime, "+xml")
}

var (
	starName  = regexp.MustCompile(`(?i)filename\*\s*=\s*([\w-]+)'[^']*'([^;\s]+)`)
	plainName = regexp.MustCompile(`(?i)filename\s*=\s*(?:"([^"]*)"|([^;\s]+))`)
	controls  = regexp.MustCompile(`[\x00-\x1f]`)
)

// FilenameOf is the name a Content-Disposition gives, without any directory; filename* (RFC 5987) wins.
func FilenameOf(disposition string) string {
	var name string
	if m := starName.FindStringSubmatch(disposition); m != nil {
		raw, err := url.PathUnescape(m[2])
		if err != nil {
			raw = m[2]
		}
		if strings.EqualFold(m[1], "utf-8") || strings.EqualFold(m[1], "utf8") {
			name = strings.ToValidUTF8(raw, "�")
		} else if strings.EqualFold(m[1], "iso-8859-1") || strings.EqualFold(m[1], "latin-1") || strings.EqualFold(m[1], "latin1") {
			var b strings.Builder
			for i := 0; i < len(raw); i++ {
				b.WriteRune(rune(raw[i]))
			}
			name = b.String()
		} else {
			name = strings.ToValidUTF8(raw, "�")
		}
	} else if m := plainName.FindStringSubmatch(disposition); m != nil {
		name = m[1]
		if name == "" {
			name = m[2]
		}
	} else {
		return ""
	}
	var last string
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		last = name[i+1:]
	} else {
		last = name
	}
	last = strings.TrimSpace(controls.ReplaceAllString(last, ""))
	if last == "" || last == "." || last == ".." {
		return ""
	}
	return last
}

// Redaction names the fields taken out of the app's JSON answers.
type Redaction struct {
	Remove map[string]bool
	Mask   map[string][2]int
}

// Some says whether there is anything to take out.
func (r *Redaction) Some() bool { return r != nil && (len(r.Remove) > 0 || len(r.Mask) > 0) }

// Masked keeps the first and last few characters of a text.
func Masked(text string, first, last int) string {
	chars := []rune(text)
	if len(chars) <= first+last {
		return strings.Repeat("*", len(chars))
	}
	return string(chars[:first]) + strings.Repeat("*", len(chars)-first-last) + string(chars[len(chars)-last:])
}

// Redacted is a value with the fields taken out at any depth.
func (r *Redaction) Redacted(v any) any {
	switch t := v.(type) {
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = r.Redacted(x)
		}
		return out
	case *jsonv.Object:
		out := jsonv.New()
		for _, k := range t.Names() {
			x := t.Values[k]
			if r.Remove[k] {
				continue
			}
			if m, ok := r.Mask[k]; ok {
				r.masked(out, k, x, m)
				continue
			}
			out.Set(k, r.Redacted(x))
		}
		return out
	}
	return v
}

// masked sets a masked field: null stays null, a string is masked, anything else is left out.
func (r *Redaction) masked(out *jsonv.Object, k string, x any, m [2]int) {
	if x == nil {
		out.Set(k, nil)
	} else if s, ok := x.(string); ok {
		out.Set(k, Masked(s, m[0], m[1]))
	}
}

// Read is an answer of the app as the response hooks leave it.
type Read struct {
	Status int
	Reason string
	Header http.Header
	Body   []byte
	File   bool // a file: not text, and a success
	Mime   string
	Name   string // the file's name, from Content-Disposition
}

func (r *Read) success() bool { return r.Status >= 200 && r.Status < 300 }

// ReadAnswer reads an answer up to the limit and takes the redacted fields out. inRoute is the upload route, whose answer
// goes back as it is; there an error over the limit is refused too, but for a 401 or 403.
func ReadAnswer(resp *http.Response, limit int, redact *Redaction, inRoute bool) (*Read, error) {
	defer resp.Body.Close()
	mime := MediaType(resp.Header.Get("Content-Type"))
	reason := strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)))
	r := &Read{Status: resp.StatusCode, Reason: reason, Header: resp.Header, Mime: mime}
	r.File = !inRoute && r.success() && !IsText(mime)
	what := "answer"
	if r.File {
		what = "file"
	}
	over := ""
	declared := resp.Header.Get("Content-Length")
	if n, err := strconv.ParseInt(declared, 10, 64); err == nil && isDigits(declared) && n > int64(limit) {
		over = declared + " bytes, "
	}
	var data []byte
	if over == "" {
		var err error
		data, err = io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
		if err != nil {
			return nil, err
		}
	}
	if over != "" || len(data) > limit {
		if r.success() || (inRoute && resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden) {
			return nil, &ToolError{fmt.Sprintf("The %s is %sover this server's limit of %d bytes.", what, over, limit)}
		}
		data = nil // an error this long says nothing; its status does
	}
	if len(data) > 0 && r.File {
		r.Body, r.Name = data, FilenameOf(resp.Header.Get("Content-Disposition"))
		return r, nil
	}
	r.File = false
	r.Body = data
	if redact.Some() && IsText(mime) {
		r.Body = redactedBody(data, redact)
	}
	return r, nil
}

// redactedBody is a JSON object's or list's body with the fields redacted; any other body, or one with nothing to redact,
// stays as it is.
func redactedBody(data []byte, redact *Redaction) []byte {
	v, err := jsonv.DecodeBytes(data)
	if err != nil {
		return data
	}
	switch v.(type) {
	case *jsonv.Object, []any:
		if clean := redact.Redacted(v); !jsonv.Equal(clean, v) {
			return jsonv.Marshal(clean)
		}
	}
	return data
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// App is what the refusals say of the app.
type App struct {
	Service, Prefix, Hint string
}

func pyText(b []byte) string { return strings.ToValidUTF8(string(b), "�") }

// message is the app's own reason for an error answer, when it gives one.
func message(r *Read) string {
	v, err := jsonv.Decode(r.Body)
	if err != nil {
		text := pyText(r.Body)
		if utf8.RuneCountInString(text) > 300 {
			text = string([]rune(text)[:300])
		}
		if text == "" {
			return fmt.Sprintf("HTTP %d", r.Status)
		}
		return text
	}
	if o, ok := v.(*jsonv.Object); ok {
		for _, k := range []string{"message", "detail", "error"} {
			if x := o.Get(k); truthyPy(x) {
				return jsonv.PyStrOf(x)
			}
		}
		return jsonv.PyRepr(o)
	}
	return jsonv.PyStrOf(v)
}

func truthyPy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case jsonv.Number:
		f, _ := t.Float64()
		return f != 0
	case []any:
		return len(t) > 0
	case *jsonv.Object:
		return t.Len() > 0
	}
	return true
}

// Refusal is the app's 401 and 403 as an error that says what to do; nil for any other answer.
func (a *App) Refusal(r *Read, method, rawURL string) error {
	if r.Status != 401 && r.Status != 403 {
		return nil
	}
	path := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		path = u.Path
	}
	what := method + " " + strings.TrimPrefix(path, a.Prefix)
	if r.Status == 401 {
		return &ToolError{fmt.Sprintf("%s no longer accepts this login (%s): it was revoked or expired. The person has to sign in again "+
			"(reconnect the connector).", a.Service, what)}
	}
	where := a.Service
	if a.Hint != "" {
		where = a.Service + " (" + a.Hint + ")"
	}
	return &ToolError{fmt.Sprintf("%s refused %s (HTTP 403): %s. The person's login lacks the permission for this; they can widen it in %s "+
		"or sign in again with one that has it.", a.Service, what, message(r), where)}
}

// HTTPError is an error answer of the app, as FastMCP words it.
type HTTPError struct {
	Status int
	Msg    string
}

func (e *HTTPError) Error() string { return e.Msg }

// Content is one part of a tool's result.
type Content struct {
	Type     string // text, image, resource
	Text     string
	Data     string // base64
	MimeType string
	URI      string
}

// Result is a tool's result.
type Result struct {
	Content    []Content
	Structured *jsonv.Object
	IsError    bool
}

// TextResult is a result of one text.
func TextResult(text string, isError bool) *Result {
	return &Result{Content: []Content{{Type: "text", Text: text}}, IsError: isError}
}

const errorBodyLimit = 1000

var extensions = map[string]string{"application/gzip": ".gz", "application/msword": ".doc", "application/pdf": ".pdf", "application/rtf": ".rtf",
	"application/vnd.ms-excel": ".xls", "application/vnd.oasis.opendocument.spreadsheet": ".ods", "application/vnd.oasis.opendocument.text": ".odt",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         ".xlsx",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   ".docx", "application/zip": ".zip", "audio/mpeg": ".mp3",
	"audio/ogg": ".ogg", "image/avif": ".avif", "image/gif": ".gif", "image/heic": ".heic", mimeJPEG: ".jpg", "image/png": ".png",
	"image/tiff": ".tiff", "image/webp": ".webp", "video/mp4": ".mp4", "video/webm": ".webm", "text/plain": ".txt", "text/csv": ".csv",
	"text/html": ".html", mimeJSON: ".json", "application/xml": ".xml", "audio/wav": ".wav", "audio/x-wav": ".wav", "image/bmp": ".bmp",
	"image/svg+xml": ".svg", mimeOctetStream: ".bin", "application/x-tar": ".tar", "application/vnd.ms-powerpoint": ".ppt",
	"text/calendar": ".ics", "message/rfc822": ".eml", "video/quicktime": ".mov", "audio/flac": ".flac", "font/woff2": ".woff2"}

// TypeOf is the media type a file name says.
func TypeOf(name string) string {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".jpeg") {
		return mimeJPEG
	}
	for mime, ext := range extensions {
		if strings.HasSuffix(lower, ext) && mime != mimeOctetStream {
			return mime
		}
	}
	return mimeOctetStream
}

func quotePath(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("_.-~/", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// bounded is an error answer's body, cut after errorBodyLimit characters.
func bounded(s string) string {
	if utf8.RuneCountInString(s) <= errorBodyLimit {
		return s
	}
	return string([]rune(s)[:errorBodyLimit]) + "… (truncated)"
}

// errorText is the text of an error answer: its status, where a redirect goes, and its body unless that is a page.
func (r *Read) errorText() string {
	msg := fmt.Sprintf("HTTP error %d: %s", r.Status, r.Reason)
	if loc := r.Header.Get("Location"); loc != "" && r.Status >= 300 && r.Status < 400 {
		msg += " - Location: " + loc
	}
	body := pyText(r.Body)
	isHTML := r.Mime == "text/html" || r.Mime == "application/xhtml+xml"
	if body == "" || isHTML {
		return msg
	}
	if v, err := jsonv.Decode(r.Body); err == nil {
		return msg + " - " + bounded(string(jsonv.Dumps(v, jsonv.Style{Spaced: true})))
	}
	if lead := strings.ToLower(strings.TrimLeft(body, " \t\r\n\f\v")); !strings.HasPrefix(lead, "<!doctype html") && !strings.HasPrefix(lead, "<html") {
		return msg + " - " + bounded(body)
	}
	return msg
}

// ToResult is the app's answer as FastMCP makes a tool's result of it: an error answer is an HTTPError.
func ToResult(r *Read, tool string) (*Result, error) {
	if r.File {
		data := base64.StdEncoding.EncodeToString(r.Body)
		if Images[r.Mime] {
			return &Result{Content: []Content{{Type: "image", Data: data, MimeType: r.Mime}}}, nil
		}
		name := r.Name
		if name == "" {
			ext, ok := extensions[r.Mime]
			if !ok {
				ext = ".bin"
			}
			name = tool + ext
		}
		return &Result{Content: []Content{{Type: "resource", Data: data, MimeType: r.Mime, URI: "file:///" + quotePath(name)}}}, nil
	}
	if !r.success() {
		return nil, &HTTPError{r.Status, r.errorText()}
	}
	v, err := jsonv.Decode(r.Body)
	if err != nil {
		return TextResult(pyText(r.Body), false), nil
	}
	structured, ok := v.(*jsonv.Object)
	if !ok {
		structured = jsonv.Of("result", v)
	}
	return &Result{Content: []Content{{Type: "text", Text: string(jsonv.Marshal(structured))}}, Structured: structured}, nil
}

// Failure is the text a tool's error shows: a ToolError as it is, anything else as FastMCP words it.
func Failure(err error, tool string) string {
	var te *ToolError
	if errors.As(err, &te) {
		return te.Msg
	}
	var he *HTTPError
	if errors.As(err, &he) && he.Status == 429 {
		return "Rate limited by upstream API, please retry later"
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "Upstream request timed out, please retry"
	}
	return fmt.Sprintf("Error calling tool %s: %s", pyQuote(tool), err)
}
