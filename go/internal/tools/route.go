package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
	"github.com/marceltov/sesamcp/go/internal/openapi"
	"github.com/marceltov/sesamcp/go/internal/signin"
)

// UploadPath is the route for a file too big to pass through a model: POST /upload/<tool>, multipart, with the same Authorization
// header as the MCP endpoint.
const UploadPath = "/upload/"

func refuse(w http.ResponseWriter, status int, why string) {
	data, _ := json.Marshal(map[string]string{"error": why})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func pyList(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = pyQuote(n)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// Upload is POST /upload/<tool> for whom the gate let through (a nil access: nobody).
func (s *Server) Upload(w http.ResponseWriter, r *http.Request, a *signin.Access) {
	if a == nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		refuse(w, 401, "sign in: this needs the same Authorization header as the MCP endpoint")
		return
	}
	name, err := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), UploadPath))
	g := s.Uploads[name]
	if err != nil || g == nil {
		refuse(w, 404, "no such upload operation")
		return
	}
	args := jsonv.New()
	var wrong, missing []string
	query := r.URL.Query()
	for _, pair := range strings.Split(r.URL.RawQuery, "&") {
		k, _, _ := strings.Cut(pair, "=")
		if k, err = url.QueryUnescape(k); err != nil || k == "" || args.Has(k) {
			continue
		}
		args.Set(k, query.Get(k))
		if p := g.op.Places[k]; p == nil || p.In == openapi.InBody {
			wrong = append(wrong, k)
		}
	}
	props := g.op.Input.Obj("properties")
	for _, k := range props.Names() {
		if p := g.op.Places[k]; p != nil && p.In == "path" && (args.Get(k) == nil || args.Get(k) == "") {
			missing = append(missing, k)
		}
	}
	if len(wrong) > 0 || len(missing) > 0 {
		refuse(w, 400, fmt.Sprintf("query: unknown %s, missing %s", pyList(wrong), pyList(missing)))
		return
	}
	limit := s.o.Service.OpenAPI.MaxUploadBytes
	tooLarge := fmt.Sprintf("over this server's limit of %d bytes", limit)
	if n, err := strconv.ParseInt(r.Header.Get("Content-Length"), 10, 64); err == nil && n > limit {
		refuse(w, 413, tooLarge)
		return
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	var files []openapi.File
	fields := jsonv.New()
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err == nil && media == "multipart/form-data" && params["boundary"] != "" {
		reader := multipart.NewReader(body, params["boundary"])
		for {
			part, perr := reader.NextPart()
			if perr == io.EOF {
				break
			}
			var tooBig *http.MaxBytesError
			if errors.As(perr, &tooBig) {
				refuse(w, 413, tooLarge)
				return
			}
			if perr != nil {
				break
			}
			data, rerr := io.ReadAll(part)
			if errors.As(rerr, &tooBig) {
				refuse(w, 413, tooLarge)
				return
			}
			if hasFilename(part) {
				file := part.FileName()
				if file == "" {
					file = "file"
				}
				files = append(files, openapi.File{Name: file, Data: data})
				continue
			}
			k := part.FormName()
			list, _ := fields.Get(k).([]any)
			fields.Set(k, append(list, string(data)))
		}
	}
	if len(files) == 0 || (len(files) > 1 && !g.form.Many) {
		why := "send the file as multipart/form-data"
		if len(files) == 0 {
			why += ": no file found"
		}
		refuse(w, 400, why)
		return
	}
	var bad []string
	for _, k := range fields.Names() {
		if p := g.op.Places[k]; p == nil || p.In != openapi.InBody {
			bad = append(bad, k)
		}
	}
	if len(bad) > 0 {
		refuse(w, 400, "unknown form fields "+pyList(bad))
		return
	}
	for _, k := range fields.Names() {
		args.Set(k, fields.Values[k])
	}
	out, err := openapi.BuildUpload(g.op, g.form, s.base, args, files)
	if err == nil {
		var read *openapi.Read
		if read, err = s.send(r.Context(), out, a, true); err == nil {
			if err = s.app.Refusal(read, out.Method, out.URL); err == nil {
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Content-Security-Policy", "sandbox") // the app's file, on the sign-in's own address
				mime := read.Header.Get("Content-Type")
				if mime == "" {
					mime = "text/plain; charset=utf-8"
				}
				w.Header().Set("Content-Type", mime)
				w.Header().Set("Content-Length", strconv.Itoa(len(read.Body)))
				w.WriteHeader(read.Status)
				_, _ = w.Write(read.Body)
				return
			}
		}
	}
	var te *openapi.ToolError
	var ce *connError
	switch {
	case errors.As(err, &ce):
		refuse(w, 502, "the app is unreachable: "+ce.kind())
	case errors.As(err, &te) && strings.Contains(te.Msg, "over this server's limit"):
		refuse(w, 502, te.Msg)
	case errors.As(err, &te):
		refuse(w, 403, te.Msg)
	default:
		refuse(w, 502, "the app is unreachable: "+err.Error())
	}
}

// hasFilename says whether a part is a file: its Content-Disposition has a filename, even an empty one.
func hasFilename(p *multipart.Part) bool {
	_, params, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
	_, ok := params["filename"]
	return err == nil && ok
}

func (e *connError) kind() string {
	switch {
	case e.timeout:
		return "ReadTimeout"
	case strings.HasPrefix(e.msg, "All connection"):
		return "ConnectError"
	}
	return "RemoteProtocolError"
}

// ErrorServer stands in for a server that failed to start, and says why over a live connection instead of dying opaquely.
func ErrorServer(name, version string, err error) *mcp.Server {
	// Whoever reaches the server may read this: the reason, without credentials and without the stack.
	summary := strings.TrimSpace(err.Error())
	if summary == "" {
		summary = fmt.Sprintf("%T", err)
	}
	instructions := "This " + name + " server FAILED TO START and exposes none of its tools.\n\nReason: " + summary +
		"\n\nFix the configuration and restart."
	text := "The " + name + " server failed to start, so none of its tools are available.\n\nReason: " + summary
	server := mcp.NewServer(&mcp.Implementation{Name: name + " (startup failed)", Version: version},
		&mcp.ServerOptions{Instructions: instructions})
	server.AddTool(&mcp.Tool{Name: "startup_error", Title: Title("startup_error"), Description: "Explain why this server failed to start.",
		InputSchema: jsonv.Of("type", "object", "properties", jsonv.New(), "additionalProperties", false)},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil
		})
	return server
}
