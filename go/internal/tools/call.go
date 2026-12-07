package tools

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
	"github.com/marceltov/sesamcp/go/internal/openapi"
	"github.com/marceltov/sesamcp/go/internal/signin"
	"github.com/marceltov/sesamcp/go/internal/uploads"
)

// Calling a tool: its arguments, the request with the person's credential, and the answer as the tool's result.

func failed(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: true}
}

func accessOf(req *mcp.CallToolRequest) *signin.Access {
	if req.Extra == nil || req.Extra.TokenInfo == nil {
		return nil
	}
	a, _ := req.Extra.TokenInfo.Extra["access"].(*signin.Access)
	return a
}

// owner is whose uploads a caller's are. Only a sign-in's: an app's own key is checked by the app alone, and anyone can send one
// that isn't.
func owner(a *signin.Access) (string, error) {
	if a == nil || a.ClientID == staticID {
		return "", &openapi.ToolError{Msg: keyOnly}
	}
	grant := jsonv.New()
	same := jsonv.New()
	for k, v := range a.Grant {
		grant.Set(k, v)
		if k != "connection" && k != "client_name" && k != "linked" {
			same.Set(k, v)
		}
	}
	style := jsonv.Style{Spaced: true, ASCII: true, Sorted: true}
	of, _ := same.Get("@account").(string)
	if of == "" {
		of = string(jsonv.Dumps(same, style))
	}
	return uploads.Owner(string(jsonv.Dumps(grant, style)), a.ClientID, of), nil
}

func arguments(req *mcp.CallToolRequest) (*jsonv.Object, error) {
	raw := req.Params.Arguments
	if len(raw) == 0 || string(raw) == "null" {
		return jsonv.New(), nil
	}
	v, err := jsonv.Decode(raw)
	if err != nil {
		return nil, err
	}
	o, ok := v.(*jsonv.Object)
	if !ok {
		return nil, errors.New("the arguments are no object")
	}
	return o, nil
}

func (s *Server) handler(g *generated) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, err := arguments(req)
		if err != nil {
			return failed(fmt.Sprintf("Error calling tool %s: %s", pyQuote(g.op.Name), err)), nil
		}
		return s.call(ctx, g, args, accessOf(req), g.op.Name), nil
	}
}

// call runs a generated tool; outer is the tool the client called, which names it in an error.
func (s *Server) call(ctx context.Context, g *generated, args *jsonv.Object, a *signin.Access, outer string) *mcp.CallToolResult {
	r, err := s.run(ctx, g, args, a)
	if err != nil {
		return failed(openapi.Failure(err, outer))
	}
	return toSDK(r)
}

func (s *Server) run(ctx context.Context, g *generated, args *jsonv.Object, a *signin.Access) (*openapi.Result, error) {
	args = args.Copy()
	if g.form != nil {
		return s.runUpload(ctx, g, args, a)
	}
	more := jsonv.New()
	props := g.op.Input.Obj("properties")
	declared := jsonv.New()
	for _, k := range args.Names() {
		if props.Has(k) {
			declared.Set(k, args.Values[k])
		} else {
			more.Set(k, args.Values[k])
		}
	}
	if more.Len() > 0 && !openapi.TakesMore(g.op) {
		names := slices.Clone(more.Keys)
		slices.Sort(names)
		return nil, &openapi.ToolError{Msg: fmt.Sprintf("%s %s takes no %s: the operation has no JSON body for a field its spec does not "+
			"declare.", g.op.Method, g.op.Path, strings.Join(names, ", "))}
	}
	out, err := openapi.Build(g.op, s.base, declared, more)
	if err != nil {
		return nil, err
	}
	return s.answer(ctx, g, out, a)
}

func (s *Server) runUpload(ctx context.Context, g *generated, args *jsonv.Object, a *signin.Access) (*openapi.Result, error) {
	var id any
	if g.byID {
		id = args.Get("upload_id")
		args.Delete("upload_id")
	}
	name, _ := args.Get("filename").(string)
	content, url := args.Get("content_base64"), args.Get("url")
	if unknown := openapi.UnknownUploadArgs(g.op, args); len(unknown) > 0 {
		return nil, &openapi.ToolError{Msg: "This upload takes no " + strings.Join(unknown, ", ") + "."}
	}
	if id != nil {
		if content != nil || url != nil {
			return nil, &openapi.ToolError{Msg: "Give upload_id without content_base64 or url."}
		}
		return s.runUploaded(ctx, g, args, a, jsonv.PyStrOf(id), name)
	}
	file, err := openapi.FileOf(ctx, args, int(s.o.Service.OpenAPI.MaxUploadBytes), s.o.Downloads)
	if err != nil {
		return nil, err
	}
	out, err := openapi.BuildUpload(g.op, g.form, s.base, args, []openapi.File{file})
	if err != nil {
		return nil, err
	}
	return s.answer(ctx, g, out, a)
}

// runUploaded sends the file uploaded under that id; it is used up only when the app took it.
func (s *Server) runUploaded(ctx context.Context, g *generated, args *jsonv.Object, a *signin.Access, id, name string) (*openapi.Result, error) {
	who, err := owner(a)
	if err != nil {
		return nil, err
	}
	taken, err := s.o.Uploads.Take(who, []string{id})
	if err != nil {
		return nil, &openapi.ToolError{Msg: err.Error()}
	}
	used := false
	defer func() { taken.Done(used) }()
	sent := taken.Files[0]
	data, err := os.ReadFile(sent.Path)
	if err != nil {
		return nil, err
	}
	for _, k := range openapi.Inputs {
		args.Delete(k)
	}
	file := uploads.PlainName(name)
	if file == "" {
		file = sent.Filename
	}
	out, err := openapi.BuildUpload(g.op, g.form, s.base, args, []openapi.File{{Name: file, Data: data}})
	if err != nil {
		return nil, err
	}
	r, err := s.answer(ctx, g, out, a)
	used = err == nil && !r.IsError
	return r, err
}

// send makes the request with the person's credential; the app's 401 has it made again where the config allows, and the call
// sent once more.
func (s *Server) send(ctx context.Context, out *openapi.Outgoing, a *signin.Access, inRoute bool) (*openapi.Read, error) {
	grant := signin.Grant{}
	token := ""
	if a != nil {
		grant, token = a.Grant, a.Token
	}
	resp, err := s.sendOnce(ctx, out, grant)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && s.o.Reissue != nil && a != nil && a.ClientID != staticID {
		if fresh := s.o.Reissue(ctx, token, grant); fresh != nil {
			resp.Body.Close()
			if resp, err = s.sendOnce(ctx, out, fresh); err != nil {
				return nil, err
			}
		}
	}
	return openapi.ReadAnswer(resp, s.limit, s.redact, inRoute)
}

// sendOnce makes the request once with that grant's credential.
func (s *Server) sendOnce(ctx context.Context, out *openapi.Outgoing, grant signin.Grant) (*http.Response, error) {
	var body *strings.Reader
	if out.HasBody {
		body = strings.NewReader(string(out.Body))
	}
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, out.Method, out.URL, body)
	} else {
		req, err = http.NewRequestWithContext(ctx, out.Method, out.URL, nil)
	}
	if err != nil {
		return nil, err
	}
	for _, h := range s.fixed {
		req.Header.Set(h[0], h[1])
	}
	for _, k := range out.HeaderOrder {
		req.Header.Set(k, out.Header[k])
	}
	added, err := s.o.HeadersFor(grant)
	if err != nil {
		return nil, err
	}
	for _, h := range added {
		req.Header.Set(h[0], h[1])
	}
	resp, err := s.o.Client.Do(req)
	if err != nil {
		return nil, connectionError(err)
	}
	return resp, nil
}

func (s *Server) answer(ctx context.Context, g *generated, out *openapi.Outgoing, a *signin.Access) (*openapi.Result, error) {
	read, err := s.send(ctx, out, a, false)
	if err != nil {
		return nil, err
	}
	if err := s.app.Refusal(read, out.Method, out.URL); err != nil {
		return nil, err
	}
	return openapi.ToResult(read, g.op.Name)
}

// connError is a request that reached no answer, as httpx words it.
type connError struct {
	msg     string
	timeout bool
}

func (e *connError) Error() string { return e.msg }
func (e *connError) Timeout() bool { return e.timeout }

func connectionError(err error) error {
	var t interface{ Timeout() bool }
	if errors.As(err, &t) && t.Timeout() {
		return &connError{"timed out", true}
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return &connError{"All connection attempts failed", false}
	}
	return &connError{"Server disconnected without sending a response.", false}
}

func decode(data string) []byte {
	b, _ := base64.StdEncoding.DecodeString(data)
	return b
}

func toSDK(r *openapi.Result) *mcp.CallToolResult {
	out := &mcp.CallToolResult{IsError: r.IsError, Content: []mcp.Content{}}
	if r.Structured != nil {
		out.StructuredContent = r.Structured
	}
	for _, c := range r.Content {
		switch c.Type {
		case "image":
			out.Content = append(out.Content, &mcp.ImageContent{Data: decode(c.Data), MIMEType: c.MimeType})
		case "resource":
			out.Content = append(out.Content, &mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: c.URI, MIMEType: c.MimeType,
				Blob: decode(c.Data)}})
		default:
			out.Content = append(out.Content, &mcp.TextContent{Text: c.Text})
		}
	}
	return out
}
