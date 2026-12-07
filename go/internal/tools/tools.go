// Package tools is OpenAPI mode's MCP server (server.py): one tool per selected operation of the app's spec, each call made with
// the signed-in person's own credential and nothing else the client sent. The MCP side is the official Go SDK; what a tool does is
// package openapi.
package tools

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/marceltov/sesamcp/go/internal/config"
	"github.com/marceltov/sesamcp/go/internal/openapi"
	"github.com/marceltov/sesamcp/go/internal/signin"
	"github.com/marceltov/sesamcp/go/internal/uploads"
)

const (
	cursorNote = "Paginated: pass the result's `nextCursor` as `cursor` for the next page; null means there is no more."
	deleteNote = "Deletes permanently; this cannot be undone."
	keyOnly    = "Uploads by URL need a sign-in. With the app's own key, send the file to POST /upload/<tool> with that key."
	createName = "create_upload"
	staticID   = "static"
)

// Options are what the server is made of.
type Options struct {
	Service    *config.Service
	Toolsets   string // MCP_TOOLSETS
	Version    string
	Log        func(string)
	Uploads    *uploads.Uploads // nil: no upload URLs
	HeadersFor func(signin.Grant) ([][2]string, error)
	Reissue    func(ctx context.Context, token string, refused signin.Grant) signin.Grant // nil: none
	Client     *http.Client                                                               // to the app
	Specs      *openapi.Fetcher
	Downloads  *openapi.Downloader // nil: no url for a file
}

// Server is the MCP server of the tools, and the route for uploads.
type Server struct {
	MCP     *mcp.Server
	Uploads map[string]*generated // by tool name: the operations POST /upload/<tool> takes
	o       *Options
	app     *openapi.App
	base    string
	fixed   [][2]string
	redact  *openapi.Redaction
	limit   int
	urls    bool
}

// Bind gives the server the credential of a grant, and the provider that makes it again where the config allows.
func (s *Server) Bind(headersFor func(signin.Grant) ([][2]string, error), p *signin.Provider) {
	s.o.HeadersFor = headersFor
	if p.CanReissue() {
		s.o.Reissue = p.Reissue
	}
}

// Files is the uploads create_upload makes, nil when it isn't there.
func (s *Server) Files() *uploads.Uploads {
	if !s.urls {
		return nil
	}
	return s.o.Uploads
}

type generated struct {
	op     *openapi.Operation
	tool   *mcp.Tool
	form   *openapi.Form // an upload tool's
	byID   bool          // it takes create_upload's upload_id
	listed bool
}

// The config names operations as the spec does; the tool's name is made from that.
func lists(names []string, op *openapi.Operation) bool {
	return slices.Contains(names, op.Name) || (op.HasID && slices.Contains(names, op.ID))
}

func named(texts config.Pairs, op *openapi.Operation) (string, bool) {
	if op.HasID {
		if t, ok := texts.Get(op.ID); ok {
			return t, true
		}
	}
	return texts.Get(op.Name)
}

// description is the endpoint, then a guide where there is one, else the spec's text; a DELETE says it is final.
func description(op *openapi.Operation, o *config.OpenAPI) string {
	parts := []string{op.Method + " " + op.Path}
	if guide, ok := named(o.Guides, op); ok {
		parts = append(parts, strings.TrimSpace(guide))
	} else {
		if t := strings.TrimSpace(op.Text); t != "" {
			parts = append(parts, t)
		}
		for _, p := range op.Places {
			if p.In != openapi.InBody && p.Name == "cursor" {
				parts = append(parts, cursorNote)
				break
			}
		}
	}
	if op.Method == http.MethodDelete && !lists(o.NotDestructive, op) && !strings.Contains(strings.ToLower(parts[len(parts)-1]), "cannot be undone") {
		parts = append(parts, deleteNote)
	}
	return strings.Join(parts, "\n\n")
}

func ptr(b bool) *bool { return &b }

// annotations: GET reads. DELETE is destructive and idempotent, and so is PUT (it replaces). PATCH is an idempotent edit. POST
// creates. The config's sets name the operations the method gets wrong, and the ones that reach beyond the app.
func annotations(op *openapi.Operation, o *config.OpenAPI) *mcp.ToolAnnotations {
	m := op.Method
	reads := m == "GET" || lists(o.ReadOnly, op)
	replaces := (m == "DELETE" || m == "PUT") && !lists(o.NotDestructive, op)
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    reads,
		DestructiveHint: ptr(!reads && (lists(o.Destructive, op) || replaces)),
		IdempotentHint:  reads || m == "DELETE" || m == "PUT" || m == "PATCH",
		OpenWorldHint:   ptr(lists(o.OpenWorld, op)),
	}
}

// Title is a tool's title as FastMCP makes it of its name: words split at _ and -, as Python's str.title().
func Title(name string) string {
	var b strings.Builder
	cased := false
	for _, r := range strings.NewReplacer("_", " ", "-", " ").Replace(name) {
		isCased := unicode.IsUpper(r) || unicode.IsLower(r) || unicode.IsTitle(r)
		switch {
		case isCased && cased:
			b.WriteRune(unicode.ToLower(r))
		case isCased:
			b.WriteRune(unicode.ToTitle(r))
		default:
			b.WriteRune(r)
		}
		cased = isCased
	}
	return b.String()
}

func (s *Server) generate(spec openapi.Spec, toolsets map[string]bool, withID bool) ([]*generated, error) {
	o := s.o.Service.OpenAPI
	name := openapi.Namer()
	var out []*generated
	for _, sel := range openapi.Select(spec, toolsets, o.NeverExposed, o.ToolsetPrefix) {
		op, err := openapi.NewOperation(spec, name(sel.Method, sel.Path, sel.Op), sel.Method, sel.Path, sel.Op, sel.Item)
		if err != nil {
			return nil, err
		}
		g := &generated{op: op}
		if form := openapi.FormOf(op); form != nil {
			up, ownID, inTheWay := openapi.UploadTool(op, form, s.o.Downloads != nil, withID && s.o.Uploads != nil)
			if inTheWay != nil {
				s.o.Log(fmt.Sprintf("%s has its own %s: it does not become an upload tool", op.Name, strings.Join(inTheWay, ", ")))
			} else {
				g.op, g.form, g.byID = up, form, withID && s.o.Uploads != nil && !ownID
			}
		}
		if g.form == nil && openapi.TakesMore(g.op) {
			input := g.op.Input.Copy()
			input.Set("additionalProperties", true)
			copied := *g.op
			copied.Input = input
			g.op = &copied
		}
		g.tool = &mcp.Tool{Name: g.op.Name, Title: Title(g.op.Name), Description: description(g.op, o), InputSchema: g.op.Input,
			Annotations: annotations(g.op, o)}
		out = append(out, g)
	}
	return out, nil
}

// New loads the spec and makes the tools. Its error is why there is nothing to serve; ErrorServer says it.
func New(opts *Options) (*Server, error) {
	svc := opts.Service
	o := svc.OpenAPI
	s := &Server{o: opts, limit: int(o.MaxFileBytes)}
	spec, err := s.loadSpec()
	if err != nil {
		return nil, err
	}
	s.redact = redaction(o)
	s.base = strings.TrimRight(o.APIURL, "/")
	s.app = &openapi.App{Service: svc.ServiceName, Prefix: pathPrefix(s.base), Hint: svc.PermissionHint}

	toolsets := openapi.ResolveToolsets(o.Toolsets, opts.Toolsets)
	all, err := s.generate(spec, toolsets, true)
	if err != nil {
		return nil, err
	}
	// create_upload is this server's own, unless the app has an operation of that name; it is only there when something takes its
	// upload_id.
	urls := slices.ContainsFunc(all, func(g *generated) bool { return g.byID })
	if urls && slices.ContainsFunc(all, func(g *generated) bool { return g.op.Name == createName }) {
		opts.Log(createName + " is an operation of the app: uploads have no URL of their own")
		if all, err = s.generate(spec, toolsets, false); err != nil {
			return nil, err
		}
		urls = false
	}
	for _, g := range all {
		g.listed = !o.Discovery || lists(o.Direct, g.op)
	}
	s.MCP = newMCP(opts)
	s.urls = urls
	if err := s.register(all); err != nil {
		return nil, err
	}
	s.Uploads = map[string]*generated{}
	for _, g := range all {
		if g.form != nil {
			s.Uploads[g.op.Name] = g
		}
	}
	opts.Log(fmt.Sprintf("%d tools", len(all)))
	return s, nil
}

// loadSpec is the spec, with its overlays and without the headers this server sends itself; s.fixed takes the fixed
// headers' values.
func (s *Server) loadSpec() (openapi.Spec, error) {
	opts := s.o
	svc := opts.Service
	o := svc.OpenAPI
	src := openapi.Source{URL: o.Spec.URL, File: o.Spec.File, VersionURL: o.Spec.VersionURL, VersionField: o.Spec.VersionField,
		VersionHeader: o.Spec.VersionHeader, Template: o.Spec.Template, Bundled: o.Spec.Bundled, Wait: o.Spec.Wait}
	spec, origin, err := opts.Specs.Resolve(src, opts.Log)
	if err != nil {
		return nil, err
	}
	for _, path := range o.Overlays {
		if spec, err = openapi.Patched(spec, path, opts.Log); err != nil {
			return nil, err
		}
	}
	for _, h := range o.Headers {
		value := h.Value
		pattern := ""
		if h.Pattern {
			pattern = h.Match
		}
		if value, err = openapi.SpecValue(value, pattern, spec); err != nil {
			return nil, err
		}
		s.fixed = append(s.fixed, [2]string{h.Name, value})
	}
	ours := o.Spec.File != ""
	sets := [][2]any{{"read_only", o.ReadOnly}, {"destructive", o.Destructive}, {"not_destructive", o.NotDestructive},
		{"open_world", o.OpenWorld}, {"direct", o.Direct}}
	if err := openapi.CheckNames(spec, sets, ours, opts.Log); err != nil {
		return nil, err
	}
	var guides []string
	for _, g := range o.Guides {
		guides = append(guides, g.Key)
	}
	if err := openapi.CheckGuides(spec, guides, ours, opts.Log); err != nil {
		return nil, err
	}
	sent := []string{"Authorization"}
	for _, h := range svc.UpstreamHeaders {
		sent = append(sent, h.Key)
	}
	for _, h := range s.fixed {
		sent = append(sent, h[0])
	}
	spec = openapi.WithoutHeaders(spec, sent)
	opts.Log("OpenAPI spec: " + origin)
	return spec, nil
}

// redaction is what the config removes from and masks in the app's answers; nil for nothing.
func redaction(o *config.OpenAPI) *openapi.Redaction {
	if len(o.Remove) == 0 && len(o.Mask) == 0 {
		return nil
	}
	r := &openapi.Redaction{Remove: map[string]bool{}, Mask: map[string][2]int{}}
	for _, k := range o.Remove {
		r.Remove[k] = true
	}
	for _, m := range o.Mask {
		r.Mask[m.Name] = [2]int{m.First, m.Last}
	}
	return r
}

// pathPrefix is the path of the API's URL, without a trailing slash.
func pathPrefix(base string) string {
	i := strings.Index(base, "://")
	if i < 0 {
		return ""
	}
	j := strings.Index(base[i+3:], "/")
	if j < 0 {
		return ""
	}
	return strings.TrimRight(base[i+3+j:], "/")
}

// newMCP is the MCP server, named after the service, with its icons and instructions.
func newMCP(opts *Options) *mcp.Server {
	svc := opts.Service
	o := svc.OpenAPI
	name := o.Name
	if name == "" {
		name = svc.ServiceName + " MCP"
	}
	impl := &mcp.Implementation{Name: name, Version: opts.Version}
	for _, i := range svc.Icons {
		impl.Icons = append(impl.Icons, mcp.Icon{Source: i.Src, MIMEType: i.MimeType, Sizes: i.Sizes})
	}
	options := &mcp.ServerOptions{}
	if svc.Instructions != nil {
		options.Instructions = *svc.Instructions
	}
	return mcp.NewServer(impl, options)
}

// register adds the tools: create_upload, the discovery tools and the listed operations, in that order.
func (s *Server) register(all []*generated) error {
	o := s.o.Service.OpenAPI
	known := map[string]bool{}
	order := map[string]int{}
	add := func(t *mcp.Tool, h mcp.ToolHandler) {
		s.MCP.AddTool(t, h)
		known[t.Name] = true
		order[t.Name] = len(order)
	}
	if s.urls {
		add(createTool(), s.createUpload)
	}
	if o.Discovery {
		d, err := newDiscovery(all, o.ToolsetPrefix, s)
		if err != nil {
			return err
		}
		for _, t := range d.tools {
			add(t.tool, t.handler)
		}
	}
	for _, g := range all {
		if g.listed {
			add(g.tool, s.handler(g))
		}
	}
	// An unknown tool is a tool's error, as FastMCP says it, not a JSON-RPC error; the tools are listed in the order of the spec,
	// as FastMCP lists them, not sorted by name.
	s.MCP.AddReceivingMiddleware(asFastMCP(known, order))
	return nil
}

// asFastMCP has the tools answer as FastMCP's do: an unknown tool is a tool's error, and the list is in the given order.
func asFastMCP(known map[string]bool, order map[string]int) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if call, ok := req.(*mcp.CallToolRequest); ok && method == "tools/call" && !known[call.Params.Name] {
				return failed(fmt.Sprintf("Unknown tool: %s", pyQuote(call.Params.Name))), nil
			}
			result, err := next(ctx, method, req)
			if list, ok := result.(*mcp.ListToolsResult); ok && err == nil {
				sortTools(list.Tools, order)
			}
			return result, err
		}
	}
}

// sortTools sorts the tools in that order.
func sortTools(tools []*mcp.Tool, order map[string]int) {
	slices.SortStableFunc(tools, func(a, b *mcp.Tool) int { return order[a.Name] - order[b.Name] })
}

func pyQuote(s string) string {
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", `\'`) + "'"
}
