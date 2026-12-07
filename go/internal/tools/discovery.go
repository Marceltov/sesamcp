package tools

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
	"github.com/marceltov/sesamcp/go/internal/openapi"
	"github.com/marceltov/sesamcp/go/internal/uploads"
)

// Discovery mode (ADR 0008), as tools/discovery.py: for a large spec, the client lists a few tools instead of every operation.
// search_tools names the toolsets and finds tools with their descriptions, annotations and input schemas; call_read, call_write and
// call_destructive call one by name, each only an operation of its kind, so the hints a client asks by are those of the operation it
// reaches. A call runs the generated tool's own call, so headers, credential, files, refusals, uploads and limits are those of a
// direct call. The operations openapi.direct names are also listed as tools of their own.

const (
	search  = "search_tools"
	read    = "call_read"
	write   = "call_write"
	destroy = "call_destructive"
)

const searchText = "Finds this server's tools by words of their names and descriptions, in every toolset or in one. Each comes with its " +
	"description, annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint), input schema, and `call`: the tool that " +
	"calls it (call_read, call_write or call_destructive). Without a query, every tool of the toolset; without a query and a toolset, " +
	"the toolsets with their tools' names."

var what = map[string]string{read: "that only reads", write: "that changes something but destroys nothing",
	destroy: "that destroys or replaces something, or can't be taken back"}

func callText(call string) string {
	return "Calls a tool " + what[call] + ", by its name from search_tools, with the arguments its input schema describes. Other tools " +
		"are refused: search_tools says which call tool each takes."
}

type entry struct {
	g             *generated
	toolset, call string
}

type ownTool struct {
	tool    *mcp.Tool
	handler mcp.ToolHandler
}

type discovery struct {
	tools    []ownTool
	entries  []*entry
	byName   map[string]*entry
	toolsets []string
	s        *Server
}

var wordRe = regexp.MustCompile(`[a-z0-9]+`)

func words(text string) []string { return wordRe.FindAllString(strings.ToLower(text), -1) }

func callOf(t *mcp.Tool) string {
	switch {
	case *t.Annotations.DestructiveHint:
		return destroy
	case t.Annotations.ReadOnlyHint:
		return read
	}
	return write
}

func searchSchema() *jsonv.Object {
	return jsonv.Of("type", "object", "additionalProperties", false, "properties", jsonv.Of(
		"query", jsonv.Of("default", "", "description", "Words of the tool's name or description; empty for every tool.", "type", "string"),
		"toolset", jsonv.Of("anyOf", []any{jsonv.Of("type", "string"), jsonv.Of("type", "null")}, "default", nil,
			"description", "Only tools of this toolset."),
		"limit", jsonv.Of("default", jsonv.Number("10"), "description", "How many tools at most.", "maximum", jsonv.Number("50"),
			"minimum", jsonv.Number("1"), "type", "integer"),
	))
}

func callSchema() *jsonv.Object {
	return jsonv.Of("type", "object", "additionalProperties", false, "properties", jsonv.Of(
		"name", jsonv.Of("description", "The tool's name, from search_tools.", "type", "string"),
		"arguments", jsonv.Of("anyOf", []any{jsonv.Of("additionalProperties", true, "type", "object"), jsonv.Of("type", "null")},
			"default", nil, "description", "The tool's arguments, as its input schema describes."),
	), "required", []any{"name"})
}

func newDiscovery(all []*generated, prefix string, s *Server) (*discovery, error) {
	d := &discovery{byName: map[string]*entry{}, s: s}
	var clash []string
	seen := map[string]bool{}
	for _, g := range all {
		e := &entry{g: g, toolset: openapi.ToolsetOf(g.op.Path, prefix), call: callOf(g.tool)}
		d.entries = append(d.entries, e)
		d.byName[g.op.Name] = e
		if g.listed && slices.Contains([]string{search, read, write, destroy}, g.op.Name) {
			clash = append(clash, g.op.Name)
		}
		if !seen[e.toolset] {
			seen[e.toolset] = true
			d.toolsets = append(d.toolsets, e.toolset)
		}
	}
	if len(clash) > 0 {
		sort.Strings(clash)
		return nil, fmt.Errorf("openapi.direct: the operation %s has the name of a discovery tool", strings.Join(clash, ", "))
	}
	sort.Strings(d.toolsets)
	f := false
	d.tools = append(d.tools, ownTool{&mcp.Tool{Name: search, Title: Title(search), Description: searchText, InputSchema: searchSchema(),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: &f, IdempotentHint: true, OpenWorldHint: &f}}, d.search})
	for _, call := range []string{read, write, destroy} {
		offered, open := false, false
		for _, e := range d.entries {
			if e.call == call {
				offered = true
				open = open || *e.g.tool.Annotations.OpenWorldHint
			}
		}
		if !offered {
			continue
		}
		hints := &mcp.ToolAnnotations{ReadOnlyHint: call == read, DestructiveHint: ptr(call == destroy), IdempotentHint: call == read,
			OpenWorldHint: ptr(open)}
		d.tools = append(d.tools, ownTool{&mcp.Tool{Name: call, Title: Title(call), Description: callText(call), InputSchema: callSchema(),
			Annotations: hints}, d.caller(call)})
	}
	return d, nil
}

// answer is a result as discovery.py's _answer makes it.
func answer(result *jsonv.Object) *mcp.CallToolResult {
	return &mcp.CallToolResult{StructuredContent: result,
		Content: []mcp.Content{&mcp.TextContent{Text: string(jsonv.Dumps(result, jsonv.Style{Spaced: true, ASCII: true}))}}}
}

func (e *entry) found() *jsonv.Object {
	a := e.g.tool.Annotations
	return jsonv.Of("name", e.g.op.Name, "toolset", e.toolset, "description", e.g.tool.Description,
		"annotations", jsonv.Of("readOnlyHint", a.ReadOnlyHint, "destructiveHint", *a.DestructiveHint, "idempotentHint", a.IdempotentHint,
			"openWorldHint", *a.OpenWorldHint),
		"inputSchema", e.g.op.Input, "call", e.call, "direct", e.g.listed)
}

// invalid is a pydantic validation error of a function tool's arguments, as FastMCP shows it.
type invalid struct {
	tool   string
	errors [][2]string // where, what
}

func (v *invalid) add(where, msg string) { v.errors = append(v.errors, [2]string{where, msg}) }

func (v *invalid) result() *mcp.CallToolResult {
	if len(v.errors) == 0 {
		return nil
	}
	head := "1 validation error"
	if len(v.errors) > 1 {
		head = strconv.Itoa(len(v.errors)) + " validation errors"
	}
	lines := []string{head + " for call[" + v.tool + "]"}
	for _, e := range v.errors {
		lines = append(lines, e[0], "  "+e[1])
	}
	return failed(strings.Join(lines, "\n"))
}

func (v *invalid) unexpected(args *jsonv.Object, known ...string) {
	for _, k := range args.Names() {
		if !slices.Contains(known, k) {
			v.add(k, "Unexpected keyword argument")
		}
	}
}

func (v *invalid) text(args *jsonv.Object, name string, nullable bool) (string, bool) {
	x := args.Get(name)
	if t, ok := x.(string); ok {
		return t, true
	}
	if x == nil && nullable {
		return "", false
	}
	v.add(name, "Input should be a valid string")
	return "", false
}

// integer is an argument pydantic takes as a whole number: a number without a fraction, or a text of one.
func integer(x any) (int64, bool) {
	switch t := x.(type) {
	case jsonv.Number:
		f, err := t.Float64()
		if err != nil || f != math.Trunc(f) {
			return 0, false
		}
		return int64(f), true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n, err == nil
	}
	return 0, false
}

func (d *discovery) search(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args, err := arguments(req)
	if err != nil {
		return failed(err.Error()), nil
	}
	v := &invalid{tool: search}
	query, toolset, limit, hasToolset := "", "", int64(10), false
	if args.Has("query") {
		query, _ = v.text(args, "query", false)
	}
	if args.Has("toolset") {
		toolset, hasToolset = v.text(args, "toolset", true)
	}
	if args.Has("limit") {
		limit = v.limit(args.Get("limit"))
	}
	v.unexpected(args, "query", "toolset", "limit")
	if r := v.result(); r != nil {
		return r, nil
	}
	if hasToolset && !slices.Contains(d.toolsets, strings.ToLower(toolset)) {
		return failed(fmt.Sprintf("No toolset %s: there are %s.", pyQuote(toolset), strings.Join(d.toolsets, ", "))), nil
	}
	if len(words(query)) == 0 && !hasToolset {
		return answer(jsonv.Of("toolsets", d.toolsetList())), nil
	}
	found := d.matching(words(query), hasToolset, strings.ToLower(toolset))
	sort.SliceStable(found, func(i, j int) bool {
		if found[i].score != found[j].score {
			return found[i].score > found[j].score
		}
		return found[i].e.g.op.Name < found[j].e.g.op.Name
	})
	tools := []any{}
	for i, f := range found {
		if int64(i) >= limit {
			break
		}
		tools = append(tools, f.e.found())
	}
	more := max(0, int64(len(found))-limit)
	return answer(jsonv.Of("tools", tools, "more", jsonv.Number(strconv.FormatInt(more, 10)))), nil
}

// limit is search's limit, from 1 to 50.
func (v *invalid) limit(value any) int64 {
	n, ok := integer(value)
	switch {
	case !ok:
		v.add("limit", "Input should be a valid integer")
	case n < 1:
		v.add("limit", "Input should be greater than or equal to 1")
	case n > 50:
		v.add("limit", "Input should be less than or equal to 50")
	}
	return n
}

// toolsetList is every toolset with its tools' names, sorted.
func (d *discovery) toolsetList() []any {
	sets := make([]any, 0, len(d.toolsets))
	for _, t := range d.toolsets {
		var names []string
		for _, e := range d.entries {
			if e.toolset == t {
				names = append(names, e.g.op.Name)
			}
		}
		sort.Strings(names)
		list := make([]any, len(names))
		for i, n := range names {
			list[i] = n
		}
		sets = append(sets, jsonv.Of("name", t, "tools", list))
	}
	return sets
}

// scored is a tool search found, with how well it matched.
type scored struct {
	score int
	e     *entry
}

// matching is the tools (of the toolset, if one is given) whose name or description has the words: two points for a word
// in the name, one for a word in the description. With no words, every tool.
func (d *discovery) matching(wanted []string, hasToolset bool, toolset string) []scored {
	var found []scored
	for _, e := range d.entries {
		if hasToolset && e.toolset != toolset {
			continue
		}
		name, text := strings.ToLower(e.g.op.Name), strings.ToLower(e.g.tool.Description)
		score := 0
		for _, w := range wanted {
			if strings.Contains(name, w) {
				score += 2
			}
			if strings.Contains(text, w) {
				score++
			}
		}
		if score > 0 || len(wanted) == 0 {
			found = append(found, scored{score, e})
		}
	}
	return found
}

func (d *discovery) caller(call string) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, err := arguments(req)
		if err != nil {
			return failed(err.Error()), nil
		}
		v := &invalid{tool: call}
		name := ""
		if !args.Has("name") {
			v.add("name", "Missing required argument")
		} else {
			name, _ = v.text(args, "name", false)
		}
		given := jsonv.New()
		switch a := args.Get("arguments").(type) {
		case nil:
		case *jsonv.Object:
			given = a
		default:
			v.add("arguments", "Input should be a valid dictionary")
		}
		v.unexpected(args, "name", "arguments")
		if r := v.result(); r != nil {
			return r, nil
		}
		e := d.byName[name]
		if e == nil {
			return failed(fmt.Sprintf("No tool %s: search_tools finds them.", pyQuote(name))), nil
		}
		if e.call != call {
			return failed(fmt.Sprintf("%s is a tool %s: call it with %s.", name, what[e.call], e.call)), nil
		}
		return d.s.call(ctx, e.g, given, accessOf(req), call), nil
	}
}

// createTool is create_upload, as uploads.py's own.
func createTool() *mcp.Tool {
	f := false
	schema := jsonv.Of("type", "object", "additionalProperties", false, "properties", jsonv.Of(
		"filename", jsonv.Of("description", "The file's name, with its extension.", "type", "string"),
		"size", jsonv.Of("anyOf", []any{jsonv.Of("type", "integer"), jsonv.Of("type", "null")}, "default", nil,
			"description", "The file's size in bytes; the upload then takes exactly that many."),
	), "required", []any{"filename"})
	return &mcp.Tool{Name: createName, Title: Title(createName), Description: uploads.CreateUpload, InputSchema: schema,
		Annotations: &mcp.ToolAnnotations{DestructiveHint: &f, OpenWorldHint: &f}}
}

func (s *Server) createUpload(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args, err := arguments(req)
	if err != nil {
		return failed(err.Error()), nil
	}
	v := &invalid{tool: createName}
	filename := ""
	if !args.Has("filename") {
		v.add("filename", "Missing required argument")
	} else {
		filename, _ = v.text(args, "filename", false)
	}
	size := int64(-1)
	if x := args.Get("size"); x != nil {
		if n, ok := integer(x); ok {
			size = n
			if n < 1 {
				size = 0 // refused as no size
			}
		} else {
			v.add("size", "Input should be a valid integer")
		}
	}
	v.unexpected(args, "filename", "size")
	if r := v.result(); r != nil {
		return r, nil
	}
	who, err := owner(accessOf(req))
	if err != nil {
		return failed(err.Error()), nil
	}
	made, err := s.o.Uploads.Create(who, filename, size)
	if err != nil {
		return failed(err.Error()), nil
	}
	guidance := []any{}
	for _, g := range uploads.Guidance(made) {
		guidance = append(guidance, g)
	}
	result := jsonv.Of("upload_id", made.ID, "upload_url", made.URL, "expires_at", made.ExpiresAt,
		"max_bytes", jsonv.Number(strconv.FormatInt(made.MaxBytes, 10)), "guidance", guidance)
	return answer(result), nil
}
