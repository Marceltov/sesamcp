package openapi

import (
	"errors"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// References into the schema itself, inlined for the clients that follow none.

const (
	maxNodes = 100_000
	maxDepth = 128
	maxText  = 5_000_000
)

var errCannotInline = errors.New("cannot inline")

// inlined is the schema with every reference replaced by what it names; some clients follow none. nil where that never
// ends, or gets too big.
func inlined(root *jsonv.Object) *jsonv.Object {
	defs := root.Obj("$defs")
	if defs == nil {
		defs = jsonv.New()
	}
	in := &inliner{defs: defs}
	out, err := in.walk(root, nil, 0, true)
	if err != nil {
		return nil
	}
	if len(jsonv.Marshal(out)) > maxText {
		return nil
	}
	return out.(*jsonv.Object)
}

// inliner puts each $ref's definition in its place, and gives up on a loop or on a schema too big.
type inliner struct {
	defs  *jsonv.Object
	nodes int
}

func (in *inliner) walk(node any, open []string, depth int, top bool) (any, error) {
	in.nodes++
	if in.nodes > maxNodes || depth > maxDepth {
		return nil, errCannotInline
	}
	switch t := node.(type) {
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			v, err := in.walk(x, open, depth+1, false)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case *jsonv.Object:
		if ref := refTo(t.Get("$ref")); ref != "" {
			return in.ref(t, ref, open, depth)
		}
		out := jsonv.New()
		for _, k := range t.Names() {
			if top && k == "$defs" {
				continue
			}
			v, err := in.walk(t.Values[k], open, depth+1, false)
			if err != nil {
				return nil, err
			}
			out.Set(k, v)
		}
		return out, nil
	}
	return node, nil
}

// ref is the definition t refers to, with what stands beside the $ref in t over it.
func (in *inliner) ref(t *jsonv.Object, ref string, open []string, depth int) (any, error) {
	target, found := at(in.defs, ref)
	for _, o := range open {
		if o == ref {
			found = false
		}
	}
	if !found {
		return nil, errCannotInline
	}
	base, err := in.walk(target, append(append([]string{}, open...), ref), depth+1, false)
	if err != nil {
		return nil, err
	}
	beside, err := in.walk(t.Without("$ref"), open, depth+1, false)
	if err != nil {
		return nil, err
	}
	if bo, ok := base.(*jsonv.Object); ok {
		merged := bo.Copy()
		bs := beside.(*jsonv.Object)
		for _, k := range bs.Names() {
			merged.Set(k, bs.Values[k])
		}
		return merged, nil
	}
	return base, nil
}

// reached is the definitions these schemas reach, directly or through each other.
func reached(from any, defs *jsonv.Object) *jsonv.Object {
	names := map[string]bool{}
	var look func(node any)
	look = func(node any) {
		switch t := node.(type) {
		case []any:
			for _, x := range t {
				look(x)
			}
		case *jsonv.Object:
			name, _, _ := strings.Cut(refTo(t.Get("$ref")), "/")
			key := unescape(name)
			if name != "" && !names[key] && defs.Has(key) {
				names[key] = true
				look(defs.Get(key))
			}
			for _, k := range t.Names() {
				look(t.Values[k])
			}
		}
	}
	look(from)
	out := jsonv.New()
	for _, k := range defs.Names() {
		if names[k] {
			out.Set(k, defs.Values[k])
		}
	}
	return out
}
