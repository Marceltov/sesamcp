package openapi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// Spec patches as OpenAPI Overlay 1.0 files (https://spec.openapis.org/overlay/v1.0.0.html), as tools/overlay.py applies
// them: each action's JSONPath `target` selects nodes; `update` merges into them (into a list it appends), `remove`
// deletes them. A target that matches nothing is logged and skipped: the spec of another release of the app may have been
// fixed, or renamed the operation.

// ConfigError is a mistake in the config or the files it names; its text may be shown to whoever connects.
type ConfigError struct{ Msg string }

func (e *ConfigError) Error() string { return e.Msg }

func merge(target, update *jsonv.Object) {
	for _, k := range update.Names() {
		v := update.Values[k]
		old := target.Get(k)
		if vo, ok := v.(*jsonv.Object); ok {
			if oo, ok := old.(*jsonv.Object); ok {
				merge(oo, vo)
				continue
			}
		}
		if vl, ok := v.([]any); ok {
			if ol, ok := old.([]any); ok {
				target.Set(k, append(append([]any{}, ol...), jsonv.Clone(vl).([]any)...))
				continue
			}
		}
		target.Set(k, jsonv.Clone(v))
	}
}

type gone struct{}

// dropGone takes the removed items out of every list.
func dropGone(v any) any {
	switch t := v.(type) {
	case *jsonv.Object:
		for _, k := range t.Names() {
			t.Values[k] = dropGone(t.Values[k])
		}
	case []any:
		out := t[:0:0]
		for _, x := range t {
			if _, ok := x.(gone); !ok {
				out = append(out, dropGone(x))
			}
		}
		return out
	}
	return v
}

// ApplyOverlay is the spec with the overlay's actions applied in order; the input is left as it is.
func ApplyOverlay(input Spec, overlay any, warn func(string)) (Spec, error) {
	o, ok := overlay.(*jsonv.Object)
	if _, isList := o.Get("actions").([]any); !ok || !isList || !o.Has("overlay") || !strings.HasPrefix(jsonv.PyStr(o.Get("overlay")), "1.") {
		return nil, errors.New("not an OpenAPI Overlay 1.x document (overlay, actions)")
	}
	spec := jsonv.Clone(input).(*jsonv.Object)
	for i, raw := range o.List("actions") {
		n := i + 1
		action, _ := raw.(*jsonv.Object)
		target, ok := action.Get("target").(string)
		if !ok {
			return nil, fmt.Errorf("action %d: no target", n)
		}
		steps, err := compilePath(target)
		if err != nil {
			return nil, fmt.Errorf("action %d: %s is not a JSONPath jsonpath-ng understands: %s", n, pyQuote(target), err)
		}
		remove := action.Get("remove") == true
		update := action.Get("update")
		_, updObj := update.(*jsonv.Object)
		_, updList := update.([]any)
		if !remove && !updObj && !updList {
			return nil, fmt.Errorf("action %d (%s): needs remove: true, or an object or list to update with", n, target)
		}
		matches := find(steps, spec)
		if len(matches) == 0 {
			warn(fmt.Sprintf("overlay action %d: %s matches nothing in this spec", n, target))
		}
		if remove {
			removeAll(matches)
			spec = dropGone(spec).(*jsonv.Object)
			continue
		}
		for _, m := range matches {
			if err := updateOne(m, update); err != nil {
				return nil, fmt.Errorf("action %d (%s): %w", n, target, err)
			}
		}
	}
	return spec, nil
}

// Patched is the spec with an overlay file applied.
func Patched(spec Spec, path string, warn func(string)) (Spec, error) {
	name := filepath.Base(path)
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, &ConfigError{fmt.Sprintf("overlay %s: [Errno 2] No such file or directory: %s", name, pyQuote(path))}
	}
	overlay, err := jsonv.DecodeYAML(text)
	if err != nil {
		where := ""
		var y *jsonv.YAMLError
		if errors.As(err, &y) && y.Line > 0 {
			where = ": " + y.Error()
		}
		return nil, &ConfigError{fmt.Sprintf("overlay %s is not valid YAML%s", name, where)}
	}
	out, err := ApplyOverlay(spec, overlay, warn)
	if err != nil {
		return nil, &ConfigError{fmt.Sprintf("overlay %s: %s", name, err)}
	}
	return out, nil
}

// removeAll takes the matches out of their parents, the last first, so a list's indexes stay right.
func removeAll(matches []match) {
	for j := len(matches) - 1; j >= 0; j-- {
		m := matches[j]
		switch p := m.parent.(type) {
		case *jsonv.Object:
			p.Delete(m.key)
		case []any:
			p[m.index] = gone{}
		}
	}
}

var errNotMergeable = errors.New("the target is no object or list to merge this into")

// updateOne merges the update into one match: a list grows by it, an object takes its keys.
func updateOne(m match, update any) error {
	switch v := m.value.(type) {
	case []any:
		add := []any{update}
		if l, ok := update.([]any); ok {
			add = l
		}
		grown := append(append([]any{}, v...), jsonv.Clone(add).([]any)...)
		switch p := m.parent.(type) {
		case *jsonv.Object:
			p.Set(m.key, grown)
		case []any:
			p[m.index] = grown
		case nil:
			return errNotMergeable
		}
	case *jsonv.Object:
		u, ok := update.(*jsonv.Object)
		if !ok {
			return errNotMergeable
		}
		merge(v, u)
	default:
		return errNotMergeable
	}
	return nil
}
