package config

import (
	"math"
	"strconv"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/urls"
)

// The file's shape, checked the way the Python service's pydantic models check it: unknown keys are refused, every
// problem is named by its place ("login.verify.fields"), and the model's own checks run once its fields are sound.

type decoder struct {
	errs []string
	base string // the config file's folder: files it names are relative to it
}

func loc(path []string) string {
	if len(path) == 0 {
		return "file"
	}
	return strings.Join(path, ".")
}

func (d *decoder) fail(path []string, msg string) { d.errs = append(d.errs, loc(path)+": "+msg) }

func (d *decoder) valueError(path []string, err error) {
	d.fail(path, "Value error, "+err.Error())
}

func at(path []string, more ...string) []string {
	return append(append([]string{}, path...), more...)
}

// obj is a mapping being read; what it holds that no field reads is refused at done.
type obj struct {
	d     *decoder
	m     *Map
	path  []string
	read  map[string]bool
	count int // errors before it
}

func (d *decoder) object(v any, path []string) *obj {
	m, ok := v.(*Map)
	if !ok {
		d.fail(path, "Input should be a valid dictionary")
		return nil
	}
	return &obj{d: d, m: m, path: path, read: map[string]bool{}, count: len(d.errs)}
}

// get is a key's value, under its name or its alias.
func (o *obj) get(names ...string) (any, string, bool) {
	for _, n := range names {
		o.read[n] = true
	}
	for _, n := range names {
		if v, ok := o.m.Values[n]; ok {
			return v, n, true
		}
	}
	return nil, names[0], false
}

func (o *obj) done() bool {
	for _, k := range o.m.Keys {
		if !o.read[k] {
			name := k
			if strings.HasPrefix(k, "\x00") {
				name = k[1:]
			}
			o.d.fail(at(o.path, name), "Extra inputs are not permitted")
		}
	}
	return len(o.d.errs) == o.count
}

func (o *obj) required(name string, aliases ...string) (any, []string, bool) {
	v, key, ok := o.get(append([]string{name}, aliases...)...)
	if !ok {
		o.d.fail(at(o.path, name), "Field required")
	}
	return v, at(o.path, key), ok
}

func (o *obj) optional(names ...string) (any, []string, bool) {
	v, key, ok := o.get(names...)
	return v, at(o.path, key), ok
}

func (d *decoder) str(v any, path []string) (string, bool) {
	s, ok := v.(string)
	if !ok {
		d.fail(path, "Input should be a valid string")
	}
	return s, ok
}

func (o *obj) reqStr(name string, aliases ...string) string {
	v, p, ok := o.required(name, aliases...)
	if !ok {
		return ""
	}
	s, _ := o.d.str(v, p)
	return s
}

// optStr is an optional text: "" and false when absent or null.
func (o *obj) optStr(name string, def string) (string, bool) {
	v, p, ok := o.optional(name)
	if !ok {
		return def, def != ""
	}
	if v == nil {
		return "", false
	}
	s, good := o.d.str(v, p)
	return s, good
}

func (d *decoder) boolean(v any, path []string) bool {
	switch t := v.(type) {
	case bool:
		return t
	case int64:
		if t == 0 || t == 1 {
			return t == 1
		}
	case float64:
		if t == 0 || t == 1 {
			return t == 1
		}
	case string:
		switch strings.ToLower(t) {
		case "0", "off", "f", "false", "n", "no":
			return false
		case "1", "on", "t", "true", "y", "yes":
			return true
		}
	}
	d.fail(path, "Input should be a valid boolean")
	return false
}

func (o *obj) optBool(name string, def bool) bool {
	v, p, ok := o.optional(name)
	if !ok {
		return def
	}
	return o.d.boolean(v, p)
}

func (d *decoder) number(v any, path []string) (float64, bool) {
	switch t := v.(type) {
	case int64:
		return float64(t), true
	case float64:
		if !math.IsNaN(t) {
			return t, true
		}
		return t, true
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
			return f, true
		}
		d.fail(path, "Input should be a valid number, unable to parse string as a number")
		return 0, false
	}
	d.fail(path, "Input should be a valid number")
	return 0, false
}

func (d *decoder) integer(v any, path []string) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case float64:
		if t == math.Trunc(t) {
			return int64(t), true
		}
		d.fail(path, "Input should be a valid integer, got a number with a fractional part")
		return 0, false
	case string:
		if n, ok := pyInt(strings.TrimSpace(t)); ok {
			return int64(n), true
		}
		d.fail(path, "Input should be a valid integer, unable to parse string as an integer")
		return 0, false
	}
	d.fail(path, "Input should be a valid integer")
	return 0, false
}

func (d *decoder) strList(v any, path []string) ([]string, bool) {
	l, ok := v.([]any)
	if !ok {
		d.fail(path, "Input should be a valid list")
		return nil, false
	}
	out := make([]string, 0, len(l))
	good := true
	for i, x := range l {
		s, ok := d.str(x, at(path, strconv.Itoa(i)))
		good = good && ok
		out = append(out, s)
	}
	return out, good
}

func (o *obj) optList(name string) []string {
	v, p, ok := o.optional(name)
	if !ok {
		return nil
	}
	l, _ := o.d.strList(v, p)
	return l
}

func (d *decoder) strMap(v any, path []string) (Pairs, bool) {
	m, ok := v.(*Map)
	if !ok {
		d.fail(path, "Input should be a valid dictionary")
		return nil, false
	}
	out := Pairs{}
	good := true
	for _, k := range m.Keys {
		if strings.HasPrefix(k, "\x00") {
			d.fail(at(path, k[1:], "[key]"), "Input should be a valid string")
			good = false
			continue
		}
		s, ok := d.str(m.Values[k], at(path, k))
		good = good && ok
		out = append(out, Pair{k, s})
	}
	return out, good
}

func (o *obj) optMap(name string) Pairs {
	v, p, ok := o.optional(name)
	if !ok {
		return nil
	}
	m, _ := o.d.strMap(v, p)
	return m
}

func (d *decoder) literal(v any, path []string, choices ...string) string {
	s, ok := v.(string)
	if ok {
		for _, c := range choices {
			if s == c {
				return s
			}
		}
	}
	quoted := make([]string, len(choices))
	for i, c := range choices {
		quoted[i] = "'" + c + "'"
	}
	list := quoted[0]
	if len(quoted) > 1 {
		list = strings.Join(quoted[:len(quoted)-1], ", ") + " or " + quoted[len(quoted)-1]
	}
	d.fail(path, "Input should be "+list)
	return ""
}

func (d *decoder) httpURL(v any, path []string) string {
	s, ok := d.str(v, path)
	if !ok {
		return ""
	}
	u, good := urls.HTTPURL(s)
	if !good {
		d.fail(path, "Input should be a valid URL")
	}
	return u
}
