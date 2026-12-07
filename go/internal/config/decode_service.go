package config

import (
	"fmt"
	"path/filepath"
	"strconv"

	"github.com/marceltov/sesamcp/go/internal/pages"
)

// The service's own settings: its name, mode, form, theme and variables.

func (d *decoder) service(v any) *Service {
	o := d.object(v, nil)
	if o == nil {
		return nil
	}
	s := &Service{}
	s.ServiceName = o.reqStr("service_name")
	if v, p, ok := o.optional(keyUpstream); ok && v != nil {
		s.Upstream, s.HasUpstream = d.str(v, p)
		s.HasUpstream = true
	}
	if v, p, ok := o.optional("openapi"); ok && v != nil {
		s.OpenAPI = d.openapi(v, p)
		if s.OpenAPI == nil {
			s.OpenAPI = &OpenAPI{}
		}
	}
	if v, p, ok := o.optional("instructions"); ok && v != nil {
		if t, good := d.str(v, p); good {
			s.Instructions = &t
		}
	}
	s.Fields = d.formFields(o)
	if v, p, ok := o.optional("theme"); ok && v != nil {
		s.Theme = d.theme(v, p)
	}
	if v, p, ok := o.optional("favicon"); ok && v != nil {
		s.Favicon = d.httpURL(v, p)
	}
	shown := d.toolHints(s, o)
	if v, p, ok := o.required("login"); ok {
		if l := d.login(v, p); l != nil {
			s.Login = *l
		}
	}
	s.Messages = o.optMap("messages")
	if v, p, ok := o.optional("revoke"); ok && v != nil {
		s.Revoke = d.request(v, p, "POST")
	}
	s.StaticTokens, _ = o.optStr("static_tokens", "")
	s.Vars = d.vars(o)
	s.UpstreamHeaders = o.optMap("upstream_headers")
	s.Health, _ = o.optStr("health", "")
	if o.done() {
		d.serviceMode(s, shown)
	}
	return s
}

// toolHints is the icons and the permission_hint, and whether the config sets either: what only OpenAPI mode's tools show.
func (d *decoder) toolHints(s *Service, o *obj) bool {
	var icons bool
	s.Icons, icons = d.icons(o)
	hint := false
	if v, p, ok := o.optional("permission_hint"); ok && v != nil {
		s.PermissionHint, hint = d.str(v, p)
	}
	return icons || hint
}

// serviceMode is the service's mode: exactly one of upstream or openapi, and what only openapi has only with it.
func (d *decoder) serviceMode(s *Service, toolsShown bool) {
	if s.HasUpstream == (s.OpenAPI != nil) {
		d.valueError(nil, fmt.Errorf("the config needs exactly one of upstream or openapi"))
	} else if s.HasUpstream && toolsShown {
		d.valueError(nil, fmt.Errorf("icons and permission_hint need openapi: a proxied server answers for itself"))
	}
}

// formFields is the fields of the login form.
func (d *decoder) formFields(o *obj) []FormField {
	var out []FormField
	v, p, ok := o.optional("fields")
	if !ok {
		return out
	}
	l, good := v.([]any)
	if !good {
		d.fail(p, "Input should be a valid list")
		return out
	}
	for i, f := range l {
		if field := d.formField(f, at(p, strconv.Itoa(i))); field != nil {
			out = append(out, *field)
		}
	}
	return out
}

// icons is the icons, and whether the config lists any.
func (d *decoder) icons(o *obj) ([]Icon, bool) {
	var out []Icon
	v, p, ok := o.optional("icons")
	if !ok {
		return out, false
	}
	l, good := v.([]any)
	if !good {
		d.fail(p, "Input should be a valid list")
		return out, false
	}
	for i, x := range l {
		if icon := d.icon(x, at(p, strconv.Itoa(i))); icon != nil {
			out = append(out, *icon)
		}
	}
	return out, len(l) > 0
}

// vars is the variables the config defines, each from one function.
func (d *decoder) vars(o *obj) []Var {
	var out []Var
	v, p, ok := o.optional("vars")
	if !ok {
		return out
	}
	m, good := v.(*Map)
	if !good {
		d.fail(p, "Input should be a valid dictionary")
		return out
	}
	for _, k := range m.Keys {
		defs, good := d.strMap(m.Values[k], at(p, k))
		if !good {
			continue
		}
		va := Var{Name: k}
		if len(defs) == 1 {
			va.Function, va.Template = defs[0].Key, defs[0].Value
		}
		out = append(out, va)
	}
	return out
}

func (d *decoder) icon(v any, path []string) *Icon {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	icon := &Icon{}
	if v, p, ok := o.required("src"); ok {
		icon.Src = d.httpURL(v, p)
	}
	icon.MimeType, _ = o.optStr("mime_type", "")
	if v, p, ok := o.optional("sizes"); ok && v != nil {
		icon.Sizes, _ = d.strList(v, p)
	}
	if !o.done() {
		return nil
	}
	return icon
}

// file is a file the config names, relative to it.
func (d *decoder) file(name string) string {
	if name == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(d.base, name)
}

func (d *decoder) formField(v any, path []string) *FormField {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	f := &FormField{}
	f.Name = o.reqStr("name")
	f.Label = o.reqStr("label")
	f.Type = "text"
	if v, p, ok := o.optional("type"); ok {
		f.Type = d.literal(v, p, "text", "password", fieldTypeEmail)
	}
	f.Required = o.optBool("required", false)
	f.Autocomplete, _ = o.optStr("autocomplete", "")
	f.Hint, _ = o.optStr("hint", "")
	f.Icon, _ = o.optStr("icon", "")
	if v, p, ok := o.optional("link"); ok && v != nil {
		if l := d.object(v, p); l != nil {
			f.LinkText = l.reqStr("text")
			f.LinkURL = l.reqStr("url")
			l.done()
		}
	}
	f.Path = o.optList("path")
	if v, p, ok := o.optional("bullets"); ok && v != nil {
		if b := d.object(v, p); b != nil {
			f.BulletsLabel = b.reqStr("label")
			if v, p, ok := b.required("items"); ok {
				f.Bullets, _ = d.strList(v, p)
			}
			f.HasBullets = b.done()
		}
	}
	f.Inputmode, _ = o.optStr("inputmode", "")
	f.Group, _ = o.optStr("group", "")
	if v, p, ok := o.optional("trim"); ok && v != nil {
		t := d.boolean(v, p)
		f.Trim = &t
	}
	if !o.done() {
		return f
	}
	if err := f.Field.Check(); err != nil {
		d.valueError(path, err)
	}
	return f
}

func (d *decoder) theme(v any, path []string) *pages.Theme {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	t := &pages.Theme{LogoTint: true}
	kvs := func(name string) []pages.KV {
		pairs := o.optMap(name)
		if len(pairs) == 0 {
			return nil
		}
		out := make([]pages.KV, 0, len(pairs))
		for _, p := range pairs {
			out = append(out, pages.KV{Key: p.Key, Value: p.Value})
		}
		return out
	}
	t.Light, t.Dark = kvs("light"), kvs("dark")
	logo, _ := o.optStr("logo", "")
	if v, p, ok := o.optional("logo_ratio"); ok && v != nil {
		t.LogoRatio, _ = d.number(v, p)
	}
	t.LogoTint = o.optBool("logo_tint", true)
	t.LogoName = o.optBool("logo_name", false)
	if !o.done() {
		return t
	}
	if logo != "" {
		if !filepath.IsAbs(logo) {
			logo = filepath.Join(d.base, logo)
		}
		uri, err := readLogo(logo)
		if err != nil {
			d.valueError(path, err)
			return t
		}
		t.Logo = uri
	}
	if err := t.Check(); err != nil {
		d.valueError(path, err)
	}
	return t
}
