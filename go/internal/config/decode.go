package config

import (
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/pages"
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

// the config's parts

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
	var icons bool
	s.Icons, icons = d.icons(o)
	hint := false
	if v, p, ok := o.optional("permission_hint"); ok && v != nil {
		s.PermissionHint, hint = d.str(v, p)
	}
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
	if !o.done() {
		return s
	}
	if s.HasUpstream == (s.OpenAPI != nil) {
		d.valueError(nil, fmt.Errorf("the config needs exactly one of upstream or openapi"))
	} else if s.HasUpstream && (icons || hint) {
		d.valueError(nil, fmt.Errorf("icons and permission_hint need openapi: a proxied server answers for itself"))
	}
	return s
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

func (d *decoder) request(v any, path []string, method string) *HTTPRequest {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	r := &HTTPRequest{Method: method}
	if v, p, ok := o.optional("method"); ok {
		r.Method, _ = d.str(v, p)
	}
	r.URL = o.reqStr("url")
	r.Headers = o.optMap("headers")
	if v, p, ok := o.optional("json", "json_body"); ok && v != nil {
		if m, good := v.(*Map); good {
			r.JSON = m
		} else {
			d.fail(p, "Input should be a valid dictionary")
		}
	}
	o.done()
	return r
}

func (d *decoder) take(v any, path []string) Pairs {
	m, _ := d.strMap(v, path)
	return m
}

func (d *decoder) exchange(v any, path []string) *Exchange {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	e := &Exchange{}
	if v, p, ok := o.required("steps"); ok {
		if l, good := v.([]any); !good {
			d.fail(p, "Input should be a valid list")
		} else if len(l) == 0 {
			d.fail(p, "List should have at least 1 item after validation, not 0")
		} else {
			for i, x := range l {
				sp := at(p, strconv.Itoa(i))
				so := d.object(x, sp)
				if so == nil {
					continue
				}
				step := Step{}
				if v, p, ok := so.required("request"); ok {
					if r := d.request(v, p, "POST"); r != nil {
						step.Request = *r
					}
				}
				if v, p, ok := so.required("take"); ok {
					step.Take = d.take(v, p)
				}
				so.done()
				e.Steps = append(e.Steps, step)
			}
		}
	}
	e.Fields = o.optList("fields")
	e.Optional = o.optList("optional")
	e.Error, _ = o.optStr("error", "")
	e.Reason = o.optList("reason")
	o.done()
	return e
}

func (d *decoder) verify(v any, path []string) *Verify {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	e := &Verify{}
	// checking a key reads (GET /api/me); exchange's POST default would be wrong here
	if v, p, ok := o.required("request"); ok {
		if r := d.request(v, p, "GET"); r != nil {
			e.Request = *r
		}
	}
	e.Fields = o.optList("fields")
	e.Error, _ = o.optStr("error", "")
	e.Reason = o.optList("reason")
	o.done()
	return e
}

func (d *decoder) oidc(v any, path []string) *Oidc {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	c := &Oidc{}
	c.Issuer = o.reqStr("issuer")
	c.ClientID = o.reqStr("client_id")
	c.ClientSecret, c.HasSecret = o.optStr("client_secret", "")
	c.Name, _ = o.optStr("name", "single sign-on")
	c.Scopes = []string{"openid", "profile", scopeEmail}
	if v, p, ok := o.optional("scopes"); ok {
		c.Scopes, _ = d.strList(v, p)
	}
	c.UserClaim, _ = o.optStr("user_claim", "preferred_username")
	c.AllowedGroups = o.optList("allowed_groups")
	c.AllowedUsers = o.optList("allowed_users")
	c.VerifyTLS = o.optBool("verify_tls", true)
	if v, p, ok := o.optional("credential"); ok && v != nil {
		if co := d.object(v, p); co != nil {
			cr := &Credential{}
			if v, p, ok := co.required("request"); ok {
				if r := d.request(v, p, "POST"); r != nil {
					cr.Request = *r
				}
			}
			cr.Token = co.reqStr("token")
			cr.Variable, _ = co.optStr("variable", "token")
			cr.Renew = co.optBool("renew", false)
			co.done()
			c.Credential = cr
		}
	}
	c.Link = o.optBool("link", false)
	o.done()
	return c
}

func (d *decoder) app(v any, path []string) *App {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	a := &App{TokenStyle: "form"}
	a.AuthorizeURL = o.reqStr("authorize_url")
	if v, p, ok := o.required("token"); ok {
		if t := d.object(v, p); t != nil {
			a.TokenURL = t.reqStr("url")
			if v, p, ok := t.optional("style"); ok {
				a.TokenStyle = d.literal(v, p, "json", "form")
			}
			t.done()
		}
	}
	a.ClientID = o.reqStr("client_id")
	a.ClientSecret, a.HasSecret = o.optStr("client_secret", "")
	a.Name, _ = o.optStr("name", "the app")
	a.Scopes = o.optList("scopes")
	if v, p, ok := o.required("take"); ok {
		take, good := d.strMap(v, p)
		if good {
			var bad []string
			has := false
			for _, t := range take {
				has = has || t.Key == "user"
				if !IsIdentifier(t.Key) {
					bad = append(bad, t.Key)
				}
			}
			switch {
			case !has:
				d.valueError(p, fmt.Errorf("take needs user: who signed in"))
			case len(take) < 2:
				d.valueError(p, fmt.Errorf("take needs the credential besides user, e.g. {token: access_token}"))
			case len(bad) > 0:
				d.valueError(p, fmt.Errorf("take: %s is no variable name", strings.Join(set(setOf(bad...)).sorted(), ", ")))
			}
		}
		a.Take = take
	}
	a.Groups, _ = o.optStr("groups", "")
	a.AllowedGroups = o.optList("allowed_groups")
	a.AllowedUsers = o.optList("allowed_users")
	a.VerifyTLS = o.optBool("verify_tls", true)
	o.done()
	return a
}

func (d *decoder) email(v any, path []string) *Email {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	e := &Email{}
	// `${ALLOWED}` is a comma-separated text
	allowed, p, ok := o.optional("allowed")
	if !ok || allowed == nil {
		allowed = ""
	}
	if s, isText := allowed.(string); isText {
		for _, a := range strings.Split(s, ",") {
			if strings.TrimSpace(a) != "" {
				e.Allowed = append(e.Allowed, a)
			}
		}
	} else {
		e.Allowed, _ = d.strList(allowed, p)
	}
	e.Sender = o.reqStr("from", "sender")
	e.Smtp = o.reqStr("smtp")
	e.Link = o.optBool("link", false)
	if !o.done() {
		return e
	}
	if err := CheckMail(e); err != nil {
		d.valueError(path, err)
	}
	return e
}

func (d *decoder) login(v any, path []string) *Login {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	l := &Login{}
	if v, p, ok := o.optional(formUsers); ok {
		// `users: ${USERS}` with an empty variable is YAML null; it's an empty list, not a missing key.
		if v == nil {
			v = ""
		}
		if s, good := d.str(v, p); good {
			l.Users = &s
		}
	}
	if v, p, ok := o.optional(formUpstream); ok && v != nil {
		if m, good := v.(*Map); good {
			l.Upstream = m
		} else {
			d.fail(p, "Input should be a valid dictionary")
		}
	}
	if v, p, ok := o.optional(formExchange); ok && v != nil {
		l.Exchange = d.exchange(v, p)
	}
	if v, p, ok := o.optional(formVerify); ok && v != nil {
		l.Verify = d.verify(v, p)
	}
	if v, p, ok := o.optional(loginOIDC); ok && v != nil {
		l.Oidc = d.oidc(v, p)
	}
	if v, p, ok := o.optional(loginApp); ok && v != nil {
		l.App = d.app(v, p)
	}
	if v, p, ok := o.optional(loginEmail); ok && v != nil {
		l.Email = d.email(v, p)
	}
	if o.done() {
		d.loginShape(l, path)
	}
	return l
}

// loginShape is which sign-ins go together.
func (d *decoder) loginShape(l *Login, path []string) {
	var forms []string
	for _, k := range FormKinds {
		if l.has(k) {
			forms = append(forms, k)
		}
	}
	both := len(forms) == 2 && forms[0] == formExchange && forms[1] == formVerify
	providers := 0
	for _, k := range []string{loginOIDC, loginApp, loginEmail} {
		if l.has(k) {
			providers++
		}
	}
	switch {
	case len(forms) > 1 && !both:
		d.valueError(path, fmt.Errorf("login takes at most one of users, upstream, exchange or verify (plus oidc); only "+
			"verify and exchange go together"))
	case both && (len(l.Verify.Fields) == 0 || len(l.Exchange.Fields) == 0):
		d.valueError(path, fmt.Errorf("verify and exchange share the form: each needs its fields"))
	case len(forms) == 0 && providers == 0:
		d.valueError(path, fmt.Errorf("login needs one of users, upstream, exchange, verify, oidc, app or email"))
	case providers > 1:
		d.valueError(path, fmt.Errorf("login takes one of oidc, app or email, not two"))
	}
}

// specHeaders is openapi.headers: their names, and each one's value or the match that takes the part to use.
func (d *decoder) specHeaders(o *obj) ([]string, []SpecHeader) {
	var names []string
	var headers []SpecHeader
	v, p, ok := o.optional("headers")
	if !ok {
		return names, headers
	}
	m, good := v.(*Map)
	if !good {
		d.fail(p, "Input should be a valid dictionary")
		return names, headers
	}
	for _, k := range m.Keys {
		name := strings.TrimPrefix(k, "\x00")
		names = append(names, name)
		if h, ok := d.specHeader(name, m.Values[k], at(p, k)); ok {
			headers = append(headers, h)
		}
	}
	return names, headers
}

// specHeader is one of openapi.headers: a text, or a value with the match that takes the part to use.
func (d *decoder) specHeader(name string, v any, path []string) (SpecHeader, bool) {
	if text, isText := v.(string); isText {
		return SpecHeader{Name: name, Value: text}, true
	}
	if _, isMap := v.(*Map); !isMap {
		d.fail(at(path, "str"), "Input should be a valid string")
		d.fail(at(path, "SpecHeader"), "Input should be a valid dictionary or instance of SpecHeader")
		return SpecHeader{}, false
	}
	ho := d.object(v, at(path, "SpecHeader"))
	value := ho.reqStr("value")
	match := ho.reqStr("match")
	if ho.done() {
		re, err := regexp.Compile(match)
		if err != nil {
			d.valueError(at(path, "SpecHeader"), fmt.Errorf("match is not a regular expression: %s", err))
		} else if re.NumSubexp() != 1 {
			d.valueError(at(path, "SpecHeader"), fmt.Errorf("match needs exactly one group: the part of the value to use"))
		}
	}
	return SpecHeader{Name: name, Value: value, Match: match, Pattern: true}, true
}

// openapi reads the section of OpenAPI mode as the Python service does.
func (d *decoder) openapi(v any, path []string) *OpenAPI {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	out := &OpenAPI{MaxFileBytes: 10 * 1024 * 1024, MaxUploadBytes: 50 * 1024 * 1024}
	if v, p, ok := o.required("spec"); ok {
		out.Spec = d.specSource(v, p)
	}
	out.APIURL = o.reqStr("api_url")
	out.Name, _ = o.optStr("name", "")
	if v, p, ok := o.optional("toolsets"); ok && v != nil {
		out.Toolsets, _ = d.strList(v, p)
		out.HasToolsets = true
		if out.Toolsets == nil {
			out.Toolsets = []string{}
		}
	}
	out.ToolsetPrefix, _ = o.optStr("toolset_prefix", "")
	out.NeverExposed = o.optList("never_exposed")
	out.Guides = o.optMap("guides")
	for _, overlay := range o.optList("overlays") {
		out.Overlays = append(out.Overlays, d.file(overlay))
	}
	out.HeaderNames, out.Headers = d.specHeaders(o)
	d.positive(o, "max_file_bytes", &out.MaxFileBytes)
	d.positive(o, "max_upload_bytes", &out.MaxUploadBytes)
	out.FetchHosts = d.fetchHosts(o)
	out.FetchPrivate = o.optBool("fetch_private", false)
	out.ReadOnly = o.optList("read_only")
	out.Destructive = o.optList("destructive")
	out.NotDestructive = o.optList("not_destructive")
	out.OpenWorld = o.optList("open_world")
	out.Discovery = o.optBool("discovery", false)
	out.Direct = o.optList("direct")
	if v, p, ok := o.optional("redact"); ok {
		out.Remove, out.Mask = d.redact(v, p)
	}
	if !o.done() {
		return out
	}
	if len(out.Direct) > 0 && !out.Discovery {
		d.valueError(path, fmt.Errorf("openapi.direct needs openapi.discovery: without it every operation is a tool of its own"))
	} else {
		tools := setOf("search_tools", "call_read", "call_write", "call_destructive")
		if clash := setOf(out.Direct...).intersect(tools); len(clash) > 0 {
			d.valueError(path, fmt.Errorf("openapi.direct names %s, which is the name of a discovery tool", strings.Join(clash.sorted(), ", ")))
		}
	}
	return out
}

func (d *decoder) specSource(v any, path []string) SpecSource {
	o := d.object(v, path)
	if o == nil {
		return SpecSource{}
	}
	var s SpecSource
	s.URL, _ = o.optStr("url", "")
	file, _ := o.optStr("file", "")
	s.File = d.file(file)
	versionURL, hasVersion := o.optStr("version_url", "")
	s.VersionURL = versionURL
	s.VersionField, _ = o.optStr("version_field", "version")
	s.VersionHeader, _ = o.optStr("version_header", "")
	template, hasTemplate := o.optStr("template", "")
	s.Template = template
	bundled, _ := o.optStr("bundled", "")
	s.Bundled = d.file(bundled)
	s.Wait = 0
	if v, p, ok := o.optional("wait"); ok {
		s.Wait, _ = d.number(v, p)
	}
	if !o.done() {
		return s
	}
	if !(s.URL != "" || file != "" || (versionURL != "" && template != "") || bundled != "") {
		d.valueError(path, fmt.Errorf("spec needs url, file, version_url with template, or bundled"))
	} else if hasVersion != hasTemplate {
		d.valueError(path, fmt.Errorf("spec.version_url and spec.template go together"))
	}
	return s
}

// positive is the number name into into, if it is given and above 0.
func (d *decoder) positive(o *obj, name string, into *int64) {
	if v, p, ok := o.optional(name); ok {
		if n, good := d.integer(v, p); good && n <= 0 {
			d.fail(p, "Input should be greater than 0")
		} else if good {
			*into = n
		}
	}
}

// fetchHosts is openapi.fetch_hosts: a list, or a text with commas; lower case, without blanks.
func (d *decoder) fetchHosts(o *obj) []string {
	var out []string
	v, p, ok := o.optional("fetch_hosts")
	if !ok {
		return out
	}
	var hosts []string
	if text, isText := v.(string); isText || v == nil {
		hosts = strings.Split(text, ",")
	} else {
		hosts, _ = d.strList(v, p)
	}
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// mask is one of redact.mask: how many characters to show at the first and the last end.
func (d *decoder) mask(name string, v any, path []string) *Mask {
	mo := d.object(v, path)
	if mo == nil {
		return nil
	}
	mask := Mask{Name: name}
	for _, end := range []struct {
		name string
		into *int
	}{{"first", &mask.First}, {"last", &mask.Last}} {
		if v, p, ok := mo.optional(end.name); ok {
			if n, good := d.integer(v, p); good && n < 0 {
				d.fail(p, "Input should be greater than or equal to 0")
			} else if good {
				*end.into = int(n)
			}
		}
	}
	mo.done()
	return &mask
}

func (d *decoder) redact(v any, path []string) (remove []string, masks []Mask) {
	o := d.object(v, path)
	if o == nil {
		return nil, nil
	}
	remove = o.optList("remove")
	var masked []string
	if v, p, ok := o.optional("mask"); ok {
		if m, good := v.(*Map); good {
			for _, k := range m.Keys {
				masked = append(masked, k)
				if mask := d.mask(k, m.Values[k], at(p, k)); mask != nil {
					masks = append(masks, *mask)
				}
			}
		} else {
			d.fail(p, "Input should be a valid dictionary")
		}
	}
	if !o.done() {
		return remove, masks
	}
	if both := setOf(remove...).intersect(setOf(masked...)); len(both) > 0 {
		d.valueError(path, fmt.Errorf("%s is both to remove and to mask", strings.Join(both.sorted(), ", ")))
	}
	return remove, masks
}
