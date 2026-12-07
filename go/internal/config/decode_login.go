package config

import (
	"fmt"
	"strconv"
	"strings"
)

// The login section: the form's exchange and verify requests, OIDC, the app's own OAuth, and email.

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

// take is what an exchange step's answer gives: variable -> take path.
func (d *decoder) take(v any, path []string) Pairs {
	m, good := d.strMap(v, path)
	if !good {
		return m
	}
	for _, t := range m {
		if err := CheckTake(t.Value); err != nil {
			d.valueError(path, err)
			break
		}
	}
	return m
}

func (d *decoder) exchange(v any, path []string) *Exchange {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	e := &Exchange{}
	if v, p, ok := o.required("steps"); ok {
		e.Steps = d.steps(v, p)
	}
	e.Fields = o.optList("fields")
	e.Optional = o.optList("optional")
	e.Error, _ = o.optStr("error", "")
	e.Reason = o.optList("reason")
	o.done()
	return e
}

// steps is the exchange's steps: a list of at least one.
func (d *decoder) steps(v any, path []string) []Step {
	l, good := v.([]any)
	if !good {
		d.fail(path, "Input should be a valid list")
		return nil
	}
	if len(l) == 0 {
		d.fail(path, "List should have at least 1 item after validation, not 0")
		return nil
	}
	var steps []Step
	for i, x := range l {
		if step := d.step(x, at(path, strconv.Itoa(i))); step != nil {
			steps = append(steps, *step)
		}
	}
	return steps
}

func (d *decoder) step(v any, path []string) *Step {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	step := &Step{}
	if v, p, ok := o.required("request"); ok {
		if r := d.request(v, p, "POST"); r != nil {
			step.Request = *r
		}
	}
	if v, p, ok := o.required("take"); ok {
		step.Take = d.take(v, p)
	}
	o.done()
	return step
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
		c.Credential = d.credential(v, p)
	}
	c.Link = o.optBool("link", false)
	o.done()
	return c
}

func (d *decoder) credential(v any, path []string) *Credential {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	cr := &Credential{}
	if v, p, ok := o.required("request"); ok {
		if r := d.request(v, p, "POST"); r != nil {
			cr.Request = *r
		}
	}
	cr.Token = o.reqStr("token")
	cr.Variable, _ = o.optStr("variable", "token")
	cr.Renew = o.optBool("renew", false)
	o.done()
	return cr
}

func (d *decoder) app(v any, path []string) *App {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	a := &App{TokenStyle: "form"}
	a.AuthorizeURL = o.reqStr("authorize_url")
	if v, p, ok := o.required("token"); ok {
		d.appToken(a, v, p)
	}
	a.ClientID = o.reqStr("client_id")
	a.ClientSecret, a.HasSecret = o.optStr("client_secret", "")
	a.Name, _ = o.optStr("name", "the app")
	a.Scopes = o.optList("scopes")
	if v, p, ok := o.required("take"); ok {
		a.Take = d.appTake(v, p)
	}
	a.Groups, _ = o.optStr("groups", "")
	a.AllowedGroups = o.optList("allowed_groups")
	a.AllowedUsers = o.optList("allowed_users")
	a.VerifyTLS = o.optBool("verify_tls", true)
	o.done()
	return a
}

// appToken is the app's token endpoint: its url, and the style of its request.
func (d *decoder) appToken(a *App, v any, path []string) {
	t := d.object(v, path)
	if t == nil {
		return
	}
	a.TokenURL = t.reqStr("url")
	if v, p, ok := t.optional("style"); ok {
		a.TokenStyle = d.literal(v, p, "json", "form")
	}
	t.done()
}

// appTake is what the app's token answer gives: user, and at least one credential, each a variable name.
func (d *decoder) appTake(v any, path []string) Pairs {
	take, good := d.strMap(v, path)
	if !good {
		return take
	}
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
		d.valueError(path, fmt.Errorf("take needs user: who signed in"))
	case len(take) < 2:
		d.valueError(path, fmt.Errorf("take needs the credential besides user, e.g. {token: access_token}"))
	case len(bad) > 0:
		d.valueError(path, fmt.Errorf("take: %s is no variable name", strings.Join(set(setOf(bad...)).sorted(), ", ")))
	}
	return take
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
