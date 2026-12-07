package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/pages"
)

// The checks that need more than one part of the config: what a sign-in has, and where each placeholder is known.

// LoginInputs is what every exchange may use besides the form: the connecting app's name, today, four random hex digits.
var LoginInputs = setOf("client_name", "date", "random")

// CredentialInputs is what the credential request may use.
var CredentialInputs = setOf("access_token", "user")

func known(where string, value any, have set) error {
	names, err := Placeholders(value)
	if err != nil {
		return errorf("%s: %s", where, err)
	}
	var unknown []string
	for n := range names {
		if !have[n] {
			unknown = append(unknown, "{"+n+"}")
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		k := strings.Join(have.sorted(), ", ")
		if k == "" {
			k = "none"
		}
		return errorf("%s uses %s, which is not defined here (known: %s)", where, strings.Join(unknown, ", "), k)
	}
	return nil
}

// check is what the file's shape can't say: how its parts fit together.
func check(s *Service) error {
	for _, c := range []func(*Service) error{checkWays, checkAlone, checkUsers, checkFormParts, checkHeaders, checkPlaceholders,
		checkRequests} {
		if err := c(s); err != nil {
			return err
		}
	}
	return nil
}

// checkWays is login.oidc, login.app and login.email each on its own.
func checkWays(s *Service) error {
	login := &s.Login
	if o := login.Oidc; o != nil {
		if len(o.AllowedGroups) == 0 && len(o.AllowedUsers) == 0 {
			return errorf("login.oidc needs allowed_groups or allowed_users: otherwise everyone with an " +
				"account at the provider would get in")
		}
		if o.Link && login.FormKind() == "" {
			return errorf("login.oidc.link needs a form check (verify, exchange or users): the form is how " +
				"a key is linked once")
		}
		if o.Link && o.Credential != nil {
			return errorf("login.oidc: link and credential exclude each other (the credential comes from " +
				"the provider, or is linked once)")
		}
	}
	if a := login.App; a != nil {
		if len(a.AllowedGroups) == 0 && len(a.AllowedUsers) == 0 {
			return errorf("login.app needs allowed_groups or allowed_users: otherwise everyone with an account " +
				"at the app would get in")
		}
		if len(a.AllowedGroups) > 0 && a.Groups == "" {
			return errorf("login.app.allowed_groups needs groups: where the answer names the person's groups")
		}
	}
	if e := login.Email; e != nil {
		if e.Link && login.FormKind() == "" {
			return errorf("login.email.link needs a form check (verify, exchange or users): the form is how " +
				"a key is linked once")
		}
		if !e.Link && s.fieldNames()[loginEmail] {
			return errorf("with login.email no field may be called email: what somebody typed there would reach " +
				"the app as the address they proved")
		}
	}
	return nil
}

// checkAlone is what a sign-in without a form check may not have, and what a form needs.
func checkAlone(s *Service) error {
	login := &s.Login
	if login.FormKind() == "" {
		way := login.Kind()
		if len(s.Fields) > 0 {
			return errorf("%s", map[string]string{
				loginOIDC:  "fields can't be used with login.oidc alone: the provider asks who you are",
				loginApp:   "fields can't be used with login.app alone: the app asks who you are",
				loginEmail: "fields can't be used with login.email alone: the code says who you are"}[way])
		}
		if s.StaticTokens != "" {
			who := map[string]string{loginOIDC: "someone the provider signed in", loginApp: "someone the app signed in",
				loginEmail: "someone with a code"}[way]
			return errorf("static_tokens can't be used with login.%s alone: only %s may get through", way, who)
		}
	} else if len(s.Fields) == 0 {
		return errorf("fields is empty: the login form needs at least one field")
	}
	return nil
}

// checkUsers is login.users, and the login forms that rule out an OpenAPI upstream.
func checkUsers(s *Service) error {
	login := &s.Login
	if s.OpenAPI != nil && login.FormKind() == formUpstream {
		return errorf("login.upstream checks a login with the upstream MCP server; with openapi use login.verify")
	}
	if login.Kind() == formUsers {
		if s.StaticTokens != "" {
			return errorf("static_tokens can't be used with login.users: the upstream has no login of its " +
				"own, so a raw token would let anyone in")
		}
		users, order, err := ParseUsers(*login.Users)
		if err != nil {
			return err
		}
		if len(users) == 0 {
			return errorf("login.users holds no users")
		}
		for _, name := range order {
			if !strings.HasPrefix(users[name], "$argon2id$") {
				return errorf("login.users: the hash for %s is not argon2id (make one with `sesamcp hash`)", pages.PyRepr(name))
			}
		}
	}
	return nil
}

// checkFormParts is the fields login.verify and login.exchange name: the form's own, and none in both.
func checkFormParts(s *Service) error {
	login := &s.Login
	every := s.fieldNames()
	type part struct {
		way    string
		fields []string
	}
	var parts []part
	if login.Verify != nil {
		parts = append(parts, part{formVerify, login.Verify.Fields})
	}
	if login.Exchange != nil {
		parts = append(parts, part{formExchange, login.Exchange.Fields})
	}
	for _, p := range parts {
		var unknown []string
		for n := range setOf(p.fields...) {
			if !every[n] {
				unknown = append(unknown, n)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return errorf("login.%s.fields names %s, which is no field of the form", p.way, strings.Join(unknown, ", "))
		}
	}
	if len(parts) == 2 {
		if shared := setOf(parts[0].fields...).intersect(setOf(parts[1].fields...)); len(shared) > 0 {
			return errorf("login.verify and login.exchange both use %s: which one the person meant must show in the "+
				"fields they filled", strings.Join(shared.sorted(), ", "))
		}
	}
	return nil
}

// checkHeaders is openapi.headers: none may carry the person's credential.
func checkHeaders(s *Service) error {
	if s.OpenAPI != nil {
		headers := setOf("authorization")
		for _, p := range s.UpstreamHeaders {
			headers[strings.ToLower(p.Key)] = true
		}
		clash := set{}
		for _, h := range s.OpenAPI.HeaderNames {
			if headers[strings.ToLower(h)] {
				clash[strings.ToLower(h)] = true
			}
		}
		if len(clash) > 0 {
			return errorf("openapi.headers sets %s, which carries the person's credential", strings.Join(clash.sorted(), ", "))
		}
	}
	return nil
}

// checkPlaceholders is the placeholders of vars, upstream_headers and revoke: each one known where it is used.
func checkPlaceholders(s *Service) error {
	have := s.GrantNames()
	for _, v := range s.Vars {
		if VarFunctions[v.Function] == nil {
			return errorf(`vars.%s: one of ['base64'] expected, e.g. {base64: "{user}:{token}"}`, v.Name)
		}
		if err := known("vars."+v.Name, v.Template, have); err != nil {
			return err
		}
		have = have.union(setOf(v.Name))
	}
	if err := known("upstream_headers", s.UpstreamHeaders, have); err != nil {
		return err
	}
	if s.Revoke != nil {
		return checkRevoke(s, have)
	}
	return nil
}

// checkRevoke is the placeholders of the revoke request: what only an exchange gave may be used too (a sign-in without it
// is not revoked), and with a verified key, at least one the exchange minted.
func checkRevoke(s *Service, have set) error {
	all := have
	for _, w := range s.FormWays() {
		all = all.union(w)
	}
	if err := known("revoke", s.Revoke.dump(), all); err != nil {
		return err
	}
	if s.Login.Verify == nil {
		return nil
	}
	if len(set(MustPlaceholders(s.Revoke.dump())).intersect(mintedByExchange(s))) == 0 {
		return errorf("revoke would also revoke a key the person pasted: use a variable only " +
			"login.exchange takes, e.g. the new key's id")
	}
	return nil
}

// mintedByExchange is what login.exchange takes that the first way's form didn't already have.
func mintedByExchange(s *Service) set {
	minted := set{}
	if s.Login.Exchange == nil {
		return minted
	}
	first := s.FormWays()[0]
	for k := range s.Login.Exchange.Taken() {
		if !first[k] {
			minted[k] = true
		}
	}
	return minted
}

// checkRequests is the placeholders of the requests the sign-ins make.
func checkRequests(s *Service) error {
	login := &s.Login
	every := s.fieldNames()
	if o := login.Oidc; o != nil && o.Credential != nil {
		if err := known("login.oidc.credential.request", o.Credential.Request.dump(), CredentialInputs); err != nil {
			return err
		}
		if o.Credential.Renew && o.UsesAccessToken() {
			return errorf("login.oidc.credential.renew: the request uses {access_token}, and the provider's access " +
				"token is never kept, so the credential can only be made at the sign-in; renew needs a " +
				"request with only {user}, the environment and literals")
		}
	}
	if e := login.Exchange; e != nil {
		h := every
		if len(e.Fields) > 0 {
			h = setOf(e.Fields...)
		}
		h = h.union(LoginInputs)
		for n, step := range e.Steps {
			if err := known(fmt.Sprintf("login.exchange.steps.%d.request", n), step.Request.dump(), h); err != nil {
				return err
			}
			for _, p := range step.Take {
				h = h.union(setOf(p.Key))
			}
		}
	}
	if v := login.Verify; v != nil {
		h := every
		if len(v.Fields) > 0 {
			h = setOf(v.Fields...)
		}
		if err := known("login.verify.request", v.Request.dump(), h); err != nil {
			return err
		}
	}
	return nil
}
