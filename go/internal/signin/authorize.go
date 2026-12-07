package signin

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/urls"
)

// -- /authorize ------------------------------------------------------------------------------------

// lastValues is a form or a query, each name with its last value, as Starlette's multi-dicts give it.
type lastValues map[string]string

func lastOf(v url.Values) lastValues {
	out := lastValues{}
	for k, vs := range v {
		if len(vs) > 0 {
			out[k] = vs[len(vs)-1]
		}
	}
	return out
}

func (v lastValues) get(k string) (string, bool) {
	s, ok := v[k]
	return s, ok
}

// redirectWith is the SDK's construct_redirect_uri: the redirect URI with more query parameters.
func redirectWith(base string, params ...[2]string) string {
	u, _ := urls.Parse(base)
	pairs := append(queryPairs(u.Query), params...)
	out := ""
	if u.Scheme != "" {
		out = u.Scheme + ":"
	}
	if u.Netloc != "" || u.Scheme == "http" || u.Scheme == "https" {
		out += "//" + u.Netloc
	}
	out += u.Path
	if q := query(pairs...); q != "" {
		out += "?" + q
	}
	if u.Fragment != "" {
		out += "#" + u.Fragment
	}
	return out
}

// queryPairs is a query's non-empty values, each name's together where it first comes, as parse_qsl and urlencode keep them.
func queryPairs(q string) [][2]string {
	var pairs [][2]string
	if q == "" {
		return pairs
	}
	parsed, _ := url.ParseQuery(q)
	for _, part := range strings.Split(q, "&") {
		k, _, _ := strings.Cut(part, "=")
		key, _ := url.QueryUnescape(k)
		for _, v := range parsed[key] {
			if v != "" {
				pairs = append(pairs, [2]string{key, v})
			}
		}
		delete(parsed, key)
	}
	return pairs
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	params, ok := authorizeParams(w, r)
	if !ok {
		return
	}
	a := &authorizeAnswer{p: p, w: w, params: params}
	a.state, a.hasState = params.get(paramState)
	req, errs, unsupported := readAuthorizeRequest(params)
	if len(errs) > 0 {
		code := "invalid_request"
		if unsupported {
			code = "unsupported_response_type"
		}
		a.answer(code, strings.Join(errs, "\n"), true)
		return
	}
	client := p.client(req.clientID)
	a.client = client
	if client == nil {
		a.answer("invalid_request", fmt.Sprintf("Client ID '%s' not found", req.clientID), false)
		return
	}
	to, problem := validRedirect(client, req.redirectURI)
	if problem != "" {
		a.answer("invalid_request", problem, true)
		return
	}
	a.redirect = to
	var scopes []string
	if s, ok := params.get("scope"); ok {
		if bad := unregisteredScope(client, s); bad != "" {
			a.answer("invalid_scope", "Client was not registered with scope "+bad, true)
			return
		}
		scopes = strings.Split(s, " ")
	}
	pendingID := tokenURLSafe(32)
	pend := pending{ClientID: client.ClientID, Params: a.pendingParams(req, scopes)}
	if err := p.Store.Put("pending", pendingID, pend, pendingTTL); err != nil {
		a.answer("server_error", "An unexpected error occurred", true)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	Redirect(w, p.base+"/login?id="+pendingID, 302)
}

// pendingParams is what the sign-in keeps of the authorization request until it is done.
func (a *authorizeAnswer) pendingParams(req authorizeRequest, scopes []string) Params {
	var st, resource *string
	if a.hasState {
		st = &a.state
	}
	if res, ok := a.params.get("resource"); ok {
		resource = &res
	}
	return Params{State: st, Scopes: scopes, CodeChallenge: req.challenge, RedirectURI: a.redirect,
		Explicit: req.redirectURI != nil, Resource: resource}
}

// authorizeParams is /authorize's parameters: the query of a GET, the form of a POST.
func authorizeParams(w http.ResponseWriter, r *http.Request) (lastValues, bool) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return lastOf(r.URL.Query()), true
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		_ = r.ParseForm()
		return lastOf(r.PostForm), true
	}
	Empty(w, http.StatusMethodNotAllowed)
	return nil, false
}

// authorizeRequest is what AuthorizationRequest's checks let through.
type authorizeRequest struct {
	clientID    string
	redirectURI *string
	challenge   string
}

// readAuthorizeRequest is AuthorizationRequest's checks, in its field order; unsupported is a response type other than code.
func readAuthorizeRequest(params lastValues) (req authorizeRequest, errs []string, unsupported bool) {
	clientID, ok := params.get(paramClientID)
	if !ok {
		fieldErr(&errs, paramClientID, "Field required")
	}
	req.clientID = clientID
	if raw, ok := params.get(paramRedirectURI); ok {
		if n, good := urls.AnyURL(raw); good {
			req.redirectURI = &n
		} else {
			fieldErr(&errs, paramRedirectURI, "Input should be a valid URL")
		}
	}
	if rt, ok := params.get("response_type"); !ok {
		fieldErr(&errs, "response_type", "Field required")
	} else if rt != paramCode {
		fieldErr(&errs, "response_type", "Input should be 'code'")
		unsupported = true
	}
	challenge, ok := params.get("code_challenge")
	if !ok {
		fieldErr(&errs, "code_challenge", "Field required")
	}
	req.challenge = challenge
	if m, ok := params.get("code_challenge_method"); ok && m != pkceS256 {
		fieldErr(&errs, "code_challenge_method", "Input should be 'S256'")
	}
	return req, errs, unsupported
}

// unregisteredScope is the first of the scopes asked for the client wasn't registered with, if any.
func unregisteredScope(client *ClientInfo, asked string) string {
	allowed := []string{}
	if client.Scope != nil {
		allowed = strings.Split(*client.Scope, " ")
	}
	for _, sc := range strings.Split(asked, " ") {
		if !contains(allowed, sc) {
			return sc
		}
	}
	return ""
}

// authorizeAnswer is how /authorize refuses: to the client's redirect URI once that is known to be the client's, else
// with a page of JSON.
type authorizeAnswer struct {
	p        *Provider
	w        http.ResponseWriter
	params   lastValues
	client   *ClientInfo
	redirect string
	state    string
	hasState bool
}

func (a *authorizeAnswer) answer(code, msg string, loadClient bool) {
	if a.client == nil && loadClient {
		a.client = a.p.client(a.params[paramClientID])
	}
	if a.redirect == "" && a.client != nil {
		a.redirect = a.givenRedirect()
	}
	pairs := [][2]string{{paramError, code}, {paramErrorDescription, msg}}
	if a.hasState {
		pairs = append(pairs, [2]string{paramState, a.state})
	}
	if a.redirect != "" && a.client != nil {
		a.w.Header().Set("Cache-Control", "no-store")
		Redirect(a.w, redirectWith(a.redirect, pairs...), 302)
		return
	}
	WriteJSON(a.w, 400, orderedError(code, msg, a.state, a.hasState), "Cache-Control", "no-store")
}

// givenRedirect is the redirect URI asked for, if it is one of the client's; "" if not.
func (a *authorizeAnswer) givenRedirect() string {
	raw, given := a.params.get(paramRedirectURI)
	var uri *string
	if given {
		n, good := urls.AnyURL(raw)
		if !good {
			return ""
		}
		uri = &n
	}
	to, err := validRedirect(a.client, uri)
	if err != "" {
		return ""
	}
	return to
}

func orderedError(code, msg, state string, hasState bool) any {
	type withState struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
		State       string `json:"state"`
	}
	type without struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if hasState {
		return withState{code, msg, state}
	}
	return without{code, msg}
}

// validRedirect is the SDK's validate_redirect_uri.
func validRedirect(c *ClientInfo, uri *string) (string, string) {
	var registered []string
	if c.RedirectURIs != nil {
		registered = *c.RedirectURIs
	}
	if uri != nil {
		if !contains(registered, *uri) {
			return "", fmt.Sprintf("Redirect URI '%s' not registered for client", *uri)
		}
		return *uri, ""
	}
	if len(registered) == 1 {
		return registered[0], ""
	}
	return "", "redirect_uri must be specified unless the client has exactly one registered URI"
}
