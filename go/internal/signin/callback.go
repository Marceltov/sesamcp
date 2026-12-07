package signin

import (
	"context"
	"fmt"
	"net/http"

	"github.com/marceltov/sesamcp/go/internal/pages"
)

// The sign-in at a provider or the app: its callback, and the key linked once to who it signed in.

// callback is where the provider sends the browser back. The state works once; then the code is traded, the ID token
// checked, and its claims go to the check.
func (p *Provider) callback(w http.ResponseWriter, r *http.Request) {
	q := lastOf(r.URL.Query())
	data, pend, ok := p.takeState(w, r, q[paramState])
	if !ok {
		return
	}
	name := p.Remote.Name()
	if e, ok := q.get(paramError); ok && e != "" {
		p.deadEnd(w, "Sign-in at "+name+" not completed", fmt.Sprintf("%s answered \"%s\". Go back to your app and start the login again.",
			name, e), 400, false)
		return
	}
	who, page := p.context(data.PendingID, pend)
	claims, err := p.claims(r.Context(), q[paramCode], data)
	if err != nil {
		msg := "the sign-in failed"
		if e, ok := err.(*OidcError); ok {
			msg = e.Msg
		}
		p.log.Warn("sign-in at the provider failed: " + msg)
		p.deadEnd(w, "Sign-in at "+name+" failed", msg+" Go back to your app and start the login again.", 400, false)
		return
	}
	grant, err := p.Hooks.CheckIdentity(r.Context(), claims, who)
	if err != nil {
		if rejected, ok := err.(*Rejected); ok {
			p.sleep(r.Context())
			page(rejected.Msg, 403).Write(w)
			return
		}
		p.log.Error("check_login failed: " + errKind(err)) // never the claims
		page("Could not reach "+p.ServiceName+".", 502).Write(w)
		return
	}
	if grant == nil {
		p.linkedOrAsk(w, data, claims, page)
		return
	}
	p.complete(w, data.PendingID, grant)
}

// takeState uses up the state the provider sent back, in the browser that started the sign-in, and is its round and
// pending sign-in. ok is false when it answered.
func (p *Provider) takeState(w http.ResponseWriter, r *http.Request, state string) (round, pending, bool) {
	var data round
	found := state != "" && p.Store.Get("oidc", state, &data)
	if found {
		if !p.sameBrowser(r, data) {
			p.elsewhere(w) // before the state is used up: the browser that started it may still come
			return data, pending{}, false
		}
		p.counting.Lock()
		found = p.Store.Get("oidc", state, &data)
		p.Store.Delete("oidc", state)
		p.counting.Unlock()
	}
	var pend pending
	if !found || !p.Store.Get("pending", data.PendingID, &pend) || pend.Attempts >= maxAttempts {
		p.expired(w)
		return data, pend, false
	}
	if pend.Done {
		p.alreadyDone(w)
		return data, pend, false
	}
	return data, pend, true
}

// claims trades the code for the tokens and is the ID token's claims; with the access token passed on, that too.
func (p *Provider) claims(ctx context.Context, code string, data round) (map[string]any, error) {
	tokens, err := p.Remote.Exchange(ctx, code, data.Verifier, p.callbackURL())
	if err != nil {
		return nil, err
	}
	claims, err := p.Remote.Claims(ctx, tokens, data.Nonce)
	if err != nil || !p.Remote.PassAccessToken() {
		return claims, err
	}
	access, ok := tokens["access_token"].(string)
	if !ok {
		return claims, oidcErr("%s sent no access token.", p.Remote.Name())
	}
	claims["access_token"] = access
	return claims, nil
}

// -- link once ------------------------------------------------------------------------------------

// linkKey is where the key linked to an identity is stored: the provider's issuer and the person's sub, hashed.
func linkKey(issuer, sub string) string { return digest(issuer + "\n" + sub) }

// linkedOrAsk: the provider knows who this is, the app has no credential for it. Use the key linked to this identity, or
// ask for it once.
func (p *Provider) linkedOrAsk(w http.ResponseWriter, data round, claims map[string]any, page pageFunc) {
	name := p.Remote.Name()
	sub, _ := claims["sub"].(string)
	if !p.link || sub == "" {
		what := "gave no " + p.ServiceName + " login"
		if p.link {
			what = "sent no account id (sub)"
		}
		p.deadEnd(w, "Sign-in at "+name+" not enough", name+" "+what+" for this account.", 403, false)
		return
	}
	user := sub
	for _, k := range []string{"preferred_username", claimEmail} {
		if v, ok := claims[k]; ok && truthy(v) {
			user = pyStr(v)
			break
		}
	}
	issuer := ""
	if o, ok := p.Remote.(*OidcClient); ok {
		issuer = o.login.Issuer
	}
	p.linkedOrForm(w, data, linkKey(issuer, sub), user, data.PendingID)
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return t != ""
	case bool:
		return t
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	}
	return fmt.Sprint(v) != "0"
}

func (p *Provider) linkedOrForm(w http.ResponseWriter, data round, key, user, pendingID string) {
	if !data.Relink {
		var linked linkEntry
		if p.Store.Get("links", key, &linked) {
			var pend pending
			if !p.Store.Get("pending", pendingID, &pend) || pend.Done {
				p.alreadyDone(w)
				return
			}
			p.complete(w, pendingID, linked.Grant)
			return
		}
	}
	linkingID := tokenURLSafe(32)
	_ = p.Store.Put("linking", linkingID, round{PendingID: pendingID, Key: key, User: user, Cookie: data.Cookie,
		Browser: data.Browser}, pendingTTL)
	p.linkPage(w, linkingID, pendingID, user, "", 200)
}

func (p *Provider) linkPage(w http.ResponseWriter, linkingID, pendingID, user, errText string, status int) {
	p.linkPageOf(w, linkingID, pendingID, user, errText, status, 0)
}

func (p *Provider) linkPageOf(w http.ResponseWriter, linkingID, pendingID, user, errText string, status, retry int) {
	var pend pending
	if !p.Store.Get("pending", pendingID, &pend) || pend.Done {
		p.expired(w)
		return
	}
	who, _ := p.context(pendingID, pend)
	note := ""
	if p.Email != nil {
		note = fmt.Sprintf("Signed in as %s. Link your %s login once: from then on, a code by email is enough.", user, p.ServiceName)
	} else {
		n := p.Remote.Name()
		note = fmt.Sprintf("Signed in at %s as %s. Link your %s login once: from then on, signing in at %s is enough.", n, user,
			p.ServiceName, n)
	}
	page := pages.LoginPage(pages.Login{ServiceName: p.ServiceName, Fields: p.Fields, PendingID: linkingID, ClientName: who.Name,
		RedirectHost: host(pend.Params.RedirectURI), Error: errText, Status: status, Theme: p.Theme, Action: "/login/link",
		Note: note})
	if retry > 0 {
		tooMany(page, retry)
	}
	page.Write(w)
}

func (p *Provider) linkRoute(w http.ResponseWriter, r *http.Request) {
	if p.foreign(w, r) {
		return
	}
	form := formOf(w, r)
	linkingID := form["id"]
	data, pend, ok := p.openLinking(w, r, linkingID)
	if !ok {
		return
	}
	who, _ := p.context(data.PendingID, pend)
	grant, ok := p.checkLink(w, r, linkingID, data, p.values(form), who)
	if !ok || !p.takeOnce(w, "linking", linkingID) {
		return
	}
	linked := Grant{}
	for k, v := range grant {
		linked[k] = v
	}
	linked["linked"] = "True"
	_ = p.Store.Put("links", data.Key, linkEntry{Grant: linked}, 0)
	p.complete(w, data.PendingID, linked)
}

// openLinking is the linking round and its pending sign-in, while they may still be tried in this browser. ok is false
// when it answered.
func (p *Provider) openLinking(w http.ResponseWriter, r *http.Request, linkingID string) (round, pending, bool) {
	var data round
	var pend pending
	if linkingID == "" || !p.Store.Get("linking", linkingID, &data) || !p.Store.Get("pending", data.PendingID, &pend) ||
		pend.Attempts >= maxAttempts {
		p.expired(w)
		return data, pend, false
	}
	if !p.sameBrowser(r, data) {
		p.elsewhere(w)
		return data, pend, false
	}
	if pend.Done {
		p.alreadyDone(w)
		return data, pend, false
	}
	return data, pend, true
}

// checkLink checks the form's values with the config, within the limit of failed sign-ins. ok is false when it answered.
func (p *Provider) checkLink(w http.ResponseWriter, r *http.Request, linkingID string, data round, values map[string]string,
	who Client) (Grant, bool) {
	keys := p.keys(r, values)
	tried, waitFor := p.limit.Reserve(keys)
	if waitFor > 0 {
		p.linkPageOf(w, linkingID, data.PendingID, data.User, wait(waitFor, "failed logins"), 429, waitFor)
		return nil, false
	}
	if !p.attempt(linkingID, "linking") {
		p.limit.GiveBack(keys, tried)
		p.expired(w)
		return nil, false
	}
	grant, err := p.Hooks.CheckLogin(r.Context(), values, who)
	if err != nil {
		if rejected, ok := err.(*Rejected); ok {
			p.sleep(r.Context())
			p.linkPage(w, linkingID, data.PendingID, data.User, rejected.Msg, 401)
			return nil, false
		}
		p.limit.GiveBack(keys, tried)
		p.uncount(linkingID, "linking")
		p.log.Error("check_login failed: " + errKind(err)) // never the form
		p.linkPage(w, linkingID, data.PendingID, data.User, "Could not reach "+p.ServiceName+".", 502)
		return nil, false
	}
	p.limit.GiveBack(keys, tried)
	return grant, true
}
