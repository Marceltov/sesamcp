package signin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/marceltov/sesamcp/go/internal/mail"
	"github.com/marceltov/sesamcp/go/internal/pages"
	"github.com/marceltov/sesamcp/go/internal/urls"
)

// RelinkBox is the "link a different key" box before a provider's button.
const RelinkBox = `<label class="relink"><input type="checkbox" name="relink" value="1"> Link a different key</label>`

func (p *Provider) deadEnd(w http.ResponseWriter, heading, what string, status int, interrupted bool) {
	pages.DeadEnd(p.ServiceName, heading, what, status, interrupted, p.Theme).Write(w)
}

func (p *Provider) expired(w http.ResponseWriter) {
	p.deadEnd(w, "Login link expired or already used", fmt.Sprintf("Login links work once, for %d minutes, and end after "+
		"%d failed attempts.", int(pendingTTL.Minutes()), maxAttempts), 400, true)
}

// alreadyDone: a browser re-submitted a sign-in that already succeeded (seen with claude.ai's connector flow).
func (p *Provider) alreadyDone(w http.ResponseWriter) {
	p.deadEnd(w, "Login already completed", "Your login was accepted a moment ago and the browser sent the form a second "+
		"time. If your app now shows the connector without tools, it dropped that finished login.", 200, true)
}

func (p *Provider) elsewhere(w http.ResponseWriter) {
	p.deadEnd(w, "Sign-in started in another browser", "A sign-in can only be finished in the browser that started it. Go "+
		"back to your app and start the login again.", 400, false)
}

// foreign answers a form another site sent. A browser says where a form comes from; what says nothing is no browser, and
// has no person's cookies to misuse.
func (p *Provider) foreign(w http.ResponseWriter, r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	origin, hasOrigin := r.Header["Origin"]
	ok := false
	if site != "" {
		ok = site == "same-origin" || site == fetchSiteNone
	} else {
		ok = !hasOrigin || origin[0] == p.origin
	}
	if ok {
		return false
	}
	p.deadEnd(w, "Login not sent from this page", "Another site sent this login. Go back to your app and start the login again.",
		403, false)
	return true
}

// A round at the provider belongs to the browser that started it: a cookie of that round, whose hash waits in the store.
// Without it, whoever is handed the provider's address would sign in for the one who started it.

func (p *Provider) cookieName(state string) string {
	prefix := ""
	if p.https {
		prefix = "__Host-"
	}
	return prefix + "sesamcp-" + digest(state)[:16]
}

func (p *Provider) sameBrowser(r *http.Request, data round) bool {
	value := ""
	if data.Cookie != "" {
		if c, err := r.Cookie(data.Cookie); err == nil {
			value = c.Value
		}
	}
	return subtle.ConstantTimeCompare([]byte(digest(value)), []byte(data.Browser)) == 1
}

func (p *Provider) bind(w http.ResponseWriter, cookie, value string) {
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: value, MaxAge: int(pendingTTL.Seconds()), Path: "/", Secure: p.https,
		HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (p *Provider) address(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	forwarded := r.Header.Values("X-Forwarded-For")
	if TooFewHops(peer, forwarded, p.ProxyHops) {
		p.warned.Do(func() { p.log.Warn(HopsHint) })
	}
	return Address(peer, forwarded, p.ProxyHops)
}

// keys is whom a try counts against: the address it came from, and the account it names.
func (p *Provider) keys(r *http.Request, values map[string]string) map[string]int {
	keys := map[string]int{}
	if who := p.address(r); who != "" {
		keys["address "+who] = perAddress
	}
	var named []string
	someNamed := false
	for _, f := range p.Fields {
		if f.Type != "password" {
			v := strings.ToLower(strings.TrimSpace(values[f.Name]))
			named = append(named, v)
			someNamed = someNamed || v != ""
		}
	}
	if someNamed {
		keys["account "+digest(strings.Join(named, "\x00"))] = perAccount
	}
	return keys
}

func wait(seconds int, what string) string {
	minutes := (seconds + 59) / 60
	s := ""
	if minutes > 1 {
		s = "s"
	}
	return fmt.Sprintf("Too many %s. Try again in %d minute%s.", what, minutes, s)
}

func tooMany(page *pages.Page, seconds int) *pages.Page {
	if page.Header == nil {
		page.Header = http.Header{}
	}
	page.Header.Set("Retry-After", strconv.Itoa(seconds))
	return page
}

// attempt counts an attempt before it is checked, so that attempts sent at once can't exceed the limit.
func (p *Provider) attempt(key, collection string) bool {
	p.counting.Lock()
	defer p.counting.Unlock()
	var data map[string]any
	if !p.Store.Get(collection, key, &data) || data["done"] == true {
		return false
	}
	n, _ := data["attempts"].(float64)
	if int(n) >= maxAttempts {
		return false
	}
	data["attempts"] = int(n) + 1
	_ = p.Store.Put(collection, key, data, pendingTTL)
	return true
}

// uncount: the service could not be asked, which was no attempt.
func (p *Provider) uncount(key, collection string) {
	p.counting.Lock()
	defer p.counting.Unlock()
	var data map[string]any
	if p.Store.Get(collection, key, &data) && data["done"] != true {
		n, _ := data["attempts"].(float64)
		data["attempts"] = max(0, int(n)-1)
		_ = p.Store.Put(collection, key, data, pendingTTL)
	}
}

// host is where a redirect really goes: host and port, never the userinfo, which can pose as a host.
func host(raw string) string {
	u, _ := urls.Parse(raw)
	h := u.Hostname()
	if h == "" {
		return raw
	}
	if port, err := u.Port(); err == nil && port > 0 {
		return fmt.Sprintf("%s:%d", h, port)
	}
	return h
}

type pageFunc func(errText string, status int) *pages.Page

// context is who the pending sign-in is for, and the page that shows it.
func (p *Provider) context(pendingID string, pend pending) (Client, pageFunc) {
	who := Client{ID: pend.ClientID, Name: pend.ClientID, RedirectURI: pend.Params.RedirectURI}
	if c := p.client(pend.ClientID); c != nil && c.ClientName != nil && *c.ClientName != "" {
		who.Name = *c.ClientName
	}
	page := func(errText string, status int) *pages.Page {
		l := pages.Login{ServiceName: p.ServiceName, Fields: p.Fields, PendingID: pendingID, ClientName: who.Name,
			RedirectHost: host(who.RedirectURI), Error: errText, Status: status, Theme: p.Theme, FormGroup: formGroup,
			Email: p.Email != nil}
		if p.Remote != nil {
			l.OidcName = p.Remote.Name()
		}
		if p.link {
			l.OidcExtra = RelinkBox
		}
		return pages.LoginPage(l)
	}
	return who, page
}

// formOf is a POST's form (urlencoded or multipart), each name with its last text value.
func formOf(w http.ResponseWriter, r *http.Request) lastValues {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(1 << 20); err == nil {
			return lastOf(r.MultipartForm.Value)
		}
		return lastValues{}
	}
	_ = r.ParseForm()
	return lastOf(r.PostForm)
}

func (p *Provider) values(form lastValues) map[string]string {
	values := map[string]string{}
	for _, f := range p.Fields {
		values[f.Name] = form[f.Name]
	}
	return values
}

func (p *Provider) sleep(ctx context.Context) {
	select {
	case <-time.After(p.FailedDelay):
	case <-ctx.Done():
	}
}

func (p *Provider) login(w http.ResponseWriter, r *http.Request) {
	var form lastValues
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		form = lastOf(r.URL.Query())
	case http.MethodPost:
		if p.foreign(w, r) {
			return
		}
		form = formOf(w, r)
	default:
		method(nil, http.MethodGet, http.MethodPost)(w, r)
		return
	}
	pendingID := form["id"]
	var pend pending
	if pendingID == "" || !p.Store.Get("pending", pendingID, &pend) {
		p.expired(w)
		return
	}
	if pend.Done {
		p.alreadyDone(w)
		return
	}
	if pend.Attempts >= maxAttempts {
		p.expired(w)
		return
	}
	who, page := p.context(pendingID, pend)
	if r.Method != http.MethodPost {
		page("", 200).Write(w)
		return
	}
	if p.Remote != nil && (len(p.Fields) == 0 || form["way"] == "oidc") {
		p.toProvider(w, r, pendingID, page, form["relink"] == "1")
		return
	}
	if p.Email != nil && (len(p.Fields) == 0 || form["way"] == keyEmail) {
		to := mail.Address(form[keyEmail])
		if to == "" {
			page("That is no email address.", 400).Write(w)
			return
		}
		p.sendCode(w, r, pendingID, to, form["relink"] == "1", page)
		return
	}
	// Only declared fields, only text: a missing field is "".
	values := p.values(form)
	keys := p.keys(r, values)
	tried, waitFor := p.limit.Reserve(keys)
	if waitFor > 0 {
		tooMany(page(wait(waitFor, "failed logins"), 429), waitFor).Write(w)
		return
	}
	if !p.attempt(pendingID, "pending") {
		p.limit.GiveBack(keys, tried)
		p.expired(w)
		return
	}
	grant, err := p.Hooks.CheckLogin(r.Context(), values, who)
	if err != nil {
		if rejected, ok := err.(*Rejected); ok {
			p.sleep(r.Context())
			page(rejected.Msg, 401).Write(w)
			return
		}
		p.limit.GiveBack(keys, tried)
		p.uncount(pendingID, "pending")
		p.log.Error("check_login failed: " + errKind(err)) // never the form
		page("Could not reach "+p.ServiceName+".", 502).Write(w)
		return
	}
	p.limit.GiveBack(keys, tried)
	p.complete(w, pendingID, grant)
}

func (p *Provider) callbackURL() string { return p.base + "/login/callback" }

// PKCEPair is a verifier and its S256 challenge.
func PKCEPair() (string, string) {
	verifier := tokenURLSafe(48)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// toProvider sends the browser to the provider. The state, PKCE verifier and nonce wait in the store, once.
func (p *Provider) toProvider(w http.ResponseWriter, r *http.Request, pendingID string, page pageFunc, relink bool) {
	state, nonce := tokenURLSafe(32), tokenURLSafe(32)
	verifier, challenge := PKCEPair()
	to, err := p.Remote.AuthorizeURL(r.Context(), state, nonce, challenge, p.callbackURL())
	if err != nil {
		page(err.Error(), 502).Write(w)
		return
	}
	cookie, value := p.cookieName(state), tokenURLSafe(32)
	_ = p.Store.Put("oidc", state, round{PendingID: pendingID, Verifier: verifier, Nonce: nonce, Relink: relink, Cookie: cookie,
		Browser: digest(value)}, pendingTTL)
	p.bind(w, cookie, value)
	Redirect(w, to, 303)
}

// -- a code by email -------------------------------------------------------------------------------

// sendCode is a round of its own: a code for this browser. For an address that may not sign in everything is the same
// but the mail.
func (p *Provider) sendCode(w http.ResponseWriter, r *http.Request, pendingID, to string, relink bool, page pageFunc) bool {
	keys := map[string]int{"inbox " + digest(to): mail.PerInbox}
	if who := p.address(r); who != "" {
		keys["sender "+who] = mail.PerSender
	}
	_, waitFor := p.mails.Reserve(keys)
	if waitFor > 0 {
		tooMany(page(wait(waitFor, "codes"), 429), waitFor).Write(w)
		return false
	}
	roundID, code, value := tokenURLSafe(32), mail.NewCode(), tokenURLSafe(32)
	cookie, allowed := p.cookieName(roundID), p.Email.allows(to)
	data := round{PendingID: pendingID, Email: to, Relink: relink, Until: float64(time.Now().Unix()) + mailTTL.Seconds(),
		Cookie: cookie, Browser: digest(value)}
	if allowed {
		data.CodeHash = mail.CodeHash(roundID, code)
	}
	_ = p.Store.Put("mailed", roundID, data, mailTTL)
	var pend pending
	if !p.Store.Get("pending", pendingID, &pend) || pend.Done {
		p.expired(w)
		return false
	}
	who, _ := p.context(pendingID, pend)
	if allowed {
		p.Email.Post(to, code, who.Name)
	}
	p.bind(w, cookie, value)
	p.codePage(roundID, to, who, "", 200).Write(w)
	return true
}

func (p *Provider) codePage(roundID, to string, who Client, errText string, status int) *pages.Page {
	return pages.CodePage(p.ServiceName, roundID, to, who.Name, host(who.RedirectURI), errText, status, p.Theme)
}

// code takes the code from the mail, in the browser that asked for it; or the wish for a new one.
func (p *Provider) code(w http.ResponseWriter, r *http.Request) {
	if p.foreign(w, r) {
		return
	}
	form := formOf(w, r)
	roundID := form["id"]
	var data round
	if roundID == "" || !p.Store.Get("mailed", roundID, &data) || data.Until < float64(time.Now().Unix()) ||
		data.Attempts >= maxAttempts {
		p.expired(w)
		return
	}
	if !p.sameBrowser(r, data) {
		p.elsewhere(w)
		return
	}
	var pend pending
	if !p.Store.Get("pending", data.PendingID, &pend) || pend.Attempts >= maxAttempts {
		p.expired(w)
		return
	}
	if pend.Done {
		p.alreadyDone(w)
		return
	}
	to := data.Email
	who, _ := p.context(data.PendingID, pend)
	page := func(errText string, status int) *pages.Page { return p.codePage(roundID, to, who, errText, status) }
	if form["way"] == "again" {
		if p.sendCode(w, r, data.PendingID, to, data.Relink, page) {
			p.counting.Lock()
			p.Store.Delete("mailed", roundID)
			p.counting.Unlock()
		}
		return
	}
	keys := map[string]int{"account " + digest("email\x00"+to): perAccount}
	if sender := p.address(r); sender != "" {
		keys["address "+sender] = perAddress
	}
	tried, waitFor := p.limit.Reserve(keys)
	if waitFor > 0 {
		tooMany(page(wait(waitFor, "failed logins"), 429), waitFor).Write(w)
		return
	}
	if !p.attempt(roundID, "mailed") {
		p.limit.GiveBack(keys, tried)
		p.expired(w)
		return
	}
	if subtle.ConstantTimeCompare([]byte(mail.CodeHash(roundID, mail.TypedCode(form[paramCode]))), []byte(data.CodeHash)) != 1 {
		p.sleep(r.Context())
		page("This code is wrong.", 401).Write(w)
		return
	}
	p.limit.GiveBack(keys, tried)
	p.counting.Lock() // of two that were right at once, one goes on
	var again round
	if !p.Store.Get("mailed", roundID, &again) {
		p.counting.Unlock()
		p.alreadyDone(w)
		return
	}
	p.Store.Delete("mailed", roundID)
	p.counting.Unlock()
	if !p.link {
		p.complete(w, data.PendingID, Grant{keyEmail: to})
		return
	}
	p.linkedOrForm(w, data, linkKey(keyEmail, to), to, data.PendingID)
}

// callback is where the provider sends the browser back. The state works once; then the code is traded, the ID token
// checked, and its claims go to the check.
func (p *Provider) callback(w http.ResponseWriter, r *http.Request) {
	q := lastOf(r.URL.Query())
	state := q[paramState]
	var data round
	found := state != "" && p.Store.Get("oidc", state, &data)
	if found {
		if !p.sameBrowser(r, data) {
			p.elsewhere(w) // before the state is used up: the browser that started it may still come
			return
		}
		p.counting.Lock()
		found = p.Store.Get("oidc", state, &data)
		p.Store.Delete("oidc", state)
		p.counting.Unlock()
	}
	var pend pending
	if !found || !p.Store.Get("pending", data.PendingID, &pend) || pend.Attempts >= maxAttempts {
		p.expired(w)
		return
	}
	if pend.Done {
		p.alreadyDone(w)
		return
	}
	name := p.Remote.Name()
	if e, ok := q.get(paramError); ok && e != "" {
		p.deadEnd(w, "Sign-in at "+name+" not completed", fmt.Sprintf("%s answered \"%s\". Go back to your app and start the login again.",
			name, e), 400, false)
		return
	}
	who, page := p.context(data.PendingID, pend)
	tokens, err := p.Remote.Exchange(r.Context(), q[paramCode], data.Verifier, p.callbackURL())
	var claims map[string]any
	if err == nil {
		claims, err = p.Remote.Claims(r.Context(), tokens, data.Nonce)
	}
	if err == nil && p.Remote.PassAccessToken() {
		access, ok := tokens["access_token"].(string)
		if !ok {
			err = oidcErr("%s sent no access token.", name)
		} else {
			claims["access_token"] = access
		}
	}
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
	var data round
	var pend pending
	if linkingID == "" || !p.Store.Get("linking", linkingID, &data) || !p.Store.Get("pending", data.PendingID, &pend) ||
		pend.Attempts >= maxAttempts {
		p.expired(w)
		return
	}
	if !p.sameBrowser(r, data) {
		p.elsewhere(w)
		return
	}
	if pend.Done {
		p.alreadyDone(w)
		return
	}
	who, _ := p.context(data.PendingID, pend)
	values := p.values(form)
	keys := p.keys(r, values)
	tried, waitFor := p.limit.Reserve(keys)
	if waitFor > 0 {
		p.linkPageOf(w, linkingID, data.PendingID, data.User, wait(waitFor, "failed logins"), 429, waitFor)
		return
	}
	if !p.attempt(linkingID, "linking") {
		p.limit.GiveBack(keys, tried)
		p.expired(w)
		return
	}
	grant, err := p.Hooks.CheckLogin(r.Context(), values, who)
	if err != nil {
		if rejected, ok := err.(*Rejected); ok {
			p.sleep(r.Context())
			p.linkPage(w, linkingID, data.PendingID, data.User, rejected.Msg, 401)
			return
		}
		p.limit.GiveBack(keys, tried)
		p.uncount(linkingID, "linking")
		p.log.Error("check_login failed: " + errKind(err)) // never the form
		p.linkPage(w, linkingID, data.PendingID, data.User, "Could not reach "+p.ServiceName+".", 502)
		return
	}
	p.limit.GiveBack(keys, tried)
	p.counting.Lock()
	var again round
	if !p.Store.Get("linking", linkingID, &again) {
		p.counting.Unlock()
		p.alreadyDone(w)
		return
	}
	p.Store.Delete("linking", linkingID)
	p.counting.Unlock()
	linked := Grant{}
	for k, v := range grant {
		linked[k] = v
	}
	linked["linked"] = "True"
	_ = p.Store.Put("links", data.Key, linkEntry{Grant: linked}, 0)
	p.complete(w, data.PendingID, linked)
}

// complete: a sign-in was accepted. One code for the client, and the pending sign-in marked done.
func (p *Provider) complete(w http.ResponseWriter, pendingID string, grant Grant) {
	p.counting.Lock() // of two that were right at once, one gets a code
	var pend pending
	if !p.Store.Get("pending", pendingID, &pend) || pend.Done {
		p.counting.Unlock()
		p.alreadyDone(w)
		return
	}
	// A short-lived marker instead of deleting, so a replayed form gets an honest answer.
	_ = p.Store.Put("pending", pendingID, pending{Done: true}, pendingTTL)
	p.counting.Unlock()
	params := pend.Params
	scopes := params.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	c := code{Code: p.TokenPrefix + tokenURLSafe(32), ClientID: pend.ClientID, Scopes: scopes,
		ExpiresAt: float64(time.Now().Unix()) + codeTTL.Seconds(), Challenge: params.CodeChallenge, Redirect: params.RedirectURI,
		Explicit: params.Explicit, Resource: params.Resource}
	_ = p.Store.Put("codes", c.Code, codeEntry{Code: c, Grant: grant}, codeTTL)
	pairs := [][2]string{{paramCode, c.Code}}
	if params.State != nil {
		pairs = append(pairs, [2]string{paramState, *params.State})
	}
	// RFC 9207: clients compare iss byte for byte with the metadata's issuer, so send exactly that.
	pairs = append(pairs, [2]string{"iss", p.issuer})
	Redirect(w, redirectWith(params.RedirectURI, pairs...), 302)
}
