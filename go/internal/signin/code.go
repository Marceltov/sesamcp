package signin

import (
	"crypto/subtle"
	"net/http"
	"time"

	"github.com/marceltov/sesamcp/go/internal/mail"
	"github.com/marceltov/sesamcp/go/internal/pages"
)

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
	data, pend, ok := p.openMailed(w, r, roundID)
	if !ok {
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
	if !p.codeRight(w, r, roundID, data, form[paramCode], page) || !p.takeOnce(w, "mailed", roundID) {
		return
	}
	if !p.link {
		p.complete(w, data.PendingID, Grant{keyEmail: to})
		return
	}
	p.linkedOrForm(w, data, linkKey(keyEmail, to), to, data.PendingID)
}

// openMailed is the round a code was mailed for, and its pending sign-in, while they may still be tried in this browser.
// ok is false when it answered.
func (p *Provider) openMailed(w http.ResponseWriter, r *http.Request, roundID string) (round, pending, bool) {
	var data round
	var pend pending
	if roundID == "" || !p.Store.Get("mailed", roundID, &data) || data.Until < float64(time.Now().Unix()) ||
		data.Attempts >= maxAttempts {
		p.expired(w)
		return data, pend, false
	}
	if !p.sameBrowser(r, data) {
		p.elsewhere(w)
		return data, pend, false
	}
	if !p.Store.Get("pending", data.PendingID, &pend) || pend.Attempts >= maxAttempts {
		p.expired(w)
		return data, pend, false
	}
	if pend.Done {
		p.alreadyDone(w)
		return data, pend, false
	}
	return data, pend, true
}

// codeRight is whether the code typed is the one mailed, within the limit of failed sign-ins; when it isn't, it answered.
func (p *Provider) codeRight(w http.ResponseWriter, r *http.Request, roundID string, data round, typed string, page pageFunc) bool {
	keys := map[string]int{"account " + digest("email\x00"+data.Email): perAccount}
	if sender := p.address(r); sender != "" {
		keys["address "+sender] = perAddress
	}
	tried, waitFor := p.limit.Reserve(keys)
	if waitFor > 0 {
		tooMany(page(wait(waitFor, "failed logins"), 429), waitFor).Write(w)
		return false
	}
	if !p.attempt(roundID, "mailed") {
		p.limit.GiveBack(keys, tried)
		p.expired(w)
		return false
	}
	if subtle.ConstantTimeCompare([]byte(mail.CodeHash(roundID, mail.TypedCode(typed))), []byte(data.CodeHash)) != 1 {
		p.sleep(r.Context())
		page("This code is wrong.", 401).Write(w)
		return false
	}
	p.limit.GiveBack(keys, tried)
	return true
}

// takeOnce uses up a round that was right: of two that were right at once, one goes on. ok is false when it answered.
func (p *Provider) takeOnce(w http.ResponseWriter, collection, id string) bool {
	p.counting.Lock()
	var again round
	if !p.Store.Get(collection, id, &again) {
		p.counting.Unlock()
		p.alreadyDone(w)
		return false
	}
	p.Store.Delete(collection, id)
	p.counting.Unlock()
	return true
}
